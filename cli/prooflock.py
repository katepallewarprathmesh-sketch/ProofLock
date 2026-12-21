#!/usr/bin/env python3
"""ProofLock CLI — evaluate spending intents from your terminal/CI.

Zero dependencies (Python 3.9+ stdlib). Single file: copy it anywhere as
``prooflock``, ``chmod +x prooflock``, and run it.

    prooflock up        # auto-start the local gateway stack if needed (zero-config)
    prooflock authorize --auto-up --amount 65.00   # zero-overhead: intent + customer default
    prooflock passport
    prooflock authorize --customer-id cust_9 --amount 65.00
    prooflock authorize --intent-id refund_42 --customer-id cust_9 --amount-minor 6500 --json

Exit codes for ``authorize`` (script-friendly, fail-closed):
    0  SETTLED (or shadow dry-run that would settle)
    1  DENY_HARD_POLICY
    2  error (bad request / network / unexpected response)
    3  REQUIRE_HUMAN_COSIGN
    4  CIRCUIT_OPEN

Config (flag beats env beats default):
    --base-url / $PROOFLOCK_BASE_URL       (default http://localhost:8080)
    --metrics-url / $PROOFLOCK_METRICS_URL (default derived :9090, for `health`)
    --api-key / $PROOFLOCK_API_KEY         (optional Bearer header)
    --cosign-secret / $PROOFLOCK_COSIGN_HMAC_KEY  (only for `sign-cosign`)
"""

from __future__ import annotations

import argparse
import hashlib
import hmac
import json
import os
import shutil
import struct
import subprocess
import time
import sys
import urllib.error
import urllib.parse
import urllib.request
import uuid
from decimal import Decimal, InvalidOperation
from pathlib import Path
from typing import Any, Optional


# --------------------------------------------------------------------------
# Minimal standalone client logic (duplicated on purpose: this file must
# work alone, with no package installs).
# --------------------------------------------------------------------------

def to_minor(value: str, exponent: int = 2) -> int:
    try:
        amount = Decimal(str(value))
    except InvalidOperation as exc:
        raise ValueError(f"invalid amount: {value!r}") from exc
    if amount < 0:
        raise ValueError("amount must not be negative")
    scaled = amount * (10 ** exponent)
    if scaled != scaled.to_integral_value():
        raise ValueError(f"{value!r} has more than {exponent} decimal places")
    return int(scaled)


def sign_cosign(secret: str, *, intent_id: str, amount_minor: int, epoch: int,
                expires_at_ts: int, nonce: int, vault_id: int = 1001,
                domain_id: int = 1) -> dict[str, Any]:
    """HMAC-SHA256 over the gateway's 49-byte LE cosign tuple."""
    intent_hash = struct.unpack(
        "<Q", hashlib.sha256(intent_id.encode("utf-8")).digest()[:8])[0]
    msg = struct.pack("<QBQQQQQ", vault_id, domain_id, epoch, intent_hash,
                      amount_minor, expires_at_ts, nonce)
    sig = hmac.new(secret.encode("utf-8"), msg, hashlib.sha256).hexdigest()
    return {
        "amount_minor": amount_minor,
        "epoch": epoch,
        "expires_at_ts": expires_at_ts,
        "cosign_nonce": nonce,
        "sig_hex": sig,
    }


class Gateway:
    def __init__(self, base_url: str, *, api_key: Optional[str] = None,
                 timeout: float = 10.0) -> None:
        self.base_url = base_url.rstrip("/")
        self.api_key = api_key
        self.timeout = timeout

    def request(self, method: str, url: str,
                payload: Optional[dict[str, Any]] = None) -> tuple[int, str]:
        data = json.dumps(payload).encode("utf-8") if payload is not None else None
        headers = {"Accept": "application/json", "User-Agent": "prooflock-cli/0.1.0"}
        if data is not None:
            headers["Content-Type"] = "application/json"
        if self.api_key:
            headers["Authorization"] = f"Bearer {self.api_key}"
        req = urllib.request.Request(url, data=data, headers=headers, method=method)
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                return resp.status, resp.read().decode("utf-8", "replace")
        except urllib.error.HTTPError as exc:
            return exc.code, exc.read().decode("utf-8", "replace")
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            raise ConnectionError(f"cannot reach ProofLock at {url}: {exc}") from exc


def classify(status_code: int, body_text: str) -> tuple[str, dict[str, Any]]:
    """Map a gateway response to (outcome, parsed_json_or_{})."""
    data: dict[str, Any] = {}
    try:
        parsed = json.loads(body_text) if body_text.strip() else {}
        if isinstance(parsed, dict):
            data = parsed
    except (ValueError, TypeError):
        pass
    if data.get("mode") == "shadow":
        return "shadow", data
    if status_code == 202:
        return "require_cosign", data
    if status_code == 200 and str(data.get("status", "")).upper() == "SETTLED":
        return "settled", data
    if status_code == 403:
        return "denied", data
    if status_code == 503 and "CIRCUIT" in body_text.upper():
        return "circuit_open", data
    return "error", data


EXIT_BY_OUTCOME = {
    "settled": 0,
    "denied": 1,
    "error": 2,
    "require_cosign": 3,
    "circuit_open": 4,
}


def derive_metrics_url(base_url: str) -> str:
    parsed = urllib.parse.urlparse(base_url)
    return f"{parsed.scheme or 'http'}://{parsed.hostname or 'localhost'}:9090"


# --------------------------------------------------------------------------
# Commands
# --------------------------------------------------------------------------

def find_compose_file(start=None):
    """Find deploy/docker-compose.yml walking up from start (or cwd)."""
    override = os.environ.get("PROOFLOCK_COMPOSE_FILE")
    if override:
        candidate = Path(override).expanduser()
        return candidate if candidate.is_file() else None
    current = Path(start).expanduser().resolve() if start else Path.cwd()
    for parent in (current, *current.parents):
        candidate = parent / "deploy" / "docker-compose.yml"
        if candidate.is_file():
            return candidate
    return None


def _gateway_reachable(gw):
    try:
        code, _text = gw.request("GET", f"{gw.base_url}/v4/passport")
        return code == 200
    except ConnectionError:
        return False


def ensure_gateway_up(base_url, api_key, timeout, wait_seconds, repo_root=None):
    """Return 0 when the gateway answers (starting it via docker compose
    if necessary), else 2 with instructions on stderr. Fail-closed."""
    gw = Gateway(base_url, api_key=api_key, timeout=timeout)
    if _gateway_reachable(gw):
        print(f"ProofLock gateway already running at {gw.base_url}")
        return 0
    compose = find_compose_file(repo_root)
    if compose is None:
        print(f"ERROR gateway not reachable at {gw.base_url} and no "
              f"deploy/docker-compose.yml found above {Path.cwd()}. "
              "Start it with: cd deploy && docker compose up --build "
              "(or set PROOFLOCK_BASE_URL / PROOFLOCK_COMPOSE_FILE).",
              file=sys.stderr)
        return 2
    if shutil.which("docker") is None:
        print("ERROR gateway not reachable and docker was not found on PATH. "
              f"Install Docker, or start manually: docker compose -f {compose} up --build",
              file=sys.stderr)
        return 2
    print(f"Starting local ProofLock gateway via {compose} …")
    try:
        proc = subprocess.run(
            ["docker", "compose", "-f", str(compose), "up", "-d", "--build"],
            timeout=900)
    except (OSError, subprocess.TimeoutExpired) as exc:
        print(f"ERROR docker compose up could not run: {exc}", file=sys.stderr)
        return 2
    if proc.returncode != 0:
        print(f"ERROR docker compose up failed (exit {proc.returncode})", file=sys.stderr)
        return 2
    deadline = time.monotonic() + float(wait_seconds)
    while time.monotonic() < deadline:
        if _gateway_reachable(gw):
            print(f"ProofLock gateway ready at {gw.base_url} "
                  f"(compose file: {compose})")
            return 0
        time.sleep(2.0)
    print(f"ERROR gateway did not become reachable at {gw.base_url} within "
          f"{float(wait_seconds):.0f}s. Check: docker compose -f {compose} logs prooflock-gate",
          file=sys.stderr)
    return 2


def cmd_up(args):
    return ensure_gateway_up(args.base_url, args.api_key, args.timeout,
                             args.wait_seconds, repo_root=args.repo_root)


def cmd_down(args):
    compose = find_compose_file(args.repo_root)
    if compose is None:
        print(f"ERROR no deploy/docker-compose.yml found above {Path.cwd()} "
              "(or pass --repo-root / set $PROOFLOCK_COMPOSE_FILE).", file=sys.stderr)
        return 2
    if shutil.which("docker") is None:
        print("ERROR docker was not found on PATH.", file=sys.stderr)
        return 2
    proc = subprocess.run(["docker", "compose", "-f", str(compose), "down"],
                          timeout=300)
    if proc.returncode == 0:
        print("Local ProofLock gateway stack stopped (data volumes kept; "
              "use docker compose down -v to wipe).")
        return 0
    print(f"ERROR docker compose down failed (exit {proc.returncode})", file=sys.stderr)
    return 2


def cmd_authorize(args: argparse.Namespace) -> int:
    if args.amount_minor is not None and args.amount is not None:
        args.parser.error("give only one of --amount-minor or --amount")
    if args.amount_minor is None and args.amount is None:
        args.parser.error("one of --amount-minor or --amount is required")
    try:
        amount_minor = args.amount_minor if args.amount_minor is not None \
            else to_minor(args.amount)
    except ValueError as exc:
        args.parser.error(str(exc))
    if amount_minor is not None and amount_minor <= 0:
        args.parser.error("--amount-minor must be a positive integer")

    cosign_fields = [args.cosign_amount_minor, args.cosign_epoch,
                     args.cosign_expires_at_ts, args.cosign_nonce, args.cosign_sig_hex]
    if any(v is not None for v in cosign_fields) and any(v is None for v in cosign_fields):
        args.parser.error(
            "cosign needs all of --cosign-amount-minor/--cosign-epoch/"
            "--cosign-expires-at-ts/--cosign-nonce/--cosign-sig-hex "
            "(or none); see `prooflock sign-cosign`")

    intent_id = args.intent_id or f"intent-{uuid.uuid4().hex}"
    payload: dict[str, Any] = {
        "intent_id": intent_id,
        "customer_id": args.customer_id,
        "amount_minor": amount_minor,
    }
    if args.cosign_sig_hex is not None:
        payload["cosign"] = {
            "amount_minor": args.cosign_amount_minor,
            "epoch": args.cosign_epoch,
            "expires_at_ts": args.cosign_expires_at_ts,
            "cosign_nonce": args.cosign_nonce,
            "sig_hex": args.cosign_sig_hex,
        }

    if args.auto_up:
        rc = ensure_gateway_up(args.base_url, args.api_key, args.timeout,
                                args.wait_seconds)
        if rc != 0:
            print("ERROR gateway unavailable; refusing to authorize (fail closed)",
                  file=sys.stderr)
            return rc

    gw = Gateway(args.base_url, api_key=args.api_key, timeout=args.timeout)
    try:
        code, text = gw.request("POST", f"{gw.base_url}/v4/egress", payload)
    except ConnectionError as exc:
        print(f"ERROR {exc} (fail closed: do not move funds)", file=sys.stderr)
        return 2

    outcome, data = classify(code, text)
    if args.json:
        # Machine-readable: raw JSON when the gateway sent JSON, else a wrapper.
        if data:
            print(json.dumps(data))
        else:
            print(json.dumps({"status_code": code, "body": text.strip()}))
    elif outcome == "settled":
        print(f"SETTLED intent={intent_id} wal_seq={data.get('wal_seq')} "
              f"remaining_minor={data.get('remaining_minor')}")
    elif outcome == "shadow":
        print(f"SHADOW would_status={data.get('would_status')} intent={intent_id} "
              "(dry-run only — no funds moved, nothing settled)")
    elif outcome == "require_cosign":
        print(f"REQUIRE_HUMAN_COSIGN intent={intent_id} "
              f"fraud_cls={data.get('fraud_cls')} burst_cls={data.get('burst_cls')}")
    elif outcome == "denied":
        print(f"DENY_HARD_POLICY intent={intent_id} amount_minor={amount_minor}")
    elif outcome == "circuit_open":
        print(f"CIRCUIT_OPEN intent={intent_id} (quarantine threshold exceeded; fail closed)")
    else:
        print(f"ERROR gateway responded {code}: {text.strip()!r}", file=sys.stderr)

    if outcome == "shadow":
        would = data.get("would_status")
        return int(would) if isinstance(would, int) and 0 <= would <= 4 else 2
    return EXIT_BY_OUTCOME.get(outcome, 2)


def cmd_passport(args: argparse.Namespace) -> int:
    gw = Gateway(args.base_url, api_key=args.api_key, timeout=args.timeout)
    try:
        code, text = gw.request("GET", f"{gw.base_url}/v4/passport")
    except ConnectionError as exc:
        print(f"ERROR {exc}", file=sys.stderr)
        return 2
    if code != 200:
        print(f"ERROR passport failed ({code}): {text.strip()!r}", file=sys.stderr)
        return 2
    if args.json:
        print(text.strip())
        return 0
    try:
        d = json.loads(text)
    except ValueError:
        print(f"ERROR passport returned invalid JSON: {text.strip()!r}", file=sys.stderr)
        return 2
    print(f"product:        {d.get('product')}")
    print(f"engine_mode:    {d.get('engine_mode')}  rollout_mode: {d.get('rollout_mode')}")
    print(f"parity_halted:  {d.get('parity_halted')}  circuit_open: {d.get('circuit_open')}  "
          f"conservation_ok: {d.get('conservation_ok')}")
    print(f"remaining:      {d.get('remaining_minor')} minor")
    print(f"escrowed:       {d.get('escrowed_minor')} minor")
    print(f"quarantined:    {d.get('quarantined')} minor")
    print(f"settled:        {d.get('settled_minor')} minor")
    print(f"daily_cap:      {d.get('daily_cap_minor')} minor")
    print(f"epoch:          {d.get('epoch')}  wal_seq: {d.get('wal_seq')}  "
          f"ops_remaining: {d.get('ops_remaining')}")
    return 0


def cmd_health(args: argparse.Namespace) -> int:
    url = f"{args.metrics_url.rstrip('/')}/healthz"
    gw = Gateway(args.metrics_url, api_key=args.api_key, timeout=args.timeout)
    try:
        code, text = gw.request("GET", url)
    except ConnectionError as exc:
        print(f"UNHEALTHY {exc}", file=sys.stderr)
        return 1
    if code == 200 and text.strip() == "ok":
        print("ok")
        return 0
    print(f"UNHEALTHY healthz responded {code}: {text.strip()!r} "
          "(503 usually means parity_halted)", file=sys.stderr)
    return 1


def cmd_sign_cosign(args: argparse.Namespace) -> int:
    secret = args.secret or os.environ.get("PROOFLOCK_COSIGN_HMAC_KEY")
    if not secret:
        args.parser.error(
            "cosign secret required: pass --secret or set $PROOFLOCK_COSIGN_HMAC_KEY")
    if args.amount_minor is not None and args.amount is not None:
        args.parser.error("give only one of --amount-minor or --amount")
    if args.amount_minor is None and args.amount is None:
        args.parser.error("one of --amount-minor or --amount is required")
    try:
        amount_minor = args.amount_minor if args.amount_minor is not None \
            else to_minor(args.amount)
    except ValueError as exc:
        args.parser.error(str(exc))
    proof = sign_cosign(
        secret,
        intent_id=args.intent_id,
        amount_minor=amount_minor,
        epoch=args.epoch,
        expires_at_ts=args.expires_at_ts,
        nonce=args.nonce,
        vault_id=args.vault_id,
        domain_id=args.domain_id,
    )
    print(json.dumps(proof, indent=2))
    return 0


# --------------------------------------------------------------------------
# Argument wiring
# --------------------------------------------------------------------------

def add_common(parser: argparse.ArgumentParser, suppress_defaults: bool = False) -> None:
    # suppress_defaults is used on subparsers so top-level values (given before
    # the subcommand, e.g. `prooflock --base-url X authorize ...`) are not
    # clobbered by subparser defaults, while `prooflock authorize --base-url X`
    # keeps working too.
    base_default = argparse.SUPPRESS if suppress_defaults else os.environ.get(
        "PROOFLOCK_BASE_URL", "http://localhost:8080")
    api_default = argparse.SUPPRESS if suppress_defaults else (
        os.environ.get("PROOFLOCK_API_KEY") or None)
    timeout_default = argparse.SUPPRESS if suppress_defaults else 10.0
    parser.add_argument("--base-url", default=base_default,
                        help="gateway base URL (default $PROOFLOCK_BASE_URL or http://localhost:8080)")
    parser.add_argument("--api-key", default=api_default,
                        help="optional Bearer token (sent if set/provided)")
    parser.add_argument("--timeout", type=float, default=timeout_default,
                        help="seconds (default 10)")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="prooflock",
        description="ProofLock Gate CLI — ask before you move money.",
        epilog="Exit codes (authorize): 0 settled · 1 denied · 2 error · "
               "3 require-cosign · 4 circuit-open. Fail closed on any doubt.")
    add_common(parser)
    sub = parser.add_subparsers(dest="command", required=True)

    p_auth = sub.add_parser("authorize", help="evaluate one spending intent")
    add_common(p_auth, suppress_defaults=True)
    p_auth.add_argument("--intent-id", default=None,
                        help="stable unique id per payment attempt (auto-generated if omitted)")
    p_auth.add_argument("--customer-id", default="default",
                        help="customer id (default: default)")
    amt = p_auth.add_argument_group("amount (exactly one)")
    amt.add_argument("--amount-minor", type=int, default=None,
                     help="amount in minor units (e.g. 6500 for $65.00)")
    amt.add_argument("--amount", default=None,
                     help="major-unit amount, converted exactly (e.g. 65.00)")
    cos = p_auth.add_argument_group("cosign proof (all five, or none)")
    cos.add_argument("--cosign-amount-minor", type=int, default=None)
    cos.add_argument("--cosign-epoch", type=int, default=None)
    cos.add_argument("--cosign-expires-at-ts", type=int, default=None)
    cos.add_argument("--cosign-nonce", type=int, default=None)
    cos.add_argument("--cosign-sig-hex", default=None)
    p_auth.add_argument("--json", action="store_true", help="print raw JSON response")
    p_auth.add_argument("--auto-up", action="store_true",
                        help="zero-config: start the local gateway stack first if it is not reachable")
    p_auth.add_argument("--wait-seconds", type=float, default=120.0,
                        help="max seconds to wait for an auto-started gateway (default 120)")
    p_auth.set_defaults(func=cmd_authorize, parser=p_auth)

    p_pp = sub.add_parser("passport", help="show live vault snapshot")
    add_common(p_pp, suppress_defaults=True)
    p_pp.add_argument("--json", action="store_true")
    p_pp.set_defaults(func=cmd_passport, parser=p_pp)

    p_h = sub.add_parser("health", help="check gateway healthz (metrics port)")
    add_common(p_h, suppress_defaults=True)
    p_h.add_argument("--metrics-url", default=os.environ.get(
        "PROOFLOCK_METRICS_URL") or derive_metrics_url(
            os.environ.get("PROOFLOCK_BASE_URL", "http://localhost:8080")),
        help="metrics base URL (default $PROOFLOCK_METRICS_URL or derived :9090)")
    p_h.set_defaults(func=cmd_health, parser=p_h)

    p_up = sub.add_parser("up", help="start the local gateway stack if it is not already running")
    add_common(p_up, suppress_defaults=True)
    p_up.add_argument("--repo-root", default=None,
                      help="checkout root containing deploy/docker-compose.yml (default: search upward from cwd)")
    p_up.add_argument("--wait-seconds", type=float, default=120.0,
                      help="max seconds to wait for readiness (default 120)")
    p_up.set_defaults(func=cmd_up, parser=p_up)

    p_down = sub.add_parser("down", help="stop the local gateway stack (keeps data volumes)")
    add_common(p_down, suppress_defaults=True)
    p_down.add_argument("--repo-root", default=None,
                        help="checkout root containing deploy/docker-compose.yml (default: search upward from cwd)")
    p_down.set_defaults(func=cmd_down, parser=p_down)

    p_sign = sub.add_parser("sign-cosign", help="sign a cosign proof for local dev/testing")
    p_sign.add_argument("--secret", default=None,
                        help="HMAC secret (or set $PROOFLOCK_COSIGN_HMAC_KEY); "
                             "production signing belongs in your approval service")
    p_sign.add_argument("--intent-id", required=True)
    p_sign.add_argument("--amount-minor", type=int, default=None)
    p_sign.add_argument("--amount", default=None, help="e.g. 65.00 (converted exactly)")
    p_sign.add_argument("--epoch", type=int, required=True)
    p_sign.add_argument("--expires-at-ts", type=int, required=True)
    p_sign.add_argument("--nonce", type=int, required=True)
    p_sign.add_argument("--vault-id", type=int, default=1001)
    p_sign.add_argument("--domain-id", type=int, default=1)
    p_sign.set_defaults(func=cmd_sign_cosign, parser=p_sign)

    return parser


def main(argv: Optional[list[str]] = None) -> int:
    args = build_parser().parse_args(argv)
    return int(args.func(args))


if __name__ == "__main__":
    raise SystemExit(main())
