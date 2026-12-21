"""ProofLock Gate client for Python — zero dependencies (stdlib only).

Ask ProofLock *before* you move money: it evaluates a PLK4 spending intent
against the verified vault (daily cap, per-action cap, velocity, Boros ML
risk heads, quarantine circuit breaker) and only then should your code call
the upstream (Stripe/Razorpay/your ledger).

Quick start::

    from prooflock import ProofLockClient, to_minor

    client = ProofLockClient()  # http://localhost:8080 (or $PROOFLOCK_BASE_URL)
    decision = client.authorize(
        intent_id="refund_42",            # stable, unique per payment attempt
        customer_id="cust_9",
        amount_minor=to_minor("65.00"),   # $65.00 in cents — never float money
    )
    if decision.allowed:
        charge_customer(...)              # only now is it safe to move funds
    elif decision.needs_cosign:
        queue_for_slack_approval(decision)

Zero-overhead form (intent auto-generated, amount auto-converted)::

    client.authorize_or_raise(amount="65.00")   # that's it

Zero-config local dev (auto-starts the gateway stack via docker compose
when run inside a ProofLock checkout, otherwise just connects)::

    client = ProofLockClient.managed_local()    # or ensure_local_gateway()

Underneath, ProofLock runs Anthropic's Rattle verified kernel — you never
touch Rattle specs/proofs/Bazel; the gateway + this client handle it all.

Requirements: Python 3.9+. Copy this single file into your project, or add
``sdk/python`` to your path. No pip install needed.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import shutil
import struct
import subprocess
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
from contextlib import contextmanager
from dataclasses import dataclass
from decimal import Decimal, InvalidOperation
from pathlib import Path
from typing import Any, Optional, Union

__all__ = [
    "ProofLockClient",
    "Decision",
    "Passport",
    "CosignProof",
    "ProofLockError",
    "ProofLockDenied",
    "CosignRequired",
    "CircuitOpen",
    "to_minor",
    "sign_cosign",
    "find_compose_file",
    "ensure_local_gateway",
    "managed_local_gateway",
]

__version__ = "0.1.0"


class ProofLockError(Exception):
    """Transport failure, malformed response, or unexpected gateway state."""

    def __init__(self, message: str, *, status_code: Optional[int] = None,
                 body: Optional[str] = None, decision: Optional["Decision"] = None) -> None:
        super().__init__(message)
        self.status_code = status_code
        self.body = body
        self.decision = decision


class ProofLockDenied(ProofLockError):
    """Gateway denied the intent (hard policy). Do not move funds."""


class CosignRequired(ProofLockError):
    """Gateway requires a single-use human CosignProof before settling."""

    def __init__(self, message: str, decision: "Decision") -> None:
        super().__init__(message, status_code=decision.status_code, decision=decision)
        self.fraud_cls = decision.fraud_cls
        self.burst_cls = decision.burst_cls


class CircuitOpen(ProofLockError):
    """Quarantine circuit breaker is open (>=30% quarantined). Fail closed."""


def to_minor(value: Union[str, int, Decimal], exponent: int = 2) -> int:
    """Convert a major-unit amount to minor units without float error.

    >>> to_minor("65.00"), to_minor("0.01"), to_minor(7)
    (6500, 1, 700)
    """
    try:
        amount = value if isinstance(value, Decimal) else Decimal(str(value))
    except InvalidOperation as exc:
        raise ValueError(f"invalid amount: {value!r}") from exc
    if amount < 0:
        raise ValueError("amount must not be negative")
    scaled = amount * (10 ** exponent)
    if scaled != scaled.to_integral_value():
        raise ValueError(f"{value!r} has more than {exponent} decimal places")
    return int(scaled)


@dataclass(frozen=True)
class CosignProof:
    """Single-use human approval, bound to (vault, epoch, intent, amount, expiry, nonce)."""

    amount_minor: int
    epoch: int
    expires_at_ts: int
    cosign_nonce: int
    sig_hex: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "amount_minor": self.amount_minor,
            "epoch": self.epoch,
            "expires_at_ts": self.expires_at_ts,
            "cosign_nonce": self.cosign_nonce,
            "sig_hex": self.sig_hex,
        }


def sign_cosign(secret: Union[str, bytes], *, intent_id: str, amount_minor: int,
                epoch: int, expires_at_ts: int, nonce: int,
                vault_id: int = 1001, domain_id: int = 1) -> CosignProof:
    """Sign a CosignProof exactly as the gateway verifies it (dev/test helper).

    The HMAC-SHA256 message is the 49-byte little-endian tuple
    ``(vault_id u64, domain_id u8, epoch u64, intent_hash u64, amount u64,
    expires_at u64, nonce u64)`` where ``intent_hash`` is the first 8 bytes
    (little-endian) of ``sha256(intent_id)``. In production the signing key
    lives in your approval service (Slack bot), never in the agent/browser.
    """
    key = secret.encode("utf-8") if isinstance(secret, str) else secret
    intent_hash = struct.unpack(
        "<Q", hashlib.sha256(intent_id.encode("utf-8")).digest()[:8])[0]
    msg = struct.pack("<QBQQQQQ", vault_id, domain_id, epoch, intent_hash,
                      amount_minor, expires_at_ts, nonce)
    sig = hmac.new(key, msg, hashlib.sha256).hexdigest()
    return CosignProof(amount_minor=amount_minor, epoch=epoch,
                       expires_at_ts=expires_at_ts, cosign_nonce=nonce, sig_hex=sig)


@dataclass(frozen=True)
class Decision:
    """Result of one ``/v4/egress`` evaluation. Check ``allowed`` before moving funds."""

    status_code: int
    outcome: str  # settled | shadow | require_cosign | denied | circuit_open | error
    status: Optional[str] = None
    wal_seq: Optional[int] = None
    remaining_minor: Optional[int] = None
    fraud_cls: Optional[int] = None
    burst_cls: Optional[int] = None
    would_status: Optional[int] = None  # shadow mode only (PLK4 status it *would* return)
    mode: Optional[str] = None
    body_text: str = ""

    @property
    def allowed(self) -> bool:
        """True only when the gateway actually SETTLED the intent."""
        return self.outcome == "settled"

    @property
    def needs_cosign(self) -> bool:
        return self.outcome == "require_cosign"

    @property
    def is_shadow(self) -> bool:
        return self.outcome == "shadow"

    @classmethod
    def from_response(cls, status_code: int, body_text: str) -> "Decision":
        data: dict[str, Any] = {}
        try:
            parsed = json.loads(body_text) if body_text.strip() else {}
            if isinstance(parsed, dict):
                data = parsed
        except (ValueError, TypeError):
            pass

        def _int(key: str) -> Optional[int]:
            val = data.get(key)
            return val if isinstance(val, int) else None

        if data.get("mode") == "shadow":
            outcome = "shadow"
        elif status_code == 202:
            outcome = "require_cosign"
        elif status_code == 200 and str(data.get("status", "")).upper() == "SETTLED":
            outcome = "settled"
        elif status_code == 403:
            outcome = "denied"
        elif status_code == 503 and "CIRCUIT" in body_text.upper():
            outcome = "circuit_open"
        else:
            outcome = "error"

        return cls(
            status_code=status_code,
            outcome=outcome,
            status=data.get("status") or (body_text.strip() or None),
            wal_seq=_int("wal_seq"),
            remaining_minor=_int("remaining_minor"),
            fraud_cls=_int("fraud_cls"),
            burst_cls=_int("burst_cls"),
            would_status=_int("would_status"),
            mode=data.get("mode"),
            body_text=body_text,
        )


@dataclass(frozen=True)
class Passport:
    """Live vault snapshot from ``GET /v4/passport`` (the "proof passport")."""

    raw: dict[str, Any]
    product: Optional[str] = None
    engine_mode: Optional[str] = None
    rollout_mode: Optional[str] = None
    parity_halted: bool = False
    circuit_open: bool = False
    conservation_ok: bool = False
    remaining_minor: Optional[int] = None
    escrowed_minor: Optional[int] = None
    quarantined_minor: Optional[int] = None
    settled_minor: Optional[int] = None
    daily_cap_minor: Optional[int] = None
    epoch: Optional[int] = None
    wal_seq: Optional[int] = None
    ops_remaining: Optional[int] = None

    @property
    def healthy(self) -> bool:
        return not self.parity_halted and self.conservation_ok and not self.circuit_open

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "Passport":
        def _int(key: str) -> Optional[int]:
            val = data.get(key)
            return val if isinstance(val, int) else None

        return cls(
            raw=data,
            product=data.get("product"),
            engine_mode=data.get("engine_mode"),
            rollout_mode=data.get("rollout_mode"),
            parity_halted=bool(data.get("parity_halted", False)),
            circuit_open=bool(data.get("circuit_open", False)),
            conservation_ok=bool(data.get("conservation_ok", False)),
            remaining_minor=_int("remaining_minor"),
            escrowed_minor=_int("escrowed_minor"),
            quarantined_minor=_int("quarantined"),
            settled_minor=_int("settled_minor"),
            daily_cap_minor=_int("daily_cap_minor"),
            epoch=_int("epoch"),
            wal_seq=_int("wal_seq"),
            ops_remaining=_int("ops_remaining"),
        )


class ProofLockClient:
    """Thin, dependency-free client for the ProofLock Gate HTTP API."""

    def __init__(self, base_url: Optional[str] = None, *,
                 api_key: Optional[str] = None,
                 metrics_url: Optional[str] = None,
                 timeout: float = 10.0) -> None:
        self.base_url = (
            base_url or os.environ.get("PROOFLOCK_BASE_URL")
            or "http://localhost:8080"
        ).rstrip("/")
        self.api_key = api_key if api_key is not None else (
            os.environ.get("PROOFLOCK_API_KEY") or None)
        self.metrics_url = (
            metrics_url or os.environ.get("PROOFLOCK_METRICS_URL")
            or self._derive_metrics_url(self.base_url))
        self.timeout = timeout

    @staticmethod
    def _derive_metrics_url(base_url: str) -> str:
        parsed = urllib.parse.urlparse(base_url)
        host = parsed.hostname or "localhost"
        scheme = parsed.scheme or "http"
        return f"{scheme}://{host}:9090"

    # -- transport ---------------------------------------------------------
    def _request(self, method: str, url: str,
                 payload: Optional[dict[str, Any]] = None) -> tuple[int, str]:
        data = json.dumps(payload).encode("utf-8") if payload is not None else None
        headers = {"Accept": "application/json", "User-Agent": f"prooflock-python/{__version__}"}
        if data is not None:
            headers["Content-Type"] = "application/json"
        if self.api_key:
            headers["Authorization"] = f"Bearer {self.api_key}"
        req = urllib.request.Request(url, data=data, headers=headers, method=method)
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                return resp.status, resp.read().decode("utf-8", "replace")
        except urllib.error.HTTPError as exc:  # gateway answered with an error status
            return exc.code, exc.read().decode("utf-8", "replace")
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            raise ProofLockError(f"cannot reach ProofLock at {url}: {exc}") from exc

    # -- API ---------------------------------------------------------------
    def authorize(self, intent_id: Optional[str] = None, customer_id: str = "default",
                  amount_minor: Optional[int] = None, *,
                  amount: Union[str, int, Decimal, None] = None,
                  cosign: Optional[CosignProof] = None) -> Decision:
        """Evaluate one spending intent. Never raises for gateway rejections —
        inspect the returned :class:`Decision` (``allowed``/``needs_cosign``) or
        use :meth:`authorize_or_raise`. Raises :class:`ProofLockError` only on
        transport failures.

        Zero-overhead form: ``authorize(amount="65.00")`` — intent_id is
        auto-generated and customer_id defaults to ``"default"`` when omitted.
        Give exactly one of ``amount_minor`` (int, minor units) or ``amount``
        (major units like ``"65.00"``, converted exactly). For payments you
        may retry, pass a stable ``intent_id`` explicitly."""
        if amount_minor is not None and amount is not None:
            raise ValueError("give only one of amount_minor / amount")
        if amount_minor is None:
            if amount is None:
                raise ValueError(
                    "amount_minor (minor units) or amount (major units, e.g. '65.00') is required")
            amount_minor = to_minor(amount)
        if not isinstance(amount_minor, int) or isinstance(amount_minor, bool) \
                or amount_minor <= 0:
            raise ValueError("amount_minor must be a positive int (minor units, e.g. cents)")
        if not intent_id:
            intent_id = f"intent-{uuid.uuid4().hex}"
        payload: dict[str, Any] = {
            "intent_id": intent_id,
            "customer_id": customer_id,
            "amount_minor": amount_minor,
        }
        if cosign is not None:
            payload["cosign"] = cosign.to_dict()
        code, text = self._request("POST", f"{self.base_url}/v4/egress", payload)
        return Decision.from_response(code, text)

    def authorize_or_raise(self, intent_id: Optional[str] = None,
                           customer_id: str = "default",
                           amount_minor: Optional[int] = None, *,
                           amount: Union[str, int, Decimal, None] = None,
                           cosign: Optional[CosignProof] = None) -> Decision:
        """Fail-closed helper: returns only on SETTLED (or a shadow dry-run that
        *would* settle); raises CosignRequired / ProofLockDenied / CircuitOpen
        otherwise. Call your upstream only after this returns.
        Zero-overhead form: ``authorize_or_raise(amount="65.00")``."""
        decision = self.authorize(intent_id, customer_id, amount_minor,
                                  amount=amount, cosign=cosign)
        if decision.allowed:
            return decision
        if decision.is_shadow:
            if decision.would_status == 0:
                return decision
            raise ProofLockDenied(
                f"shadow dry-run would deny (status {decision.would_status}); "
                "no funds would move", decision=decision)
        if decision.needs_cosign:
            raise CosignRequired(
                "human cosign required before this intent can settle", decision)
        if decision.outcome == "denied":
            raise ProofLockDenied("denied by ProofLock hard policy", decision=decision)
        if decision.outcome == "circuit_open":
            raise CircuitOpen("quarantine circuit breaker is open", decision=decision)
        raise ProofLockError(
            f"unexpected gateway response ({decision.status_code}): {decision.body_text!r}",
            status_code=decision.status_code, body=decision.body_text, decision=decision)

    def passport(self) -> Passport:
        """Fetch the live vault snapshot (conservation, caps, circuit state)."""
        code, text = self._request("GET", f"{self.base_url}/v4/passport")
        if code != 200:
            raise ProofLockError(f"passport failed ({code}): {text!r}",
                                 status_code=code, body=text)
        try:
            data = json.loads(text)
        except ValueError as exc:
            raise ProofLockError(f"passport returned invalid JSON: {text!r}") from exc
        if not isinstance(data, dict):
            raise ProofLockError(f"passport returned unexpected payload: {text!r}")
        return Passport.from_dict(data)

    def health(self) -> bool:
        """True when the gateway metrics port reports ``ok`` (not parity-halted)."""
        try:
            code, text = self._request("GET", f"{self.metrics_url}/healthz")
        except ProofLockError:
            return False
        return code == 200 and text.strip() == "ok"

    @classmethod
    def managed_local(cls, base_url: Optional[str] = None, **kwargs: Any) -> "ProofLockClient":
        """Zero-config local client: connects to the gateway, auto-starting the
        local docker-compose stack first if needed (inside a ProofLock
        checkout). The stack is left running for reuse. See
        :func:`ensure_local_gateway`."""
        return ensure_local_gateway(base_url, **kwargs)

    def __enter__(self) -> "ProofLockClient":
        return self

    def __exit__(self, *exc: object) -> None:
        return None


# ---------------------------------------------------------------------------
# Zero-overhead local gateway bring-up (dev convenience; production servers
# should run the gateway as a managed service instead).
# ---------------------------------------------------------------------------

def find_compose_file(start: Union[str, Path, None] = None) -> Optional[Path]:
    """Find ``deploy/docker-compose.yml`` walking up from ``start`` (or cwd),
    honouring ``$PROOFLOCK_COMPOSE_FILE`` when set."""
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


def _gateway_reachable(client: "ProofLockClient") -> bool:
    try:
        client.passport()
        return True
    except ProofLockError:
        return False


def ensure_local_gateway(base_url: Optional[str] = None, *,
                         repo_root: Union[str, Path, None] = None,
                         timeout_s: float = 120.0, poll_s: float = 2.0) -> "ProofLockClient":
    """Return a ready client, auto-starting the local stack if necessary.

    If the gateway already answers, this is a no-op. Otherwise it locates
    ``deploy/docker-compose.yml`` above the current directory (or under
    ``repo_root``), runs ``docker compose up -d --build``, and waits for
    ``/v4/passport`` to respond. Raises :class:`ProofLockError` with the
    manual command to run when docker/compose is unavailable — never
    silently pretends authorization succeeded.
    """
    client = ProofLockClient(base_url)
    if _gateway_reachable(client):
        return client
    shown = base_url or os.environ.get("PROOFLOCK_BASE_URL") or client.base_url
    compose = find_compose_file(repo_root)
    if compose is None:
        raise ProofLockError(
            f"ProofLock gateway is not reachable at {shown} and no "
            f"deploy/docker-compose.yml was found above {Path.cwd()}. "
            "Start it with: cd deploy && docker compose up --build "
            "(or set PROOFLOCK_BASE_URL / PROOFLOCK_COMPOSE_FILE).")
    if shutil.which("docker") is None:
        raise ProofLockError(
            f"ProofLock gateway is not reachable at {shown} and docker was "
            "not found on PATH. Install Docker, or start the gateway "
            f"manually: docker compose -f {compose} up --build")
    try:
        proc = subprocess.run(
            ["docker", "compose", "-f", str(compose), "up", "-d", "--build"],
            capture_output=True, text=True, timeout=900)
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise ProofLockError(f"docker compose up could not run: {exc}") from exc
    if proc.returncode != 0:
        tail = (proc.stderr or proc.stdout or "").strip()[-500:]
        raise ProofLockError(
            f"docker compose up failed ({proc.returncode}): {tail}")
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        if _gateway_reachable(client):
            return client
        time.sleep(poll_s)
    raise ProofLockError(
        f"gateway did not become reachable at {shown} within {timeout_s:.0f}s "
        f"after docker compose up (file: {compose}). "
        f"Check: docker compose -f {compose} logs prooflock-gate")


@contextmanager
def managed_local_gateway(base_url: Optional[str] = None, **kwargs: Any):
    """Context manager yielding a ready local client (stack left running)."""
    yield ensure_local_gateway(base_url, **kwargs)
