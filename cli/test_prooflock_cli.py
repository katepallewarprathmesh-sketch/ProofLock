"""CLI tests: run cli/prooflock.py against a stub gateway, check exit codes.

Run from the repo root:  python3 -m unittest discover -s cli -v
"""

import hashlib
import hmac
import json
import struct
import subprocess
import sys
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

CLI = Path(__file__).resolve().parent / "prooflock.py"


class _StubHandler(BaseHTTPRequestHandler):
    last_body = {}

    def log_message(self, *args):
        pass

    def _send(self, code, body, content_type="application/json"):
        raw = body.encode("utf-8") if isinstance(body, str) else body
        self.send_response(code)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def do_GET(self):
        if self.path == "/v4/passport":
            self._send(200, json.dumps({
                "product": "ProofLock Gate v4.1", "engine_mode": "parity-only",
                "rollout_mode": "cosign", "parity_halted": False,
                "circuit_open": False, "conservation_ok": True,
                "remaining_minor": 79000, "escrowed_minor": 6500,
                "quarantined": 8000, "settled_minor": 6500,
                "daily_cap_minor": 100000, "epoch": 1, "wal_seq": 4,
                "ops_remaining": 5,
            }))
        elif self.path == "/healthz":
            self._send(200, "ok", "text/plain")
        else:
            self._send(404, "not found", "text/plain")

    def do_POST(self):
        length = int(self.headers.get("Content-Length", "0"))
        body = json.loads(self.rfile.read(length) or b"{}")
        type(self).last_body = body
        intent = str(body.get("intent_id", ""))
        if intent.startswith("cosign"):
            return self._send(202, json.dumps(
                {"status": "REQUIRE_HUMAN_COSIGN", "fraud_cls": 1, "burst_cls": 0}))
        if intent.startswith("deny"):
            return self._send(403, "DENY_HARD_POLICY", "text/plain")
        if intent.startswith("circuit"):
            return self._send(503, "CIRCUIT_OPEN: quarantine threshold exceeded",
                              "text/plain")
        return self._send(200, json.dumps(
            {"status": "SETTLED", "wal_seq": 5, "remaining_minor": 93500}))


class CliTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = ThreadingHTTPServer(("127.0.0.1", 0), _StubHandler)
        cls.base = f"http://127.0.0.1:{cls.server.server_address[1]}"
        threading.Thread(target=cls.server.serve_forever, daemon=True).start()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()

    def run_cli(self, *args):
        return subprocess.run(
            [sys.executable, str(CLI), *args, "--base-url", self.base]
            if args and args[0] in ("authorize", "passport", "up")
            else [sys.executable, str(CLI), *args],
            capture_output=True, text=True, timeout=30)

    def test_authorize_settled_exit_0(self):
        r = self.run_cli("authorize", "--intent-id", "ok-1", "--customer-id", "cust_9",
                         "--amount-minor", "6500")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("SETTLED", r.stdout)
        self.assertEqual(_StubHandler.last_body["amount_minor"], 6500)

    def test_authorize_amount_conversion(self):
        r = self.run_cli("authorize", "--intent-id", "ok-2", "--customer-id", "cust_9",
                         "--amount", "65.00")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(_StubHandler.last_body["amount_minor"], 6500)

    def test_authorize_exit_codes(self):
        cases = [
            (("authorize", "--intent-id", "deny-1", "--customer-id", "c",
              "--amount-minor", "100"), 1, "DENY_HARD_POLICY"),
            (("authorize", "--intent-id", "cosign-1", "--customer-id", "c",
              "--amount-minor", "100"), 3, "REQUIRE_HUMAN_COSIGN"),
            (("authorize", "--intent-id", "circuit-1", "--customer-id", "c",
              "--amount-minor", "100"), 4, "CIRCUIT_OPEN"),
        ]
        for argv, expected_code, needle in cases:
            with self.subTest(argv=argv[1:3]):
                r = self.run_cli(*argv)
                self.assertEqual(r.returncode, expected_code, r.stdout + r.stderr)
                self.assertIn(needle, r.stdout)

    def test_authorize_json(self):
        r = self.run_cli("authorize", "--intent-id", "ok-3", "--customer-id", "c",
                         "--amount-minor", "100", "--json")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(json.loads(r.stdout)["status"], "SETTLED")

    def test_up_noop_when_reachable(self):
        r = self.run_cli("up")
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn("already running", r.stdout)

    def test_authorize_auto_up(self):
        r = self.run_cli(
            "authorize", "--auto-up", "--intent-id", "ok-auto",
            "--customer-id", "cust_9", "--amount", "65.00")
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn("already running", r.stdout)
        self.assertIn("SETTLED", r.stdout)
        self.assertEqual(_StubHandler.last_body["amount_minor"], 6500)

    def test_authorize_zero_overhead_defaults(self):
        r = self.run_cli("authorize", "--auto-up", "--amount", "65.00")
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn("already running", r.stdout)
        self.assertIn("SETTLED", r.stdout)
        self.assertEqual(_StubHandler.last_body["customer_id"], "default")
        self.assertTrue(_StubHandler.last_body["intent_id"].startswith("intent-"))
        self.assertEqual(_StubHandler.last_body["amount_minor"], 6500)

    def test_passport(self):
        r = self.run_cli("passport")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("conservation_ok: True", r.stdout)
        self.assertIn("remaining:", r.stdout)

    def test_health(self):
        r = self.run_cli("health", "--metrics-url", self.base)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn("ok", r.stdout)

    def test_sign_cosign(self):
        r = self.run_cli(
            "sign-cosign", "--secret", "test-secret", "--intent-id", "refund_42",
            "--amount-minor", "6500", "--epoch", "3",
            "--expires-at-ts", "1893456000", "--nonce", "77")
        self.assertEqual(r.returncode, 0, r.stderr)
        proof = json.loads(r.stdout)

        intent_hash = struct.unpack(
            "<Q", hashlib.sha256(b"refund_42").digest()[:8])[0]
        msg = struct.pack("<QBQQQQQ", 1001, 1, 3, intent_hash, 6500, 1893456000, 77)
        expected = hmac.new(b"test-secret", msg, hashlib.sha256).hexdigest()
        self.assertEqual(proof["sig_hex"], expected)
        self.assertEqual(proof["cosign_nonce"], 77)
        self.assertEqual(proof["amount_minor"], 6500)


if __name__ == "__main__":
    unittest.main()
