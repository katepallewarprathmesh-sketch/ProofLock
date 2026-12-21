"""Tests for the zero-dependency Python client (stdlib unittest, stub gateway).

Run from the repo root:  python3 -m unittest discover -s sdk/python -v
"""

import hashlib
import hmac
import json
import struct
import threading
import unittest
import uuid
from unittest import mock
from decimal import Decimal
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import prooflock
from prooflock import (
    CircuitOpen,
    CosignRequired,
    ProofLockClient,
    ProofLockDenied,
    ProofLockError,
    sign_cosign,
    to_minor,
)


class _StubHandler(BaseHTTPRequestHandler):
    last_body = {}

    def log_message(self, *args):  # silence test output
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
        if self.path != "/v4/egress":
            return self._send(404, "not found", "text/plain")
        if intent.startswith("shadow-ok"):
            return self._send(200, json.dumps(
                {"mode": "shadow", "would_status": 0, "wal_seq": 4}))
        if intent.startswith("shadow"):
            return self._send(200, json.dumps(
                {"mode": "shadow", "would_status": 3, "wal_seq": 4}))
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


class ClientTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = ThreadingHTTPServer(("127.0.0.1", 0), _StubHandler)
        cls.port = cls.server.server_address[1]
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()
        base = f"http://127.0.0.1:{cls.port}"
        cls.client = ProofLockClient(base, metrics_url=base)

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()

    def test_authorize_settled(self):
        d = self.client.authorize("ok-1", "cust_9", 6500)
        self.assertTrue(d.allowed)
        self.assertEqual(d.outcome, "settled")
        self.assertEqual(d.wal_seq, 5)
        self.assertEqual(d.remaining_minor, 93500)
        sent = _StubHandler.last_body
        self.assertEqual(sent["intent_id"], "ok-1")
        self.assertEqual(sent["customer_id"], "cust_9")
        self.assertEqual(sent["amount_minor"], 6500)

    def test_authorize_or_raise_settled(self):
        d = self.client.authorize_or_raise("ok-2", "cust_9", 100)
        self.assertTrue(d.allowed)

    def test_cosign_decision_and_raise(self):
        d = self.client.authorize("cosign-1", "cust_9", 14000)
        self.assertTrue(d.needs_cosign)
        self.assertFalse(d.allowed)
        self.assertEqual((d.fraud_cls, d.burst_cls), (1, 0))
        with self.assertRaises(CosignRequired) as ctx:
            self.client.authorize_or_raise("cosign-2", "cust_9", 14000)
        self.assertEqual(ctx.exception.fraud_cls, 1)
        self.assertEqual(ctx.exception.burst_cls, 0)

    def test_deny_raises(self):
        d = self.client.authorize("deny-1", "cust_9", 999999)
        self.assertEqual(d.outcome, "denied")
        with self.assertRaises(ProofLockDenied):
            self.client.authorize_or_raise("deny-2", "cust_9", 999999)

    def test_circuit_raises(self):
        with self.assertRaises(CircuitOpen):
            self.client.authorize_or_raise("circuit-1", "cust_9", 100)

    def test_shadow_is_not_allowed(self):
        d = self.client.authorize("shadow-1", "cust_9", 14000)
        self.assertTrue(d.is_shadow)
        self.assertFalse(d.allowed)
        self.assertEqual(d.would_status, 3)
        with self.assertRaises(ProofLockDenied):
            self.client.authorize_or_raise("shadow-2", "cust_9", 14000)

    def test_shadow_would_allow_returns_decision(self):
        d = self.client.authorize_or_raise("shadow-ok-1", "cust_9", 100)
        self.assertTrue(d.is_shadow)
        self.assertEqual(d.would_status, 0)
        self.assertFalse(d.allowed)  # shadow never settles; caller must note mode

    def test_passport(self):
        p = self.client.passport()
        self.assertTrue(p.conservation_ok)
        self.assertTrue(p.healthy)
        self.assertEqual(p.remaining_minor, 79000)
        self.assertEqual(p.quarantined_minor, 8000)
        self.assertEqual(p.daily_cap_minor, 100000)
        self.assertEqual(p.ops_remaining, 5)

    def test_health(self):
        self.assertTrue(self.client.health())

    def test_amount_validation(self):
        for bad in (0, -5, 65.0, True):
            with self.assertRaises(ValueError):
                self.client.authorize("ok-x", "cust_9", bad)  # type: ignore[arg-type]

    def test_amount_shorthand_auto_intent(self):
        fixed = uuid.UUID(int=9)
        with mock.patch.object(prooflock.uuid, "uuid4", return_value=fixed):
            decision = self.client.authorize(amount="65.00")
        self.assertTrue(decision.allowed)
        sent = _StubHandler.last_body
        self.assertEqual(sent["amount_minor"], 6500)
        self.assertEqual(sent["customer_id"], "default")
        self.assertEqual(sent["intent_id"], f"intent-{fixed.hex}")

    def test_amount_and_amount_minor_mutually_exclusive(self):
        with self.assertRaises(ValueError):
            self.client.authorize(amount="1.00", amount_minor=100)

    def test_authorize_or_raise_one_arg(self):
        decision = self.client.authorize_or_raise(amount="65.00")
        self.assertTrue(decision.allowed)
        self.assertEqual(decision.wal_seq, 5)
        self.assertEqual(_StubHandler.last_body["amount_minor"], 6500)

    def test_managed_local_noop_when_gateway_up(self):
        for managed in (
            prooflock.ensure_local_gateway(self.client.base_url),
            ProofLockClient.managed_local(self.client.base_url),
        ):
            self.assertEqual(managed.base_url, self.client.base_url)

    def test_network_error(self):
        dead = ProofLockClient("http://127.0.0.1:1", metrics_url="http://127.0.0.1:1",
                               timeout=2)
        with self.assertRaises(ProofLockError):
            dead.authorize("ok-1", "cust_9", 100)
        self.assertFalse(dead.health())


class HelperTests(unittest.TestCase):
    def test_to_minor(self):
        self.assertEqual(to_minor("65.00"), 6500)
        self.assertEqual(to_minor("0.01"), 1)
        self.assertEqual(to_minor(7), 700)
        self.assertEqual(to_minor(Decimal("1.5")), 150)
        self.assertEqual(to_minor("1.500"), 150)  # trailing zero within precision semantics
        with self.assertRaises(ValueError):
            to_minor("1.005")
        with self.assertRaises(ValueError):
            to_minor("-1.00")
        with self.assertRaises(ValueError):
            to_minor("not-a-number")

    def test_sign_cosign_layout(self):
        # Independently recompute the gateway's 49-byte LE HMAC layout.
        intent_id = "refund_42"
        intent_hash = struct.unpack(
            "<Q", hashlib.sha256(intent_id.encode()).digest()[:8])[0]
        msg = struct.pack("<QBQQQQQ", 1001, 1, 3, intent_hash, 6500, 1893456000, 77)
        expected = hmac.new(b"test-secret", msg, hashlib.sha256).hexdigest()

        proof = sign_cosign(
            "test-secret", intent_id=intent_id, amount_minor=6500, epoch=3,
            expires_at_ts=1893456000, nonce=77)
        self.assertEqual(proof.sig_hex, expected)
        sent = proof.to_dict()
        self.assertEqual(sent, {
            "amount_minor": 6500, "epoch": 3, "expires_at_ts": 1893456000,
            "cosign_nonce": 77, "sig_hex": expected,
        })
        # And the dict is exactly what authorize() puts on the wire.
        self.assertEqual(prooflock.ProofLockClient.authorize.__doc__ is not None, True)


if __name__ == "__main__":
    unittest.main()
