// Tests for the zero-dependency Node client (node:test + stub gateway).
// Run from the repo root:  node --test sdk/node/prooflock.test.mjs

import { test, before, after } from "node:test";
import assert from "node:assert/strict";
import http from "node:http";
import { createHash, createHmac } from "node:crypto";

import {
  ProofLockClient,
  ProofLockDenied,
  CosignRequired,
  CircuitOpen,
  toMinor,
  signCosign,
  ensureLocalGateway,
} from "./prooflock.mjs";

let server;
let client;
let baseUrl;
let lastBody = {};

before(async () => {
  server = http.createServer((req, res) => {
    const send = (code, body, type = "application/json") => {
      res.writeHead(code, { "Content-Type": type });
      res.end(body);
    };
    if (req.method === "GET" && req.url === "/v4/passport") {
      return send(200, JSON.stringify({
        product: "ProofLock Gate v4.1", engine_mode: "parity-only",
        rollout_mode: "cosign", parity_halted: false, circuit_open: false,
        conservation_ok: true, remaining_minor: 79000, escrowed_minor: 6500,
        quarantined: 8000, settled_minor: 6500, daily_cap_minor: 100000,
        epoch: 1, wal_seq: 4, ops_remaining: 5,
      }));
    }
    if (req.method === "GET" && req.url === "/healthz") {
      return send(200, "ok", "text/plain");
    }
    if (req.method === "POST" && req.url === "/v4/egress") {
      let raw = "";
      req.on("data", (chunk) => { raw += chunk; });
      req.on("end", () => {
        const body = JSON.parse(raw || "{}");
        lastBody = body;
        const intent = String(body.intent_id ?? "");
        if (intent.startsWith("shadow-ok")) {
          return send(200, JSON.stringify({ mode: "shadow", would_status: 0, wal_seq: 4 }));
        }
        if (intent.startsWith("shadow")) {
          return send(200, JSON.stringify({ mode: "shadow", would_status: 3, wal_seq: 4 }));
        }
        if (intent.startsWith("cosign")) {
          return send(202, JSON.stringify({
            status: "REQUIRE_HUMAN_COSIGN", fraud_cls: 1, burst_cls: 0,
          }));
        }
        if (intent.startsWith("deny")) return send(403, "DENY_HARD_POLICY", "text/plain");
        if (intent.startsWith("circuit")) {
          return send(503, "CIRCUIT_OPEN: quarantine threshold exceeded", "text/plain");
        }
        return send(200, JSON.stringify({
          status: "SETTLED", wal_seq: 5, remaining_minor: 93500,
        }));
      });
      return;
    }
    return send(404, "not found", "text/plain");
  });
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  baseUrl = `http://127.0.0.1:${server.address().port}`;
  client = new ProofLockClient({ baseUrl, metricsUrl: baseUrl });
});

after(() => server.close());

test("authorize settled", async () => {
  const d = await client.authorize({ intentId: "ok-1", customerId: "cust_9", amountMinor: 6500 });
  assert.equal(d.allowed, true);
  assert.equal(d.outcome, "settled");
  assert.equal(d.walSeq, 5);
  assert.equal(d.remainingMinor, 93500);
});

test("authorizeOrThrow: cosign / deny / circuit", async () => {
  await assert.rejects(
    client.authorizeOrThrow({ intentId: "cosign-1", customerId: "c", amountMinor: 100 }),
    (err) => err instanceof CosignRequired && err.fraudCls === 1 && err.burstCls === 0,
  );
  await assert.rejects(
    client.authorizeOrThrow({ intentId: "deny-1", customerId: "c", amountMinor: 100 }),
    ProofLockDenied,
  );
  await assert.rejects(
    client.authorizeOrThrow({ intentId: "circuit-1", customerId: "c", amountMinor: 100 }),
    CircuitOpen,
  );
});

test("shadow is never reported as allowed", async () => {
  const d = await client.authorize({ intentId: "shadow-1", customerId: "c", amountMinor: 100 });
  assert.equal(d.isShadow, true);
  assert.equal(d.allowed, false);
  assert.equal(d.wouldStatus, 3);
  await assert.rejects(
    client.authorizeOrThrow({ intentId: "shadow-2", customerId: "c", amountMinor: 100 }),
    ProofLockDenied,
  );
  const ok = await client.authorizeOrThrow({ intentId: "shadow-ok-1", customerId: "c", amountMinor: 100 });
  assert.equal(ok.isShadow, true);
  assert.equal(ok.wouldStatus, 0);
});

test("passport + health", async () => {
  const p = await client.passport();
  assert.equal(p.conservation_ok, true);
  assert.equal(p.remaining_minor, 79000);
  assert.equal(p.healthy, true);
  assert.equal(await client.health(), true);
});

test("toMinor exact conversion", () => {
  assert.equal(toMinor("65.00"), 6500);
  assert.equal(toMinor("0.01"), 1);
  assert.equal(toMinor(7), 700);
  assert.equal(toMinor("1.500"), 150);
  assert.throws(() => toMinor("1.005"));
  assert.throws(() => toMinor("-1.00"));
  assert.throws(() => toMinor("abc"));
});

test("signCosign matches gateway 49-byte LE HMAC layout", () => {
  const intentId = "refund_42";
  const intentHash = createHash("sha256").update(intentId, "utf8").digest().readBigUInt64LE(0);
  const msg = Buffer.alloc(49);
  msg.writeBigUInt64LE(1001n, 0);
  msg.writeUInt8(1, 8);
  msg.writeBigUInt64LE(3n, 9);
  msg.writeBigUInt64LE(intentHash, 17);
  msg.writeBigUInt64LE(6500n, 25);
  msg.writeBigUInt64LE(1893456000n, 33);
  msg.writeBigUInt64LE(77n, 41);
  const expected = createHmac("sha256", Buffer.from("test-secret", "utf8")).update(msg).digest("hex");

  const proof = signCosign("test-secret", {
    intentId, amountMinor: 6500, epoch: 3, expiresAtTs: 1893456000, nonce: 77,
  });
  assert.equal(proof.sig_hex, expected);
  assert.deepEqual(Object.keys(proof).sort(),
    ["amount_minor", "cosign_nonce", "epoch", "expires_at_ts", "sig_hex"].sort());
});

test("zero-overhead amount shorthand", async () => {
  const d = await client.authorize({ amount: "65.00" });
  assert.equal(d.allowed, true);
  assert.equal(lastBody.amount_minor, 6500);
  assert.equal(lastBody.customer_id, "default");
  assert.match(lastBody.intent_id, /^intent-[0-9a-f-]{36}$/);
  await assert.rejects(
    client.authorize({ amount: "1.00", amountMinor: 100 }),
    /only one of amountMinor \/ amount/,
  );
  const settled = await client.authorizeOrThrow({ amount: "65.00" });
  assert.equal(settled.allowed, true);
});

test("managedLocal is a no-op when the gateway is up", async () => {
  const viaClass = await ProofLockClient.managedLocal({ baseUrl });
  assert.equal(viaClass.baseUrl, baseUrl);
  const viaHelper = await ensureLocalGateway({ baseUrl });
  assert.equal(viaHelper.baseUrl, baseUrl);
});
