// ProofLock Gate client for Node.js — zero dependencies (global fetch, Node >= 18).
//
// Ask ProofLock *before* you move money: it evaluates a PLK4 spending intent
// against the verified vault (daily cap, per-action cap, velocity, Boros ML
// risk heads, quarantine circuit breaker) and only then should your code call
// the upstream (Stripe/Razorpay/your ledger).
//
// Quick start:
//
//   import { ProofLockClient, toMinor } from "./prooflock.mjs";
//
//   const client = new ProofLockClient(); // http://localhost:8080 or $PROOFLOCK_BASE_URL
//   const decision = await client.authorize({
//     intentId: "refund_42",                 // stable, unique per payment attempt
//     customerId: "cust_9",
//     amountMinor: toMinor("65.00"),         // $65.00 in cents — never float money
//   });
//   if (decision.allowed) await chargeCustomer();        // only now move funds
//   else if (decision.needsCosign) queueForSlack(decision);
//
// Copy this single file into your project, or import it by path. No npm install needed.

import { createHash, createHmac } from "node:crypto";

export class ProofLockError extends Error {
  constructor(message, { statusCode = null, body = null, decision = null } = {}) {
    super(message);
    this.name = this.constructor.name;
    this.statusCode = statusCode;
    this.body = body;
    this.decision = decision;
  }
}

export class ProofLockDenied extends ProofLockError {}
export class CircuitOpen extends ProofLockError {}

export class CosignRequired extends ProofLockError {
  constructor(message, decision) {
    super(message, { statusCode: decision.statusCode, body: decision.bodyText, decision });
    this.fraudCls = decision.fraudCls;
    this.burstCls = decision.burstCls;
  }
}

/**
 * Convert a major-unit amount ("65.00") to minor units (6500) without floats.
 * Throws if the value has more decimal places than `exponent` allows.
 */
export function toMinor(value, exponent = 2) {
  const text = String(value).trim();
  if (!/^\d+(\.\d+)?$/.test(text)) {
    throw new Error(`invalid amount: ${JSON.stringify(value)} (expected e.g. "65.00")`);
  }
  const [whole, frac = ""] = text.split(".");
  if (frac.length > exponent && /[^0]/.test(frac.slice(exponent))) {
    throw new Error(`${JSON.stringify(value)} has more than ${exponent} decimal places`);
  }
  const padded = (frac + "0".repeat(exponent)).slice(0, exponent);
  return Number(BigInt(whole) * 10n ** BigInt(exponent) + BigInt(padded || "0"));
}

/**
 * Sign a CosignProof exactly as the gateway verifies it (dev/test helper).
 * HMAC-SHA256 over the 49-byte little-endian tuple
 * (vault_id u64, domain_id u8, epoch u64, intent_hash u64, amount u64,
 *  expires_at u64, nonce u64); intent_hash = sha256(intentId) first 8 bytes LE.
 * In production the signing key lives in your approval service, never the agent/browser.
 */
export function signCosign(secret, {
  intentId, amountMinor, epoch, expiresAtTs, nonce, vaultId = 1001, domainId = 1,
}) {
  const key = Buffer.isBuffer(secret) ? secret : Buffer.from(String(secret), "utf8");
  const intentHash = createHash("sha256").update(String(intentId), "utf8").digest().readBigUInt64LE(0);
  const msg = Buffer.alloc(49);
  msg.writeBigUInt64LE(BigInt(vaultId), 0);
  msg.writeUInt8(domainId, 8);
  msg.writeBigUInt64LE(BigInt(epoch), 9);
  msg.writeBigUInt64LE(intentHash, 17);
  msg.writeBigUInt64LE(BigInt(amountMinor), 25);
  msg.writeBigUInt64LE(BigInt(expiresAtTs), 33);
  msg.writeBigUInt64LE(BigInt(nonce), 41);
  const sigHex = createHmac("sha256", key).update(msg).digest("hex");
  return {
    amount_minor: amountMinor,
    epoch,
    expires_at_ts: expiresAtTs,
    cosign_nonce: nonce,
    sig_hex: sigHex,
  };
}

/** Classify a raw gateway response into a Decision (see authorize()). */
export function decisionFromResponse(statusCode, bodyText) {
  let data = {};
  try {
    const parsed = bodyText.trim() ? JSON.parse(bodyText) : {};
    if (parsed && typeof parsed === "object" && !Array.isArray(parsed)) data = parsed;
  } catch { /* non-JSON error bodies (DENY_HARD_POLICY, CIRCUIT_OPEN…) */ }
  const intOrNull = (v) => (Number.isInteger(v) ? v : null);

  let outcome;
  if (data.mode === "shadow") outcome = "shadow";
  else if (statusCode === 202) outcome = "require_cosign";
  else if (statusCode === 200 && String(data.status ?? "").toUpperCase() === "SETTLED") outcome = "settled";
  else if (statusCode === 403) outcome = "denied";
  else if (statusCode === 503 && /circuit/i.test(bodyText)) outcome = "circuit_open";
  else outcome = "error";

  return {
    statusCode,
    outcome,
    status: data.status ?? (bodyText.trim() || null),
    walSeq: intOrNull(data.wal_seq),
    remainingMinor: intOrNull(data.remaining_minor),
    fraudCls: intOrNull(data.fraud_cls),
    burstCls: intOrNull(data.burst_cls),
    wouldStatus: intOrNull(data.would_status),
    mode: data.mode ?? null,
    bodyText,
    get allowed() { return this.outcome === "settled"; },
    get needsCosign() { return this.outcome === "require_cosign"; },
    get isShadow() { return this.outcome === "shadow"; },
  };
}

function deriveMetricsUrl(baseUrl) {
  try {
    const url = new URL(baseUrl);
    url.port = "9090";
    url.pathname = "";
    return url.toString().replace(/\/$/, "");
  } catch {
    return "http://localhost:9090";
  }
}

export class ProofLockClient {
  /**
   * @param {object} [options]
   * @param {string} [options.baseUrl] default $PROOFLOCK_BASE_URL or http://localhost:8080
   * @param {string} [options.apiKey] optional; sent as Bearer if set (reference gateway ignores it — useful behind an authenticated proxy)
   * @param {string} [options.metricsUrl] default $PROOFLOCK_METRICS_URL or derived :9090
   * @param {number} [options.timeoutMs=10000]
   * @param {Function} [options.fetchImpl=fetch] injectable for tests
   */
  constructor({ baseUrl, apiKey, metricsUrl, timeoutMs = 10000, fetchImpl = fetch } = {}) {
    this.baseUrl = (baseUrl || process.env.PROOFLOCK_BASE_URL || "http://localhost:8080").replace(/\/$/, "");
    this.apiKey = apiKey ?? (process.env.PROOFLOCK_API_KEY || null);
    this.metricsUrl = (metricsUrl || process.env.PROOFLOCK_METRICS_URL || deriveMetricsUrl(this.baseUrl)).replace(/\/$/, "");
    this.timeoutMs = timeoutMs;
    this._fetch = fetchImpl;
  }

  async #request(method, url, payload = null) {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), this.timeoutMs);
    const headers = { Accept: "application/json", "User-Agent": "prooflock-js/0.1.0" };
    if (payload !== null) headers["Content-Type"] = "application/json";
    if (this.apiKey) headers.Authorization = `Bearer ${this.apiKey}`;
    try {
      const resp = await this._fetch(url, {
        method,
        headers,
        signal: controller.signal,
        ...(payload !== null ? { body: JSON.stringify(payload) } : {}),
      });
      return { statusCode: resp.status, bodyText: await resp.text() };
    } catch (err) {
      const why = err?.name === "AbortError" ? `timed out after ${this.timeoutMs}ms` : (err?.cause?.message || err?.message || String(err));
      throw new ProofLockError(`cannot reach ProofLock at ${url}: ${why}`);
    } finally {
      clearTimeout(timer);
    }
  }

  /**
   * Evaluate one spending intent. Never throws for gateway rejections —
   * inspect the returned decision (`allowed` / `needsCosign` / `isShadow`),
   * or use authorizeOrThrow(). Throws ProofLockError only on transport failure.
   */
  async authorize({ intentId, customerId, amountMinor, cosign = null } = {}) {
    if (!Number.isInteger(amountMinor) || amountMinor <= 0) {
      throw new Error("amountMinor must be a positive integer (minor units, e.g. cents)");
    }
    if (!intentId) throw new Error("intentId is required (stable unique id per payment attempt)");
    const payload = { intent_id: intentId, customer_id: customerId, amount_minor: amountMinor };
    if (cosign) payload.cosign = cosign;
    const { statusCode, bodyText } = await this.#request("POST", `${this.baseUrl}/v4/egress`, payload);
    return decisionFromResponse(statusCode, bodyText);
  }

  /**
   * Fail-closed helper: returns only on SETTLED (or a shadow dry-run that
   * *would* settle); throws CosignRequired / ProofLockDenied / CircuitOpen
   * otherwise. Call your upstream only after this resolves.
   */
  async authorizeOrThrow(args) {
    const decision = await this.authorize(args);
    if (decision.allowed) return decision;
    if (decision.isShadow) {
      if (decision.wouldStatus === 0) return decision;
      throw new ProofLockDenied(
        `shadow dry-run would deny (status ${decision.wouldStatus}); no funds would move`,
        { statusCode: decision.statusCode, body: decision.bodyText, decision });
    }
    if (decision.needsCosign) {
      throw new CosignRequired("human cosign required before this intent can settle", decision);
    }
    if (decision.outcome === "denied") {
      throw new ProofLockDenied("denied by ProofLock hard policy",
        { statusCode: decision.statusCode, body: decision.bodyText, decision });
    }
    if (decision.outcome === "circuit_open") {
      throw new CircuitOpen("quarantine circuit breaker is open",
        { statusCode: decision.statusCode, body: decision.bodyText, decision });
    }
    throw new ProofLockError(
      `unexpected gateway response (${decision.statusCode}): ${JSON.stringify(decision.bodyText)}`,
      { statusCode: decision.statusCode, body: decision.bodyText, decision });
  }

  /** Fetch the live vault snapshot (conservation, caps, circuit state). */
  async passport() {
    const { statusCode, bodyText } = await this.#request("GET", `${this.baseUrl}/v4/passport`);
    if (statusCode !== 200) {
      throw new ProofLockError(`passport failed (${statusCode}): ${JSON.stringify(bodyText)}`,
        { statusCode, body: bodyText });
    }
    let data;
    try { data = JSON.parse(bodyText); } catch {
      throw new ProofLockError(`passport returned invalid JSON: ${JSON.stringify(bodyText)}`);
    }
    return {
      ...data,
      // convenient aliases
      healthy: !data.parity_halted && !!data.conservation_ok && !data.circuit_open,
    };
  }

  /** True when the gateway metrics port reports "ok" (not parity-halted). */
  async health() {
    try {
      const { statusCode, bodyText } = await this.#request("GET", `${this.metricsUrl}/healthz`);
      return statusCode === 200 && bodyText.trim() === "ok";
    } catch {
      return false;
    }
  }
}
