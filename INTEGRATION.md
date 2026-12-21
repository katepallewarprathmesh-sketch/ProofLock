# Integrating ProofLock Gate in minutes

ProofLock is a **spending firewall for autonomous agents built on
Anthropic's Rattle + AnTT**: your code asks “may I move this money?” *before*
it calls Stripe/Razorpay/your ledger, and the gateway answers from the
Rattle-backed formally verified vault (hard daily cap, per-action cap,
velocity window, Boros ML risk heads, quarantine circuit breaker) —
fail-closed on any doubt.

The Rattle specs/proofs/Bazel build are ProofLock maintainers' verification
lane. Integrators use only the gateway/SDK/CLI — no Rattle build, no manual
cent conversion for simple calls, and no intent-ID minting unless you need an
explicit retry-stable ID.

There are three equally easy ways in, all **zero-dependency**. Package
metadata is provided for local installs (`pip install ./sdk/python`,
`npm install ./sdk/node`); copying the single source file also works.

| Path | For whom | Start here |
|---|---|---|
| **Python SDK** | Python backends/jobs | `pip install ./sdk/python` or [`sdk/python/prooflock.py`](sdk/python/prooflock.py) |
| **Node SDK** | Node/TS services | `npm install ./sdk/node` or [`sdk/node/prooflock.mjs`](sdk/node/prooflock.mjs) |
| **CLI** | Terminal, CI, debugging | [`scripts/install.sh`](scripts/install.sh) / [`scripts/install.ps1`](scripts/install.ps1) one-line installers, or [`cli/prooflock.py`](cli/prooflock.py) |
| raw HTTP | Go/Java/etc. | `POST /v4/egress` (below) |

Runnable copy-paste examples: [`examples/python_checkout.py`](examples/python_checkout.py),
[`examples/node_checkout.mjs`](examples/node_checkout.mjs).

---

## 1. Start a local gateway (one command)

```bash
# macOS/Linux (Windows PowerShell: irm https://raw.githubusercontent.com/katepallewarprathmesh-sketch/ProofLock/main/scripts/install.ps1 | iex)
curl -fsSL https://raw.githubusercontent.com/katepallewarprathmesh-sketch/ProofLock/main/scripts/install.sh | bash

cd ProofLock                 # checkout root (or run: python3 cli/prooflock.py up)
prooflock up                 # starts the stack only when the gateway is not reachable
```

This starts Postgres + the HA Go gateway (`PROOFLOCK_ENGINE_MODE=parity-only`, so it
runs anywhere; use `strict-dual` on Linux x86-64 AVX2 for the Rattle primary engine).
Manual alternative: `cd deploy && docker compose up --build`.

| Endpoint | Port | Purpose |
|---|---|---|
| `POST /v4/egress` | 8080 | Evaluate/settle one spending intent |
| `GET /v4/passport` | 8080 | Live vault snapshot (“proof passport”) |
| `GET /healthz`, `/metrics` | 9090 | Health + Prometheus (keep internal) |

Smoke test (fresh vault, $1,000.00/day cap, $150.00/action cap):

```bash
curl -s localhost:8080/v4/passport
curl -s -X POST localhost:8080/v4/egress -H 'Content-Type: application/json' \
  -d '{"intent_id":"refund_smoke_1","customer_id":"cust_9","amount_minor":6500}'
# → {"status":"SETTLED","wal_seq":6,"remaining_minor":93500}
```

Use a **fresh `intent_id` per smoke test** — settled intents are deduped by design.

---

## 2. Python (install locally, then one call)

```bash
pip install ./sdk/python    # from a checkout; or copy sdk/python/prooflock.py into your project
```

```python
from prooflock import ProofLockClient

client = ProofLockClient.managed_local()        # local zero-config auto-start; hosted: ProofLockClient()
client.authorize_or_raise(amount="65.00")       # intent/customer/decimal conversion handled; raises unless settled
charge_customer()                               # reached ONLY when settled
```

For a retryable payment, pass a stable explicit intent (recommended):
`client.authorize_or_raise(intent_id="refund_42", customer_id="cust_9", amount="65.00")`.

`authorize()` (non-raising) returns a `Decision` with `.allowed`,
`.needs_cosign`, `.is_shadow`, `.wal_seq`, `.remaining_minor`, `.fraud_cls`,
`.burst_cls` if you prefer explicit branching.

## 3. Node / TypeScript

```bash
npm install ./sdk/node    # from your project, pointing at this folder; or copy sdk/node/prooflock.mjs
```

```js
import { ProofLockClient } from "prooflock-gate"; // or ./prooflock.mjs when copied

const client = await ProofLockClient.managedLocal(); // local zero-config auto-start; hosted: new ProofLockClient()
await client.authorizeOrThrow({ amount: "65.00" });  // intent/customer/decimal conversion handled
await chargeCustomer(); // only when settled
```

For a retryable payment, pass a stable explicit intent:
`authorizeOrThrow({ intentId: "refund_42", customerId: "cust_9", amount: "65.00" })`.

Plain `authorize({ intentId, customerId, amountMinor, cosign })` returns the
decision object without throwing for gateway rejections. TypeScript users:
the client is dependency-free ESM; add your own `.d.ts` or import as-is with
`allowJs`.

## 4. CLI (terminal & CI)

```bash
prooflock up                                      # start local stack only if needed
prooflock authorize --auto-up --amount 65.00      # zero-overhead: intent + customer default
prooflock authorize --intent-id refund_42 --customer-id cust_9 --amount 65.00
prooflock authorize --intent-id refund_42 --customer-id cust_9 --amount-minor 6500 --json
prooflock passport
prooflock health                                  # metrics port /healthz
prooflock down                                    # stop local stack (keeps data volumes)
```

Omitted intent/customer values default for simple calls; pass a stable
`--intent-id` whenever the same payment may be retried.

`authorize` exit codes (script-friendly): `0` settled · `1` denied ·
`2` error/unreachable · `3` REQUIRE_HUMAN_COSIGN · `4` CIRCUIT_OPEN.
In **shadow mode** the exit code is the *would-be* PLK4 status — see below.

## 5. Any other language: raw HTTP

```http
POST /v4/egress
Content-Type: application/json

{"intent_id":"refund_42","customer_id":"cust_9","amount_minor":6500}
```

Amounts are **integer minor units** (USD cents, INR paise, shares, GPU
credits…) on the wire. Never compute them with floats — the SDKs handle this
for simple calls via `amount="65.00"` / `{ amount: "65.00" }` (exact decimal
parsing), and raw HTTP callers should do the equivalent conversion.

```go
// Go sketch (stdlib only)
body := []byte(`{"intent_id":"refund_42","customer_id":"cust_9","amount_minor":6500}`)
resp, err := http.Post("http://localhost:8080/v4/egress", "application/json", bytes.NewReader(body))
// 200 SETTLED → proceed · 202 REQUIRE_HUMAN_COSIGN → queue approval
// 403 DENY_HARD_POLICY → do not pay · 503 CIRCUIT_OPEN → fail closed, retry later
```

---

## Decision semantics (read this before going live)

| Gateway response | SDK outcome | What your code must do |
|---|---|---|
| `200 {"status":"SETTLED",…}` | `decision.allowed` | Safe to move funds (gateway reference impl settles via the vault) |
| `202 {"status":"REQUIRE_HUMAN_COSIGN", fraud_cls, burst_cls}` | `decision.needs_cosign`, or `CosignRequired` raised | **Stop.** Park for human approval; resubmit later with a valid `cosign` proof (below) |
| `403 DENY_HARD_POLICY` | `denied` / `ProofLockDenied` | Do not pay. Log `intent_id` for audit |
| `503 CIRCUIT_OPEN…` | `circuit_open` / `CircuitOpen` | Fail closed; retry after reconciliation (≥30% of cap quarantined) |
| `503` other (engine/parity halt) | `error` / `ProofLockError` | Fail closed; alert on-call (possible Sev-1 parity halt) |
| `200 {"mode":"shadow","would_status":N}` | `decision.is_shadow` | **Dry-run only — nothing settled.** `would_status` is what *would* happen. Never treat as approval |

Fail-closed rules:

1. **Authorize before the upstream call, every time** — and only charge/train
   the next action after a SETTLED decision (`authorize_or_raise` pattern).
2. **Stable `intent_id` per payment attempt.** Retries of the *same* attempt
   reuse the same ID (the vault dedups settled intents for 90 days); a retry
   must never mint a new ID for the same payment.
3. **Timeouts are denials.** If ProofLock is unreachable, do not pay and
   retry later — that is the whole point of the firewall.
4. **Shadow mode is evaluation, not authorization.** Roll out with
   `PROOFLOCK_ROLLOUT_MODE=shadow`, compare `would_status` against your
   expectations, then switch to `cosign`, then `enforce`.

## Human cosign flow (dev signing helpers included)

1. Boros flags the intent → gateway returns `202 REQUIRE_HUMAN_COSIGN`.
2. Your approval service (e.g. Slack bot) shows the exact amount and records
   a single-use approval: `(vault_id, domain_id, epoch, intent_hash,
   amount_minor, expires_at_ts, nonce)` signed with HMAC-SHA256.
3. Resubmit the **same** `intent_id` with the `cosign` object. Amount tampering,
   expiry, or nonce replay are rejected by the gateway/kernel.

For local development/tests, both SDKs and the CLI can produce a correctly
formatted proof (production signing keys must live only in your approval
service — never in the agent, browser, or client app):

```bash
prooflock sign-cosign --secret "$PROOFLOCK_COSIGN_HMAC_KEY" \
  --intent-id refund_42 --amount 65.00 --epoch 1 \
  --expires-at-ts 1893456000 --nonce 77
# → {"amount_minor":6500,"epoch":1,"expires_at_ts":1893456000,
#    "cosign_nonce":77,"sig_hex":"…"}   # paste into authorize(cosign=…)
```

```python
from prooflock import sign_cosign
proof = sign_cosign(secret, intent_id="refund_42", amount_minor=6500,
                    epoch=1, expires_at_ts=1893456000, nonce=77)
client.authorize_or_raise("refund_42", "cust_9", 6500, cosign=proof)
```

## Configuration

| Setting | Env var | Default |
|---|---|---|
| Gateway base URL | `PROOFLOCK_BASE_URL` | `http://localhost:8080` |
| Metrics URL (health) | `PROOFLOCK_METRICS_URL` | derived `:9090` |
| Optional Bearer token | `PROOFLOCK_API_KEY` | — (see security notes) |
| Rollout mode (gateway) | `PROOFLOCK_ROLLOUT_MODE` | `cosign` (`shadow`/`cosign`/`enforce`) |
| Engine mode (gateway) | `PROOFLOCK_ENGINE_MODE` | `parity-only` (dev) / `strict-dual` (x86-64 prod) |
| Cosign HMAC secret (gateway + local signing) | `PROOFLOCK_COSIGN_HMAC_KEY` | dev placeholder — replace in prod |
| Local compose file (auto-up) | `PROOFLOCK_COMPOSE_FILE` | searched upward from cwd |

## Security notes for production

- The reference gateway holds upstream credentials (e.g. `STRIPE_API_KEY`)
  server-side; your agents/browsers never see them. Keep it that way.
- The reference gateway has **no built-in client authentication**. Put it on a
  private network / behind mTLS or an authenticating proxy (the SDKs’
  optional Bearer token is for such proxies), terminate TLS in front of it,
  and keep the metrics port internal.
- Treat every non-SETTLED response — including network errors and timeouts —
  as “do not pay”.

## Scope notes (honest)

- The **reference gateway is single-vault**: vault/domain/caps are initialized
  at boot (see `gateway/cmd/prooflock-gate/main.go`); `deploy/policy.yaml` is
  the reference policy those values mirror. For multi-tenant deployments,
  initialize one vault per tenant/domain at boot (or extend the gateway) —
  the client SDKs stay the same.
- **Rattle is the foundation, not an integrator dependency:** `kernel-rattle/` specs/proofs are maintained inside ProofLock; applications integrate through the gateway/SDK/CLI only.
- Amounts are integer minor units in a single vault currency per deployment.
- The live demo at https://prooflock-two.vercel.app is a client-side
  simulator of this exact protocol — useful for exploring outcomes, but the
  gateway above is the real enforcement point.

## Tests

```bash
python3 -m unittest discover -s sdk/python -v   # Python SDK (stub gateway)
python3 -m unittest discover -s cli -v          # CLI exit codes (stub gateway)
node --test sdk/node/prooflock.test.mjs         # Node SDK (stub gateway)
```
