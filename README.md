# ProofLock Gate v4.1.1 (GitHub Release)

![ProofLock Gate v4.1 System Architecture](docs/architecture.svg)

**Built on Anthropic's Rattle + AnTT — the formally verified foundation beneath ProofLock's spending vault. ProofLock turns that verified kernel into a gateway, SDKs and CLI, so application developers get a fail-closed spending firewall without touching Rattle specs, proofs, Bazel targets, or minor-unit arithmetic themselves.**

Underneath, ProofLock combines Rattle/AnTT with `RattleSolana/boros` parallel neural risk scoring, a Dual-Engine Lock-Step Parity Rust checker, an HA Go Egress Gateway, and a `Rattler 0.3.2` / `rattlec v0.4.0` Solana companion vault.

> **Zero-Install Interactive Demo:** **[Live demo → https://prooflock-two.vercel.app](https://prooflock-two.vercel.app)** (Vercel, canonical) · mirror on GitHub Pages: https://katepallewarprathmesh-sketch.github.io/ProofLock/ · or open [`docs/index.html`](docs/index.html) locally in any browser. Test every v4.1 defense live: Boros parallel dual-head risk scoring, Zero-Trust LLM feature hydration, single-use Slack `CosignProof` binding, `504` fail-closed quarantine, automatic Quarantine Circuit Breaker, Crash-to-Quarantine WAL recovery, settled-intent replay blocking, and safe midnight epoch rollover.

---

## Zero-overhead start (recommended)

ProofLock handles the verified-kernel plumbing. The Rattle specs/proofs/Bazel build live in the maintainers' lane; application developers only install a client and make one call:

```bash
# macOS/Linux (Windows PowerShell: irm https://raw.githubusercontent.com/katepallewarprathmesh-sketch/ProofLock/main/scripts/install.ps1 | iex)
curl -fsSL https://raw.githubusercontent.com/katepallewarprathmesh-sketch/ProofLock/main/scripts/install.sh | bash

cd ProofLock                  # checkout root
prooflock up                  # no-op if running; otherwise starts the local stack
prooflock authorize --auto-up --amount 65.00
```

```python
from prooflock import ProofLockClient

client = ProofLockClient.managed_local()       # local zero-config: auto-starts if needed
client.authorize_or_raise(amount="65.00")      # intent/customer/amount conversion handled
```

```js
const client = await ProofLockClient.managedLocal();
await client.authorizeOrThrow({ amount: "65.00" });
```

For a hosted gateway, use the regular client constructors and set `$PROOFLOCK_BASE_URL`. Explicit stable intent IDs remain supported — and recommended — for retryable payments.

---

## Architecture Overview (v4.1)

```text
  Untrusted AI Agent (Python / Java / Node / Claude MCP / n8n)
  [ZERO upstream API keys · sends ONLY minimal business intent]
                           │
                           ▼  HTTP / MCP JSON-RPC
┌────────────────────────────────────────────────────────────────────────────┐
│  HA Go Egress Gateway (gateway/cmd/prooflock-gate)                         │
│  • Postgres Leader Lease + Fencing Token (eliminates split-brain)          │
│  • Zero-Trust Feature Hydration from Postgres/Redis (blocks LLM spoofing)  │
│  • Authoritative DB Clock (monotonic now_ts, immune to NTP rollback)       │
│  • Ed25519/HMAC Single-Use CosignProof verifier (binds amount/epoch/nonce) │
│  • Immutable Shadow Mode via PLK4 Opcode 8 (EVAL_DRY_RUN)                  │
│  • Credential Custody (holds STRIPE_API_KEY / RAZORPAY_SECRET exclusively) │
└───────────────┬──────────────────────────────────────────┬─────────────────┘
                │  Lock-Step PLK4 Binary IPC (Both Must Match Byte-for-Byte)
                ▼                                          ▼
┌────────────────────────────────────┐   ┌───────────────────────────────────┐
│ ENGINE A (Primary — Linux x86-64)  │   │ ENGINE B (Audited Parity — Any OS)│
│ Anthropic Rattle + AnTT + Boros    │   │ Zero-Dep Rust PLK4 Parity Engine  │
│ • Linear ActionPermit / Quarantine │   │ • Strict non-FMA binary64 ReLU    │
│ • 4-State Conservation Ghost Proof │   │ • Identical 4-state + Circuit     │
│ • Boros parallel::forward + labels │   │   Breaker + Monotonic Clock logic │
│ • Slot-Consistent WAL Recovery     │   │ • Runs standalone on Mac / ARM64  │
└────────────────────────────────────┘   └───────────────────────────────────┘
                │
                ▼  Parity mismatch? -> Sev-1 Fail-Closed Halt (503) + Page On-Call
┌────────────────────────────────────────────────────────────────────────────┐
│  Postgres Durable State (migrations/001_init.sql)                          │
│  • wal_frames (CRC-chained HA WAL + fencing_token — no local-disk SPOF)    │
│  • intent_ledger (90-day UNIQUE settled-intent guard + active slot table)  │
│  • used_cosign_nonces (single-use human approval burn table)               │
└────────────────────────────────────────────────────────────────────────────┘
```

### Optional Lane B: On-Chain / Browser Companion (`solana-vault/`)
Built with **`rattlec v0.4.0`** and **`Rattler 0.3.2`** (`system::create_or_adopt`, `token::require_classic`, strict Borsh decoding, `litesvm` attack tests, and generated TypeScript SDK) for Web3 agent treasuries and instant in-browser WASM compilation.

---

## Full Security Audit Trail (v1 → v4.1: All 11 Loopholes Closed)

| Version | Loophole Identified | Fix Shipped |
|---|---|---|
| v1 → v2 | 504 timeout fail-open double-spend | 4-state fail-closed `QuarantineCase` + async idempotency reconciler |
| v1 → v2 | Bypassable SDK & JSON smuggling | Credential-Custody Egress Proxy + binary frame parsing inside kernel |
| v1 → v2 | Salami-slicing burst drain & currency drift | `u64` minor units (`ResourceDomain`) + windowed velocity counter |
| v2 → v3 | LLM ML feature spoofing | Zero-Trust Feature Hydration from Postgres/Redis (LLM fields stripped) |
| v2 → v3 | Linear `Drop` bug & per-request fork overhead | Persistent framed daemon + Boros ML evaluated *before* permit minting |
| v2 → v3 | Midnight reset orphaning in-flight holds | Proved `rollover_epoch()` carrying `escrowed + quarantined` across epochs |
| v3 → v4.0 | WAL replay losing active slot table | Slot-consistent `recover_from_wal()` auto-promoting pre-crash escrows to quarantined |
| v3 → v4.0 | Settled intents forgotten on slot clear | 512-entry in-kernel `settled_ring` + 90-day Postgres `UNIQUE(tenant_id, intent_hash)` |
| v3 → v4.0 | `CosignProof` missing amount/epoch/expiry | Full canonical tuple signature binding |
| v3 → v4.0 | Shadow mode mutating velocity/WAL | Pure read-only `Opcode 8 (EVAL_DRY_RUN)` taking `&PolicyVault` |
| **v4.0 → v4.1** | **Local-disk WAL split-brain + zombie leader** | **Postgres-backed atomic `wal_frames` + `fencing_token` + deterministic upstream idempotency key** |
| **v4.0 → v4.1** | **Quarantine slot table overflow DoS (>256 504s)** | **In-kernel `CircuitState::Open` (`Status 4`) auto-trips before slot ceiling or ≥30% quarantined** |
| **v4.0 → v4.1** | **`CosignProof` replay after 4xx abort** | **Single-use `cosign_nonce` burned in both Postgres & kernel nonce ring** |
| **v4.0 → v4.1** | **NTP clock rollback & mid-epoch cap reduction** | **Monotonic Postgres DB clock (`last_seen_ts ≤ now_ts`) + safe `pending_daily_cap` staging** |
| **v4.0 → v4.1** | **Cold `settled_ring` after reboot + FMA drift** | **Warm `settled_ring` restore in `Opcode 1` + strict non-FMA `binary64` parity in Rust engine** |

---

## Quick Start

### 1. Zero-Install Browser Demo (10 seconds)
Visit the live demo at https://prooflock-two.vercel.app, or open `docs/index.html` (with `styles.css`/`app.js` alongside it) directly in Chrome, Safari, or Firefox. The demo logic is TypeScript (`web/src/app.ts`, strict mode): edit it there, then run `cd web && npm install && npm run build` to recompile `docs/app.js`. The compiled file is committed to git, so Vercel/GitHub Pages hosting needs no build step.

### 2. Local Gateway Stack (one command)
```bash
cd ProofLock                 # checkout root (or run: python3 cli/prooflock.py up)
prooflock up                 # preferred: no-op if already reachable
# Manual alternative:
cd deploy && docker compose up --build
```
`prooflock up` finds `deploy/docker-compose.yml` upward from the current directory (or `$PROOFLOCK_COMPOSE_FILE`) and starts the stack only when needed.
- **Egress Proxy & MCP Endpoint:** `http://localhost:8080/v4/egress`
- **Live Proof Passport:** `http://localhost:8080/v4/passport`
- **Prometheus Metrics & Health:** `http://localhost:9090/metrics` and `http://localhost:9090/healthz`

*(On macOS / ARM64 where Linux x86-64 AVX2 isn't present, set `PROOFLOCK_ENGINE_MODE=parity-only` in `docker-compose.yml` to run Engine B with the exact same PLK4 protocol and tests.)*

### 3. Run Rust Parity Engine Unit Tests

> Steps 3–5 are for maintainers building/verifying the engines. Application integrators can skip them and use the gateway/SDK/CLI above.
```bash
cd kernel-parity-rs
cargo test
```

### 4. Build Lane A Verified Rattle + Boros Binary (x86-64 Linux + AVX2)
```bash
cd kernel-rattle
bazel --max_idle_secs=180 build --jobs=1 --lockfile_mode=error //:prooflock_daemon
```

### 5. Build Lane B Solana Companion Vault (`Rattler 0.3.2` + `rattlec v0.4.0`)
```bash
cd solana-vault
rattle build && rattle test
rattle idl --format anchor --out target/idl/prooflock_vault.anchor.json
rattle client
```

---

## Integrate ProofLock (SDK + CLI)

Local-installable, zero-dependency clients (package metadata is ready; copying the single source file also works):

- **Python:** `pip install ./sdk/python`, then `ProofLockClient.managed_local().authorize_or_raise(amount="65.00")` for local zero-config — or `ProofLockClient(...).authorize_or_raise(amount="65.00")` for a hosted gateway. Charge *only* if it returns.
- **Node:** `npm install ./sdk/node` from your project (pointing at this folder) or copy/import `sdk/node/prooflock.mjs`; then `const client = await ProofLockClient.managedLocal(); await client.authorizeOrThrow({ amount: "65.00" });`.
- **CLI:** use the one-line installers in [Zero-overhead start](#zero-overhead-start-recommended); `prooflock up` and `prooflock authorize --amount 65.00 --auto-up` (intent/customer default; explicit stable IDs supported) with script-friendly exit codes (0 settled · 1 denied · 3 cosign · 4 circuit-open), plus `passport` / `health` / `sign-cosign` helpers.

Full guide (local gateway via `docker compose`, fail-closed semantics, cosign flow, raw HTTP for any language): **[INTEGRATION.md](INTEGRATION.md)** · runnable examples: [`examples/python_checkout.py`](examples/python_checkout.py), [`examples/node_checkout.mjs`](examples/node_checkout.mjs).

---

## Honest Verification Scope

- **Proved by Anthropic Rattle + AnTT (Lane A):** 4-state `u64` conservation (`remaining + escrowed + quarantined + settled ≡ daily_cap`), linear `ActionPermit`/`QuarantineCase` single-consumption, `recover_from_wal` slot-sum consistency, `CircuitState::Open` overflow protection, safe `rollover_epoch`, monotonic clock enforcement, pure read-only `eval_dry_run`, and deterministic Boros `parallel::forward` + `classification::labels` math.
- **Enforced by Systems Engineering (Gateway + Postgres + Parity Engine):** Durable ACID WAL persistence (`wal_frames`), leader fencing, 90-day settled-intent uniqueness, TLS & secret custody, Dual-Engine Lock-Step Parity halting, and downstream Stripe/Razorpay reconciliation.
- **Note on Preview Compilers:** Both Anthropic's Rattle and `RattleSolana/rattlec` are unaudited research previews; ProofLock Gate v4.1 explicitly pairs Rattle with the audited zero-dependency Rust Parity Engine (`strict-dual` mode) for defense-in-depth. End users consume gateway decisions backed by these proofs; they do not need to build or audit the Rattle lane to integrate.

---

## Component Readiness Matrix

| Component | Status | Notes |
|---|---|---|
| `docs/` (`index.html`, `styles.css`, `app.js` compiled from `web/src/app.ts`, `architecture.svg`) | **Ready (Zero-Install)** | Live at https://prooflock-two.vercel.app (Vercel, root directory `docs/`); mirrored on GitHub Pages (`main` -> `/docs`); also works offline from a local file. |
| `kernel-parity-rs/` | **Ready (`cargo test` green)** | Zero external crates; runs standalone on Linux/Mac/Windows. |
| `gateway/` | **Reference HA Gateway** | Runs live PLK4 lock-step + `/v4/egress` + `/v4/passport` + Prometheus `/metrics`; full `pgx/v5` DB hydration & Stripe HTTP wiring uses `migrations/001_init.sql`. |
| `kernel-rattle/` | **Verified Foundation — maintainer lane (x86-64 Linux)** | Anthropic Rattle + AnTT specs/proofs/Bazel build behind the gateway; application users consume the SDK/CLI/gateway and do not build this path. Link `third_party/rattle` and `third_party/boros` via Bazel Bzlmod on x86-64 Linux with AVX2. |
| `solana-vault/` | **Rattler 0.3.2 Companion** | Includes `Rattle.toml`, `src/lib.rt`, and `tests/attack_tests.rs`. |
