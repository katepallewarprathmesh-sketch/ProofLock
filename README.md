# ProofLock Gate

ProofLock stops an app from moving money without permission.

Think of it as a safety guard between your app and a payment provider:

1. Your app wants to pay, refund, trade, or spend credits.
2. Before money moves, your app asks ProofLock: “Is this allowed?”
3. ProofLock checks the daily limit, the single-action limit, recent activity, and risk signals.
4. Only if ProofLock says **SETTLED** should your app continue.
5. If ProofLock denies it, asks for human approval, or cannot be reached, your app must stop. This is called **fail-closed**.

ProofLock is built on **Anthropic's Rattle + AnTT**, the formally verified foundation under its safety rules. You do **not** need to learn Rattle, Bazel, proofs, or minor-unit arithmetic to use ProofLock.

**Open the product console:** https://prooflock-two.vercel.app

**Full integration guide:** [INTEGRATION.md](INTEGRATION.md)

---

## Start here (2 minutes)

### You need

- **Docker** — to run the local ProofLock gateway.
- **Python 3.9+** or **Node.js 18+** — only if you use the SDK path below.

You do **not** need to build Rattle, run Bazel, edit kernel proofs, or calculate cents by hand for normal use.

### 1. Clone the project and start ProofLock

```bash
git clone https://github.com/katepallewarprathmesh-sketch/ProofLock.git
cd ProofLock
python3 cli/prooflock.py up
```

`prooflock up` starts the local gateway stack only when it is not already running. If you installed the CLI with the one-line installer, `prooflock up` works too.

macOS/Linux installer:

```bash
curl -fsSL https://raw.githubusercontent.com/katepallewarprathmesh-sketch/ProofLock/main/scripts/install.sh | bash
```

Windows PowerShell installer:

```powershell
irm https://raw.githubusercontent.com/katepallewarprathmesh-sketch/ProofLock/main/scripts/install.ps1 | iex
```

### 2. Try one payment check

```bash
python3 cli/prooflock.py authorize --auto-up --amount 65.00
```

A successful local check looks like this:

```text
SETTLED intent=intent-... wal_seq=... remaining_minor=...
```

That means: “ProofLock approved this $65.00 action and recorded it.”

Use a fresh attempt for each smoke test. Repeating the same settled intent is blocked on purpose, so the same payment cannot be charged twice by retrying it.

---

## Add ProofLock to your app (one call)

Install the client from this repository, then ask before you charge:

### Python

```bash
pip install ./sdk/python
```

```python
from prooflock import ProofLockClient

client = ProofLockClient()  # uses http://localhost:8080 by default
client.authorize_or_raise(amount="65.00")

# Continue to your payment provider only after the line above succeeds.
charge_customer()
```

Inside a ProofLock checkout, you can also use `ProofLockClient.managed_local()`, which starts the local gateway for you when needed.

### Node.js

From your project, point npm at this repository’s Node folder, or copy `sdk/node/prooflock.mjs`:

```bash
npm install <path-to-ProofLock>/sdk/node
```

```js
import { ProofLockClient } from "prooflock-gate";

const client = new ProofLockClient();
await client.authorizeOrThrow({ amount: "65.00" });

// Continue to your payment provider only after the line above succeeds.
await chargeCustomer();
```

Inside a ProofLock checkout, you can also use `await ProofLockClient.managedLocal()` for local zero-config startup.

### CLI

```bash
prooflock up
prooflock authorize --auto-up --amount 65.00
prooflock passport
prooflock health
prooflock down
```

Exit codes for `authorize`: `0` settled · `1` denied · `2` error/unreachable · `3` human approval needed · `4` circuit open.

> For real payments that may be retried, pass a stable intent ID (for example, your order/refund ID). Simple first calls can let ProofLock generate one for you.

---

## What ProofLock checks

ProofLock checks the action before funds move:

- **Daily limit** — total spending allowed today.
- **Single-action limit** — the largest one payment/refund/action allowed.
- **Activity window** — too many actions in a short period.
- **Risk signals** — suspicious patterns scored by Boros.
- **Replay protection** — the same settled attempt cannot be reused.
- **Human approval** — risky actions can be paused for a person to approve.

| ProofLock answer | Meaning | Your app should |
|---|---|---|
| `SETTLED` | Approved and recorded | Continue |
| `DENY_HARD_POLICY` | Not allowed by policy | Stop and log it |
| `REQUIRE_HUMAN_COSIGN` | A person must approve first | Pause and queue for approval |
| `CIRCUIT_OPEN` | Too much is quarantined right now | Stop, fail closed, retry later after reconciliation |
| `SHADOW` | Test answer only; nothing settled | Do not treat it as approval |

If ProofLock is unreachable, treat it as **do not pay**. That fail-closed behavior is the point.

---

## Words used in this project

| Word | Simple meaning |
|---|---|
| **Intent** | One payment/spending attempt. |
| **Settle** | ProofLock approved it and recorded it. |
| **Deny** | ProofLock blocked it. |
| **Cosign** | A human approval is required before it can proceed. |
| **Vault** | The tracked balance/limits ProofLock protects. |
| **Cap** | A hard limit, such as max per day or max per action. |
| **Gateway** | The server your app talks to. |
| **Rattle** | Anthropic’s tool used to mathematically check ProofLock’s core safety rules. |
| **Fail-closed** | If unsure or unreachable, block instead of allowing. |

---

## Run locally

Preferred command:

```bash
prooflock up
```

Useful endpoints after startup:

| Endpoint | Port | Purpose |
|---|---:|---|
| `POST /v4/egress` | 8080 | Ask ProofLock to evaluate one action |
| `GET /v4/passport` | 8080 | See the current vault/limits snapshot |
| `GET /healthz`, `/metrics` | 9090 | Health check and metrics; keep internal |

Manual alternative:

```bash
cd deploy
docker compose up --build
```

Stop the local stack:

```bash
prooflock down
```

`prooflock down` keeps Docker data volumes. Use `docker compose down -v` only when you intentionally want to wipe local data.

---

## Troubleshooting

| Problem | Fix |
|---|---|
| `docker was not found` | Install and start Docker Desktop (or Docker Engine), then run `prooflock up` again. |
| Port `8080` or `9090` is already in use | Stop the other local service using that port, or point `PROOFLOCK_BASE_URL` at a gateway running elsewhere. |
| Gateway not reachable | Run `prooflock up`, then `prooflock passport`. |
| The same smoke test is blocked | Settled intents cannot be replayed. Use a new intent ID for a new attempt. |
| Amount errors | For simple SDK/CLI calls, pass `--amount 65.00` or `amount="65.00"`; ProofLock converts it exactly. |
| Human approval is required | Follow the cosign flow in [INTEGRATION.md](INTEGRATION.md). Do not charge until the approved resubmission settles. |

---

## Why Rattle matters

Rattle gives ProofLock a mathematically checked foundation for its core vault rules. In simple terms, the important safety statements are proved once, instead of relying only on ordinary code review:

- Money is conserved: remaining + escrowed + quarantined + settled always equals the daily cap.
- A permit or quarantine case cannot be spent twice.
- Recovery from the write-ahead log keeps active slots consistent.
- The quarantine circuit breaker trips before slot overflow.
- Day/epoch rollover carries open escrows and quarantined funds safely.
- The clock used for limits is monotonic.

Application developers do not consume those proofs directly. They consume the gateway decisions backed by them.

![ProofLock Gate v4.1 System Architecture](docs/architecture.svg)

### Project map

| Folder | What it is | Do you need it to integrate? |
|---|---|---|
| `gateway/` | The ProofLock server your app calls | No — run it with `prooflock up` or use a hosted gateway |
| `sdk/` | Python and Node clients | Yes, if you call from code |
| `cli/` | Terminal client | Yes, if you call from scripts/terminal |
| `deploy/` | Local Docker setup and reference policy | No — `prooflock up` uses it for you |
| `docs/` | Product console | No |
| `kernel-rattle/` | Rattle/AnTT verified kernel lane | No — maintainer lane |
| `kernel-parity-rs/` | Rust parity checker | No — maintainer lane |
| `solana-vault/` | Optional Solana companion vault | No, unless you need that lane |

---

<details>
<summary><strong>Advanced: security fix history (v1 → v4.1)</strong></summary>

| Version | Problem found | Fix shipped |
|---|---|---|
| v1 → v2 | Timeout could fail open and double-spend | Fail-closed quarantine + reconciliation |
| v1 → v2 | SDK/JSON smuggling bypass | Credential-custody egress proxy + binary kernel frames |
| v1 → v2 | Burst drain and currency drift | Integer minor units + velocity window |
| v2 → v3 | Model features could be spoofed by the caller | Features hydrated from trusted state; caller fields ignored |
| v2 → v3 | Permit could be dropped/copied incorrectly | Linear permit/quarantine types + persistent daemon |
| v2 → v3 | Midnight reset could orphan in-flight holds | Proved safe epoch rollover |
| v3 → v4.0 | WAL replay could lose active slots | Slot-consistent recovery to quarantine |
| v3 → v4.0 | Settled intents could be forgotten | Settled ring + database uniqueness guard |
| v3 → v4.0 | Approval proof lacked amount/epoch binding | Full canonical signed tuple |
| v3 → v4.0 | Shadow mode could mutate state | Read-only dry-run opcode |
| v4.0 → v4.1 | Local WAL split-brain/zombie leader | Postgres WAL + fencing token |
| v4.0 → v4.1 | Quarantine overflow denial of service | In-kernel circuit breaker before overflow |
| v4.0 → v4.1 | Approval replay after abort | Single-use nonce burned in database and kernel |
| v4.0 → v4.1 | Clock rollback / unsafe cap change | Monotonic DB clock + staged cap changes |
| v4.0 → v4.1 | Cold settled ring / floating-point drift | Warm restore + strict non-FMA parity math |

</details>

<details>
<summary><strong>Maintainer builds (optional)</strong></summary>

Run Rust parity tests:

```bash
cd kernel-parity-rs
cargo test
```

Build the Rattle lane on Linux x86-64 with AVX2:

```bash
cd kernel-rattle
bazel --max_idle_secs=180 build --jobs=1 --lockfile_mode=error //:prooflock_daemon
```

Build the optional Solana companion:

```bash
cd solana-vault
rattle build && rattle test
rattle idl --format anchor --out target/idl/prooflock_vault.anchor.json
rattle client
```

Application integrators can skip all of the above.

</details>

---

## Honest limits

- The reference gateway is **single-vault**: vault/domain/caps are initialized at boot from the reference setup. Multi-tenant deployments should initialize one vault per tenant/domain or extend the gateway; the SDK/CLI stay the same.
- Anthropic's Rattle and `RattleSolana/rattlec` are research-preview compilers. ProofLock pairs the Rattle lane with the Rust parity engine in `strict-dual` mode for defense in depth.
- The local Docker stack is for development and evaluation. Production should run the gateway privately with proper TLS/authentication in front of it; see [INTEGRATION.md](INTEGRATION.md).

## Documentation

- [Integration guide](INTEGRATION.md) — SDK/CLI/raw HTTP, decision safety rules, cosign flow, configuration.
- [Python example](examples/python_checkout.py) · [Node example](examples/node_checkout.mjs)
- [Local deployment files](deploy/docker-compose.yml) · [Reference policy](deploy/policy.yaml)
- [System architecture](docs/architecture.svg)

---

Maintained by **Prathmesh Katepallewar** · Apache-2.0
