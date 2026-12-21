# prooflock-gate (Python)

Zero-dependency Python client for [ProofLock Gate](https://prooflock-two.vercel.app) —
the spending firewall for autonomous AI agents, powered underneath by
Anthropic's Rattle verified kernel (you never touch Rattle directly).

## Install

From this repository (no network needed beyond build tooling):

```bash
pip install ./sdk/python
```

Once published: `pip install prooflock-gate`. Or simply copy the single
`prooflock.py` file into your project — it has no dependencies.

## Use (3 lines)

```python
from prooflock import ProofLockClient

client = ProofLockClient()  # http://localhost:8080, zero config
client.authorize_or_raise(amount="65.00")  # raises unless SETTLED
charge_customer()  # only reached when ProofLock settles the intent
```

Zero-config local development inside a ProofLock checkout:
`ProofLockClient.managed_local()` auto-starts the gateway stack via
docker compose when it isn't reachable yet.

Full guide: `INTEGRATION.md` in the repository root of
[ProofLock](https://github.com/katepallewarprathmesh-sketch/ProofLock).
