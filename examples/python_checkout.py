"""Fail-closed refund flow with ProofLock — copy the pattern, not the fake charge.

Run from the repo root (local gateway auto-starts via managed_local()):

    python3 examples/python_checkout.py

ProofLock is asked *before* any money moves. The upstream call happens only
after the gateway SETTLES the intent. Cosign holds go back to a human queue;
denials/circuit-open simply never reach `charge_card`.
"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "sdk" / "python"))

from prooflock import (  # noqa: E402
    CircuitOpen,
    CosignRequired,
    ProofLockClient,
    ProofLockDenied,
    ProofLockError,
    to_minor,
)


def charge_card(customer_id: str, amount_minor: int, intent_id: str) -> None:
    """Your real Stripe/Razorpay call goes here (the gateway normally makes it
    for you via its custody proxy — see INTEGRATION.md). Shown fake on purpose."""
    print(f"  -> CHARGING {customer_id} {amount_minor} minor (intent={intent_id}) [fake]")


def refund_order(order_id: str, customer_id: str, amount: str) -> None:
    client = ProofLockClient.managed_local()  # zero-config local; hosted: ProofLockClient()
    intent_id = f"refund_{order_id}"  # stable per attempt: safe to retry with the SAME id
    amount_minor = to_minor(amount)  # "65.00" -> 6500, exact, no floats

    try:
        decision = client.authorize_or_raise(
            intent_id=intent_id,
            customer_id=customer_id,
            amount_minor=amount_minor,
        )
    except CosignRequired as exc:
        # Boros flagged it: park it for a human (e.g. post to Slack) and stop.
        print(f"REFUND {order_id}: needs human cosign "
              f"(fraud_cls={exc.fraud_cls}, burst_cls={exc.burst_cls}) — queued, not charged.")
        return
    except CircuitOpen:
        # >=30% of today's cap is quarantined: fail closed, retry later.
        print(f"REFUND {order_id}: circuit breaker open — not charged, retry after reconciliation.")
        return
    except ProofLockDenied as exc:
        print(f"REFUND {order_id}: denied by policy ({exc}) — not charged.")
        return
    except ProofLockError as exc:
        # Gateway unreachable / unexpected: fail closed. Never charge on doubt.
        print(f"REFUND {order_id}: ProofLock unavailable ({exc}) — not charged.")
        return

    if decision.is_shadow:
        print(f"REFUND {order_id}: shadow dry-run only (would_status="
              f"{decision.would_status}) — nothing charged in shadow mode.")
        return

    charge_card(customer_id, amount_minor, intent_id)
    print(f"REFUND {order_id}: settled (wal_seq={decision.wal_seq}, "
          f"remaining_minor={decision.remaining_minor}).")


if __name__ == "__main__":
    refund_order("A-1001", "cust_9", "65.00")
