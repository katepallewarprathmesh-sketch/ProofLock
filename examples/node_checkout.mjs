// Fail-closed refund flow with ProofLock — copy the pattern, not the fake charge.
//
// Run from the repo root (local gateway auto-starts via managedLocal()):
//
//   node examples/node_checkout.mjs
//
// ProofLock is asked *before* any money moves. The upstream call happens only
// after the gateway SETTLES the intent. Cosign holds go back to a human queue;
// denials/circuit-open simply never reach `chargeCard`.

import {
  ProofLockClient,
  CosignRequired,
  ProofLockDenied,
  CircuitOpen,
  ProofLockError,
  toMinor,
} from "../sdk/node/prooflock.mjs";

async function chargeCard(customerId, amountMinor, intentId) {
  // Your real Stripe/Razorpay call goes here (the gateway normally makes it
  // for you via its custody proxy — see INTEGRATION.md). Shown fake on purpose.
  console.log(`  -> CHARGING ${customerId} ${amountMinor} minor (intent=${intentId}) [fake]`);
}

async function refundOrder(orderId, customerId, amount) {
  const client = await ProofLockClient.managedLocal(); // zero-config local; hosted: new ProofLockClient()
  const intentId = `refund_${orderId}`; // stable per attempt: safe to retry with the SAME id
  const amountMinor = toMinor(amount); // "65.00" -> 6500, exact, no floats

  let decision;
  try {
    decision = await client.authorizeOrThrow({
      intentId,
      customerId,
      amountMinor,
    });
  } catch (err) {
    if (err instanceof CosignRequired) {
      // Boros flagged it: park it for a human (e.g. post to Slack) and stop.
      console.log(
        `REFUND ${orderId}: needs human cosign (fraudCls=${err.fraudCls}, burstCls=${err.burstCls}) — queued, not charged.`,
      );
    } else if (err instanceof CircuitOpen) {
      // >=30% of today's cap is quarantined: fail closed, retry later.
      console.log(`REFUND ${orderId}: circuit breaker open — not charged, retry after reconciliation.`);
    } else if (err instanceof ProofLockDenied) {
      console.log(`REFUND ${orderId}: denied by policy (${err.message}) — not charged.`);
    } else if (err instanceof ProofLockError) {
      // Gateway unreachable / unexpected: fail closed. Never charge on doubt.
      console.log(`REFUND ${orderId}: ProofLock unavailable (${err.message}) — not charged.`);
    } else {
      throw err;
    }
    return;
  }

  if (decision.isShadow) {
    console.log(
      `REFUND ${orderId}: shadow dry-run only (wouldStatus=${decision.wouldStatus}) — nothing charged in shadow mode.`,
    );
    return;
  }

  await chargeCard(customerId, amountMinor, intentId);
  console.log(
    `REFUND ${orderId}: settled (walSeq=${decision.walSeq}, remainingMinor=${decision.remainingMinor}).`,
  );
}

await refundOrder("A-1001", "cust_9", "65.00");
