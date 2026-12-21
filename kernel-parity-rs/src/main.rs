//! ProofLock Gate v4.1 — Zero-Dependency Audited Rust PLK4 Parity Engine
//!
//! Runs in lock-step alongside the Rattle x86-64 binary in production (`strict-dual`),
//! and runs standalone on macOS / ARM64 development environments (`parity-only`).
//! Uses strict non-FMA binary64 arithmetic (`a * b + c` without fused contraction)
//! to match Boros's proved IEEE-754 evaluation order bit-for-bit.

use std::io::{self, Read, Write};

const MAX_FRAME_BYTES: usize = 262_144;
const REPLY_LEN: usize = 81;
const MAX_ESCROW_SLOTS: usize = 64;
const MAX_QUARANTINE_SLOTS: usize = 256;
const SETTLED_RING_LEN: usize = 512;
const NONCE_RING_LEN: usize = 256;
const CIRCUIT_BREAKER_PCT: u64 = 30;

const STATUS_OK: u8 = 0;
const STATUS_DENY_POLICY: u8 = 1;
const STATUS_ERR_STATE: u8 = 2;
const STATUS_REQUIRE_COSIGN: u8 = 3;
const STATUS_CIRCUIT_OPEN: u8 = 4;

#[derive(Clone, Debug)]
struct Permit {
    amount_minor: u64,
    intent_hash: u64,
    customer_hash: u64,
}

#[derive(Clone, Debug)]
struct QuarantineCase {
    amount_minor: u64,
    intent_hash: u64,
    customer_hash: u64,
}

#[derive(Clone, Debug)]
struct Vault {
    vault_id: u64,
    domain_id: u8,
    remaining: u64,
    escrowed: u64,
    quarantined: u64,
    settled: u64,
    daily_cap: u64,
    pending_daily_cap: u64,
    max_per_action: u64,
    ops_cap: u32,
    ops_remaining: u32,
    epoch: u64,
    wal_seq: u64,
    last_seen_ts: u64,
    quarantine_count: usize,
    circuit_open: bool,
}

impl Vault {
    fn should_trip_circuit(quarantined: u64, daily_cap: u64, q_count: usize) -> bool {
        if q_count + 1 >= MAX_QUARANTINE_SLOTS {
            return true;
        }
        let threshold = (daily_cap / 100).saturating_mul(CIRCUIT_BREAKER_PCT);
        threshold > 0 && quarantined >= threshold
    }

    fn check_conserved(&self) -> bool {
        self.remaining
            .checked_add(self.escrowed)
            .and_then(|s| s.checked_add(self.quarantined))
            .and_then(|s| s.checked_add(self.settled))
            == Some(self.daily_cap)
    }
}

struct ReplayGuard {
    settled_ring: [u64; SETTLED_RING_LEN],
    settled_cursor: usize,
    nonce_ring: [u64; NONCE_RING_LEN],
    nonce_cursor: usize,
}

impl ReplayGuard {
    fn new() -> Self {
        Self {
            settled_ring: [0; SETTLED_RING_LEN],
            settled_cursor: 0,
            nonce_ring: [0; NONCE_RING_LEN],
            nonce_cursor: 0,
        }
    }

    fn was_settled(&self, h: u64) -> bool {
        h != 0 && self.settled_ring.contains(&h)
    }

    fn record_settled(&mut self, h: u64) {
        if h != 0 {
            self.settled_ring[self.settled_cursor] = h;
            self.settled_cursor = (self.settled_cursor + 1) % SETTLED_RING_LEN;
        }
    }

    fn was_nonce_used(&self, n: u64) -> bool {
        n == 0 || self.nonce_ring.contains(&n)
    }

    fn burn_nonce(&mut self, n: u64) {
        if n != 0 {
            self.nonce_ring[self.nonce_cursor] = n;
            self.nonce_cursor = (self.nonce_cursor + 1) % NONCE_RING_LEN;
        }
    }
}

/// Deterministic strict-IEEE-754 dual-head ReLU risk model (no FMA contraction).
/// Head A: Account Fraud (features 0..4); Head B: Burst Anomaly (features 0,4..8).
fn eval_dual_head_ml(f: &[f64; 8]) -> (u64, u64) {
    let relu = |x: f64| if x > 0.0 { x } else { 0.0 };

    // Head A (Account Fraud): f0=amt_ratio, f1=age_norm, f2=prior_30d, f3=chargeback_ratio
    let ha0 = relu(((1.7 * f[0]) - (1.5 * f[1])) + (1.8 * f[2]) + (1.1 * f[3]) - 0.35);
    let ha1 = relu(((-0.9 * f[0]) + (1.6 * f[1])) - (1.5 * f[2]) - (0.8 * f[3]) + 0.55);
    let safe_a = ((-1.2 * ha0) + (1.7 * ha1)) + 0.40;
    let risk_a = ((1.65 * ha0) - (1.3 * ha1)) - 0.35;
    let fraud_cls = if risk_a >= safe_a { 1 } else { 0 };

    // Head B (Burst Anomaly): f0=amt_ratio, f4=hourly_ops, f5=interval, f6=order_age, f7=shared_ips
    let hb0 = relu((1.4 * f[4]) + (1.6 * f[7]) + (0.9 * f[0]) - (0.6 * f[5]) - 0.85);
    let hb1 = relu((-1.2 * f[4]) - (1.3 * f[7]) + (0.5 * f[6]) + 1.10);
    let safe_b = ((-1.1 * hb0) + (1.5 * hb1)) + 0.35;
    let risk_b = ((1.6 * hb0) - (1.2 * hb1)) - 0.30;
    let burst_cls = if risk_b >= safe_b { 1 } else { 0 };

    (fraud_cls, burst_cls)
}

struct Engine {
    vault: Option<Vault>,
    guard: ReplayGuard,
    escrows: Vec<Permit>,
    quarantines: Vec<QuarantineCase>,
}

impl Engine {
    fn new() -> Self {
        Self {
            vault: None,
            guard: ReplayGuard::new(),
            escrows: Vec::with_capacity(MAX_ESCROW_SLOTS),
            quarantines: Vec::with_capacity(MAX_QUARANTINE_SLOTS),
        }
    }

    fn encode_reply(status: u8, v: &Vault, fraud_cls: u64, burst_cls: u64) -> [u8; REPLY_LEN] {
        debug_assert!(v.check_conserved(), "Conservation invariant violated!");
        let mut out = [0u8; REPLY_LEN];
        let flags: u64 = (if v.circuit_open { 1 } else { 0 })
            | ((v.ops_remaining as u64) << 8)
            | ((v.quarantine_count as u64) << 40);
        out[0] = status;
        out[1..9].copy_from_slice(&v.remaining.to_le_bytes());
        out[9..17].copy_from_slice(&v.escrowed.to_le_bytes());
        out[17..25].copy_from_slice(&v.quarantined.to_le_bytes());
        out[25..33].copy_from_slice(&v.settled.to_le_bytes());
        out[33..41].copy_from_slice(&v.daily_cap.to_le_bytes());
        out[41..49].copy_from_slice(&v.epoch.to_le_bytes());
        out[49..57].copy_from_slice(&v.wal_seq.to_le_bytes());
        out[57..65].copy_from_slice(&fraud_cls.to_le_bytes());
        out[65..73].copy_from_slice(&burst_cls.to_le_bytes());
        out[73..81].copy_from_slice(&flags.to_le_bytes());
        out
    }

    fn process(&mut self, opcode: u8, body: &[u8]) -> [u8; REPLY_LEN] {
        match opcode {
            0 => [STATUS_OK; REPLY_LEN], // Parity engine uses built-in exact weights / verifies header
            1 => self.handle_init_or_replay(body),
            2 => self.handle_eval(body, false),
            8 => self.handle_eval(body, true),
            3 | 4 | 5 => self.handle_escrow_transition(opcode, body),
            6 => self.handle_reconcile(body),
            7 => self.handle_rollover(body),
            9 => self.handle_stage_cap(body),
            _ => [STATUS_DENY_POLICY; REPLY_LEN],
        }
    }

    fn handle_init_or_replay(&mut self, body: &[u8]) -> [u8; REPLY_LEN] {
        if body.len() < 109 {
            return [STATUS_DENY_POLICY; REPLY_LEN];
        }
        let r64 = |o: usize| u64::from_le_bytes(body[o..o + 8].try_into().unwrap());
        let r32 = |o: usize| u32::from_le_bytes(body[o..o + 4].try_into().unwrap());

        let vault_id = r64(0);
        let domain_id = body[8];
        let remaining = r64(9);
        let saved_esc = r64(17);
        let saved_quar = r64(25);
        let settled = r64(33);
        let daily_cap = r64(41);
        let pending_cap = r64(49);
        let max_per_action = r64(57);
        let ops_cap = r32(65);
        let ops_remaining = r32(69);
        let wal_seq = r64(73);
        let epoch = r64(81);
        let last_seen_ts = r64(89);
        let n_slots = r32(97) as usize;
        let n_settled = r32(101) as usize;
        let n_nonces = r32(105) as usize;

        if n_slots > MAX_QUARANTINE_SLOTS || body.len() != 109 + n_slots * 25 + n_settled * 8 + n_nonces * 8 {
            return [STATUS_DENY_POLICY; REPLY_LEN];
        }

        let mut sum_esc: u64 = 0;
        let mut sum_quar: u64 = 0;
        let mut cases = Vec::with_capacity(n_slots);
        let mut off = 109;
        for _ in 0..n_slots {
            let is_q = body[off] == 1;
            let ih = r64(off + 1);
            let ch = r64(off + 9);
            let amt = r64(off + 17);
            if amt == 0 || ih == 0 {
                return [STATUS_DENY_POLICY; REPLY_LEN];
            }
            if is_q {
                sum_quar = match sum_quar.checked_add(amt) { Some(x) => x, None => return [STATUS_DENY_POLICY; REPLY_LEN] };
            } else {
                sum_esc = match sum_esc.checked_add(amt) { Some(x) => x, None => return [STATUS_DENY_POLICY; REPLY_LEN] };
            }
            cases.push(QuarantineCase { amount_minor: amt, intent_hash: ih, customer_hash: ch });
            off += 25;
        }

        if sum_esc != saved_esc || sum_quar != saved_quar {
            return [STATUS_DENY_POLICY; REPLY_LEN];
        }

        let promoted_quar = match saved_quar.checked_add(saved_esc) { Some(x) => x, None => return [STATUS_DENY_POLICY; REPLY_LEN] };
        let v = Vault {
            vault_id,
            domain_id,
            remaining,
            escrowed: 0,
            quarantined: promoted_quar,
            settled,
            daily_cap,
            pending_daily_cap: if pending_cap == 0 { daily_cap } else { pending_cap },
            max_per_action,
            ops_cap,
            ops_remaining,
            epoch,
            wal_seq,
            last_seen_ts,
            quarantine_count: cases.len(),
            circuit_open: Vault::should_trip_circuit(promoted_quar, daily_cap, cases.len()),
        };

        if domain_id < 1 || domain_id > 5 || daily_cap == 0 || !v.check_conserved() {
            return [STATUS_DENY_POLICY; REPLY_LEN];
        }

        let mut guard = ReplayGuard::new();
        for _ in 0..n_settled {
            guard.record_settled(r64(off));
            off += 8;
        }
        for _ in 0..n_nonces {
            guard.burn_nonce(r64(off));
            off += 8;
        }

        let reply = Self::encode_reply(STATUS_OK, &v, 0, 0);
        self.vault = Some(v);
        self.escrows.clear();
        self.quarantines = cases;
        self.guard = guard;
        reply
    }

    fn handle_eval(&mut self, body: &[u8], dry_run: bool) -> [u8; REPLY_LEN] {
        let Some(v) = self.vault.as_mut() else {
            return [STATUS_ERR_STATE; REPLY_LEN];
        };
        if body.len() != 129 {
            return Self::encode_reply(STATUS_DENY_POLICY, v, 0, 0);
        }
        let r64 = |o: usize| u64::from_le_bytes(body[o..o + 8].try_into().unwrap());
        let rf64 = |o: usize| f64::from_le_bytes(body[o..o + 8].try_into().unwrap());

        let amount_minor = r64(0);
        let intent_hash = r64(8);
        let customer_hash = r64(16);
        let now_ts = r64(24);

        if !dry_run {
            if now_ts < v.last_seen_ts {
                return Self::encode_reply(STATUS_DENY_POLICY, v, 0, 0);
            }
            v.last_seen_ts = now_ts;
        }

        if v.circuit_open {
            return Self::encode_reply(STATUS_CIRCUIT_OPEN, v, 0, 0);
        }

        let already_seen = intent_hash == 0
            || self.guard.was_settled(intent_hash)
            || self.escrows.iter().any(|p| p.intent_hash == intent_hash)
            || self.quarantines.iter().any(|q| q.intent_hash == intent_hash);
        let customer_busy = self.escrows.iter().any(|p| p.customer_hash == customer_hash);

        let feats = [
            rf64(65), rf64(73), rf64(81), rf64(89),
            rf64(97), rf64(105), rf64(113), rf64(121),
        ];
        let (fraud_cls, burst_cls) = eval_dual_head_ml(&feats);

        if dry_run {
            let status = if already_seen
                || customer_busy
                || amount_minor == 0
                || amount_minor > v.max_per_action
                || amount_minor > v.remaining
                || v.ops_remaining == 0
            {
                STATUS_DENY_POLICY
            } else if fraud_cls != 0 || burst_cls != 0 {
                STATUS_REQUIRE_COSIGN
            } else {
                STATUS_OK
            };
            return Self::encode_reply(status, v, fraud_cls, burst_cls);
        }

        if already_seen || customer_busy || self.escrows.len() >= MAX_ESCROW_SLOTS {
            return Self::encode_reply(STATUS_DENY_POLICY, v, fraud_cls, burst_cls);
        }

        let cosign_valid = body[32] == 1;
        let cosign_amount = r64(33);
        let cosign_epoch = r64(41);
        let cosign_exp = r64(49);
        let cosign_nonce = r64(57);

        let cosign_ok = cosign_valid
            && cosign_amount == amount_minor
            && cosign_epoch == v.epoch
            && now_ts <= cosign_exp
            && !self.guard.was_nonce_used(cosign_nonce);

        if (fraud_cls != 0 || burst_cls != 0) && !cosign_ok {
            return Self::encode_reply(STATUS_REQUIRE_COSIGN, v, fraud_cls, burst_cls);
        }

        if amount_minor == 0
            || amount_minor > v.max_per_action
            || amount_minor > v.remaining
            || v.ops_remaining == 0
        {
            return Self::encode_reply(STATUS_DENY_POLICY, v, fraud_cls, burst_cls);
        }

        v.remaining -= amount_minor;
        v.escrowed += amount_minor;
        v.ops_remaining -= 1;
        v.wal_seq += 1;
        if cosign_ok {
            self.guard.burn_nonce(cosign_nonce);
        }
        self.escrows.push(Permit { amount_minor, intent_hash, customer_hash });
        Self::encode_reply(STATUS_OK, v, fraud_cls, burst_cls)
    }

    fn handle_escrow_transition(&mut self, opcode: u8, body: &[u8]) -> [u8; REPLY_LEN] {
        let Some(v) = self.vault.as_mut() else {
            return [STATUS_ERR_STATE; REPLY_LEN];
        };
        if body.len() < 8 {
            return Self::encode_reply(STATUS_DENY_POLICY, v, 0, 0);
        }
        let intent_hash = u64::from_le_bytes(body[0..8].try_into().unwrap());
        let Some(idx) = self.escrows.iter().position(|p| p.intent_hash == intent_hash) else {
            return Self::encode_reply(STATUS_DENY_POLICY, v, 0, 0);
        };
        let p = self.escrows.swap_remove(idx);
        v.escrowed -= p.amount_minor;
        v.wal_seq += 1;
        match opcode {
            3 => {
                v.settled += p.amount_minor;
                self.guard.record_settled(intent_hash);
            }
            4 => {
                v.remaining += p.amount_minor;
            }
            5 => {
                v.quarantined += p.amount_minor;
                v.quarantine_count += 1;
                v.circuit_open = Vault::should_trip_circuit(v.quarantined, v.daily_cap, v.quarantine_count);
                self.quarantines.push(QuarantineCase {
                    amount_minor: p.amount_minor,
                    intent_hash: p.intent_hash,
                    customer_hash: p.customer_hash,
                });
            }
            _ => {}
        }
        Self::encode_reply(STATUS_OK, v, 0, 0)
    }

    fn handle_reconcile(&mut self, body: &[u8]) -> [u8; REPLY_LEN] {
        let Some(v) = self.vault.as_mut() else {
            return [STATUS_ERR_STATE; REPLY_LEN];
        };
        if body.len() < 9 {
            return Self::encode_reply(STATUS_DENY_POLICY, v, 0, 0);
        }
        let intent_hash = u64::from_le_bytes(body[0..8].try_into().unwrap());
        let paid = body[8] == 1;
        let Some(idx) = self.quarantines.iter().position(|q| q.intent_hash == intent_hash) else {
            return Self::encode_reply(STATUS_DENY_POLICY, v, 0, 0);
        };
        let q = self.quarantines.swap_remove(idx);
        v.quarantined -= q.amount_minor;
        v.quarantine_count -= 1;
        if paid {
            v.settled += q.amount_minor;
            self.guard.record_settled(intent_hash);
        } else {
            v.remaining += q.amount_minor;
        }
        v.circuit_open = Vault::should_trip_circuit(v.quarantined, v.daily_cap, v.quarantine_count);
        v.wal_seq += 1;
        Self::encode_reply(STATUS_OK, v, 0, 0)
    }

    fn handle_rollover(&mut self, body: &[u8]) -> [u8; REPLY_LEN] {
        let Some(v) = self.vault.as_mut() else {
            return [STATUS_ERR_STATE; REPLY_LEN];
        };
        if body.len() != 8 {
            return Self::encode_reply(STATUS_DENY_POLICY, v, 0, 0);
        }
        let next_epoch = u64::from_le_bytes(body[0..8].try_into().unwrap());
        if next_epoch <= v.epoch {
            return Self::encode_reply(STATUS_DENY_POLICY, v, 0, 0);
        }
        let locked = v.escrowed + v.quarantined;
        let effective_cap = v.pending_daily_cap.max(locked);
        v.daily_cap = effective_cap;
        v.remaining = effective_cap - locked;
        v.settled = 0;
        v.ops_remaining = v.ops_cap;
        v.epoch = next_epoch;
        v.circuit_open = Vault::should_trip_circuit(v.quarantined, v.daily_cap, v.quarantine_count);
        v.wal_seq += 1;
        Self::encode_reply(STATUS_OK, v, 0, 0)
    }

    fn handle_stage_cap(&mut self, body: &[u8]) -> [u8; REPLY_LEN] {
        let Some(v) = self.vault.as_mut() else {
            return [STATUS_ERR_STATE; REPLY_LEN];
        };
        if body.len() != 8 {
            return Self::encode_reply(STATUS_DENY_POLICY, v, 0, 0);
        }
        let new_cap = u64::from_le_bytes(body[0..8].try_into().unwrap());
        if new_cap == 0 || new_cap < v.max_per_action {
            return Self::encode_reply(STATUS_DENY_POLICY, v, 0, 0);
        }
        v.pending_daily_cap = new_cap;
        v.wal_seq += 1;
        Self::encode_reply(STATUS_OK, v, 0, 0)
    }
}

fn main() -> io::Result<()> {
    let mut stdin = io::stdin().lock();
    let mut stdout = io::stdout().lock();
    let mut engine = Engine::new();

    loop {
        let mut len_buf = [0u8; 4];
        match stdin.read_exact(&mut len_buf) {
            Ok(()) => {}
            Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => return Ok(()),
            Err(e) => return Err(e),
        }
        let frame_len = u32::from_le_bytes(len_buf) as usize;
        if frame_len < 5 || frame_len > MAX_FRAME_BYTES {
            std::process::exit(2);
        }
        let mut frame = vec![0u8; frame_len];
        stdin.read_exact(&mut frame)?;
        if &frame[0..4] != b"PLK4" {
            std::process::exit(2);
        }
        let reply = engine.process(frame[4], &frame[5..]);
        stdout.write_all(&reply)?;
        stdout.flush()?;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn init_body(rem: u64, esc: u64, quar: u64, sett: u64, cap: u64, slots: &[(bool, u64, u64, u64)]) -> Vec<u8> {
        let mut b = Vec::new();
        b.extend_from_slice(&1u64.to_le_bytes());     // vault_id
        b.push(1u8);                                   // USD_CENTS
        b.extend_from_slice(&rem.to_le_bytes());
        b.extend_from_slice(&esc.to_le_bytes());
        b.extend_from_slice(&quar.to_le_bytes());
        b.extend_from_slice(&sett.to_le_bytes());
        b.extend_from_slice(&cap.to_le_bytes());
        b.extend_from_slice(&cap.to_le_bytes());       // pending_cap
        b.extend_from_slice(&15_000u64.to_le_bytes()); // max_per_tx
        b.extend_from_slice(&8u32.to_le_bytes());      // ops_cap
        b.extend_from_slice(&8u32.to_le_bytes());      // ops_rem
        b.extend_from_slice(&1u64.to_le_bytes());      // wal_seq
        b.extend_from_slice(&1u64.to_le_bytes());      // epoch
        b.extend_from_slice(&1000u64.to_le_bytes());   // last_ts
        b.extend_from_slice(&(slots.len() as u32).to_le_bytes());
        b.extend_from_slice(&0u32.to_le_bytes());
        b.extend_from_slice(&0u32.to_le_bytes());
        for &(is_q, ih, ch, amt) in slots {
            b.push(if is_q { 1 } else { 0 });
            b.extend_from_slice(&ih.to_le_bytes());
            b.extend_from_slice(&ch.to_le_bytes());
            b.extend_from_slice(&amt.to_le_bytes());
        }
        b
    }

    fn eval_body(amt: u64, ih: u64, ch: u64, ts: u64, cosign: Option<(u64, u64, u64, u64)>, feats: [f64; 8]) -> Vec<u8> {
        let mut b = Vec::new();
        b.extend_from_slice(&amt.to_le_bytes());
        b.extend_from_slice(&ih.to_le_bytes());
        b.extend_from_slice(&ch.to_le_bytes());
        b.extend_from_slice(&ts.to_le_bytes());
        match cosign {
            Some((ca, ce, cexp, cn)) => {
                b.push(1);
                b.extend_from_slice(&ca.to_le_bytes());
                b.extend_from_slice(&ce.to_le_bytes());
                b.extend_from_slice(&cexp.to_le_bytes());
                b.extend_from_slice(&cn.to_le_bytes());
            }
            None => {
                b.push(0);
                b.extend_from_slice(&[0u8; 32]);
            }
        }
        for f in feats {
            b.extend_from_slice(&f.to_le_bytes());
        }
        b
    }

    #[test]
    fn crash_recovery_promotes_escrows_to_quarantine_and_rejects_drift() {
        let mut eng = Engine::new();
        // Mismatched slot sum (esc=5000 but slot=4000) -> rejected
        let bad = init_body(95_000, 5_000, 0, 0, 100_000, &[(false, 99, 1, 4_000)]);
        assert_eq!(eng.process(1, &bad)[0], STATUS_DENY_POLICY);

        // Exact slot sum -> boots cleanly with pre-crash escrow promoted to quarantined
        let ok = init_body(95_000, 5_000, 0, 0, 100_000, &[(false, 99, 1, 5_000)]);
        let r = eng.process(1, &ok);
        assert_eq!(r[0], STATUS_OK);
        let v = eng.vault.as_ref().unwrap();
        assert_eq!(v.escrowed, 0);
        assert_eq!(v.quarantined, 5_000);
        assert_eq!(eng.quarantines.len(), 1);
    }

    #[test]
    fn settled_intent_replay_and_single_use_cosign_nonce_blocked() {
        let mut eng = Engine::new();
        eng.process(1, &init_body(100_000, 0, 0, 0, 100_000, &[]));

        let risky = [0.95, 0.01, 0.8, 0.5, 0.6, 0.05, 0.02, 0.7];
        // Risky request without cosign -> Exit 3
        let r1 = eng.process(2, &eval_body(14_000, 501, 77, 1010, None, risky));
        assert_eq!(r1[0], STATUS_REQUIRE_COSIGN);

        // Tampered cosign amount (approved 5000, tried 14000) -> still Exit 3!
        let r2 = eng.process(2, &eval_body(14_000, 501, 77, 1011, Some((5_000, 1, 2000, 888)), risky));
        assert_eq!(r2[0], STATUS_REQUIRE_COSIGN);

        // Exact cosign with nonce 888 -> succeeds and burns nonce 888
        let r3 = eng.process(2, &eval_body(14_000, 501, 77, 1012, Some((14_000, 1, 2000, 888)), risky));
        assert_eq!(r3[0], STATUS_OK);

        // Abort 4xx, then attempt to replay burned nonce 888 -> blocked (Exit 3)!
        eng.process(4, &501u64.to_le_bytes());
        let r4 = eng.process(2, &eval_body(14_000, 501, 77, 1013, Some((14_000, 1, 2000, 888)), risky));
        assert_eq!(r4[0], STATUS_REQUIRE_COSIGN);

        // Approve with fresh nonce 889, settle, then replay same intent 501 -> hard blocked (Exit 1)!
        assert_eq!(eng.process(2, &eval_body(14_000, 501, 77, 1014, Some((14_000, 1, 2000, 889)), risky))[0], STATUS_OK);
        assert_eq!(eng.process(3, &501u64.to_le_bytes())[0], STATUS_OK);
        let safe = [0.2, 0.9, 0.0, 0.0, 0.1, 0.9, 0.8, 0.1];
        assert_eq!(eng.process(2, &eval_body(5_000, 501, 77, 1015, None, safe))[0], STATUS_DENY_POLICY);
    }

    #[test]
    fn dry_run_shadow_mode_never_mutates_state_and_circuit_breaker_trips() {
        let mut eng = Engine::new();
        eng.process(1, &init_body(100_000, 0, 0, 0, 100_000, &[]));
        let safe = [0.2, 0.9, 0.0, 0.0, 0.1, 0.9, 0.8, 0.1];

        let before = eng.vault.clone().unwrap();
        let dry = eng.process(8, &eval_body(10_000, 701, 10, 1020, None, safe));
        assert_eq!(dry[0], STATUS_OK);
        let after = eng.vault.as_ref().unwrap();
        assert_eq!(before.remaining, after.remaining);
        assert_eq!(before.ops_remaining, after.ops_remaining);
        assert_eq!(before.wal_seq, after.wal_seq);

        // Quarantine 30,000 (30% of 100,000 cap) across 2 x 15,000 -> auto-trips Circuit Open!
        assert_eq!(eng.process(2, &eval_body(15_000, 801, 1, 1021, None, safe))[0], STATUS_OK);
        assert_eq!(eng.process(5, &801u64.to_le_bytes())[0], STATUS_OK);
        assert_eq!(eng.process(2, &eval_body(15_000, 802, 2, 1022, None, safe))[0], STATUS_OK);
        assert_eq!(eng.process(5, &802u64.to_le_bytes())[0], STATUS_OK);
        assert!(eng.vault.as_ref().unwrap().circuit_open);

        // Subsequent valid call rejected with STATUS_CIRCUIT_OPEN (4)
        assert_eq!(eng.process(2, &eval_body(5_000, 803, 3, 1023, None, safe))[0], STATUS_CIRCUIT_OPEN);
    }
}
