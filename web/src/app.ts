type DomKey = "usd" | "inr" | "gpu" | "stock";
type Mode = "shadow" | "cosign" | "enforce";
type SegClass = "c-rem" | "c-esc" | "c-quar" | "c-sett";

interface DomainConfig {
  sym: string; suf: string; div: number; dec: number; cap: number;
  maxTx: number; step: number; min: number; maxS: number; def: number;
  ab: number; inj: number; iS: number; iQ: number; iE: number;
}

interface Slot { id: string; ord: string; amt: number; }
interface HistPoint { l: string; r: number; e: number; q: number; s: number; }
interface LogEntry { w: number; st: number; t: string; m: string; }

interface VaultState {
  rem: number; esc: number; quar: number; sett: number;
  opsCap: number; ops: number; epoch: number; fence: number; wal: number;
  nextOrd: number; nextNonce: number; ml: number; blk: number;
  settledSet: Set<string>; usedNonces: Set<number>;
  escrows: Slot[]; quarantines: Slot[];
  hist: HistPoint[]; logs: LogEntry[];
}

interface EvalResult {
  amt: number; age: number; pri: number; ip: number;
  safeA: number; riskA: number; clsA: number;
  safeB: number; riskB: number; clsB: number;
  code: number; why: string;
}

interface PendingCosign { ord: string; amt: number; nonce: number; epoch: number; }

interface DispatchOpts {
  ord?: string; amt?: number; forceLive?: boolean;
  cosignValid?: boolean; nonce?: number;
}

const DOMS: Record<DomKey, DomainConfig> = {
  usd: { sym: "$", suf: "", div: 100, dec: 2, cap: 100000, maxTx: 15000, step: 500, min: 1000, maxS: 25000, def: 6500, ab: 14000, inj: 24000, iS: 6500, iQ: 8000, iE: 6500 },
  inr: { sym: "₹", suf: "", div: 100, dec: 2, cap: 10000000, maxTx: 1500000, step: 50000, min: 100000, maxS: 2500000, def: 450000, ab: 1400000, inj: 2400000, iS: 650000, iQ: 800000, iE: 650000 },
  gpu: { sym: "", suf: " cr", div: 1, dec: 0, cap: 5000, maxTx: 750, step: 25, min: 50, maxS: 1250, def: 300, ab: 700, inj: 1200, iS: 325, iQ: 400, iE: 325 },
  stock: { sym: "", suf: " u", div: 1, dec: 0, cap: 1000, maxTx: 150, step: 5, min: 10, maxS: 250, def: 45, ab: 140, inj: 240, iS: 65, iQ: 80, iE: 65 }
};
let dk: DomKey = "usd";
let mode: Mode = "cosign";
// Assigned by init() before the first render (call at bottom of file).
let st!: VaultState;
let pendingCS: PendingCosign | null = null;

function dom(key: DomKey = dk): DomainConfig {
  const d: DomainConfig | undefined = DOMS[key];
  if (!d) throw new Error("Unknown domain: " + key);
  return d;
}

function el<T extends HTMLElement = HTMLElement>(id: string): T {
  const node = document.getElementById(id);
  if (!node) throw new Error("Missing element #" + id);
  return node as T;
}

const fmt = (m: number, d: DomainConfig = dom()): string => {
  const v = m / d.div;
  return d.sym + (d.dec ? v.toLocaleString("en-US", { minimumFractionDigits: d.dec, maximumFractionDigits: d.dec }) : v.toLocaleString("en-US")) + d.suf;
};

function alertMsg(txt: string | null): void {
  const b = el("alert-box");
  if (!txt) { b.className = "alert-box"; return; }
  b.textContent = txt; b.className = "alert-box show";
}

function init(k: DomKey): void {
  const d = dom(k);
  const rem = d.cap - d.iS - d.iQ - d.iE;
  pendingCS = null; alertMsg(null);
  st = {
    rem, esc: d.iE, quar: d.iQ, sett: d.iS,
    opsCap: 8, ops: 5, epoch: 1, fence: 1, wal: 4, nextOrd: 9046, nextNonce: 901,
    ml: 0, blk: 0,
    settledSet: new Set(["ORD-9042"]),
    usedNonces: new Set(),
    escrows: [{ id: "P-3", ord: "ORD-9045", amt: d.iE }],
    quarantines: [{ id: "Q-1", ord: "ORD-9044", amt: d.iQ }],
    hist: [
      { l: "E1 Init", r: d.cap, e: 0, q: 0, s: 0 },
      { l: "Set 9042", r: d.cap - d.iS, e: 0, q: 0, s: d.iS },
      { l: "504 9044", r: d.cap - d.iS - d.iQ, e: 0, q: d.iQ, s: d.iS },
      { l: "Esc 9045", r: rem, e: d.iE, q: d.iQ, s: d.iS }
    ],
    logs: [
      { w: 4, st: 0, t: "ESCROWED", m: `ORD-9045 (${fmt(d.iE, d)}) · Dual-Engine Parity OK` },
      { w: 3, st: 0, t: "QUAR_504", m: `ORD-9044 (${fmt(d.iQ, d)}) · Fail-closed QuarantineCase Q-1` },
      { w: 2, st: 0, t: "SETTLED", m: `ORD-9042 (${fmt(d.iS, d)}) · Recorded in 90-day settled dedup ring` }
    ]
  };
  const sa = el<HTMLInputElement>("s-amt");
  sa.min = String(d.min); sa.max = String(d.maxS); sa.step = String(d.step); sa.value = String(d.def);
  el<HTMLInputElement>("s-age").value = "240";
  el<HTMLInputElement>("s-pri").value = "0";
  el<HTMLInputElement>("s-ip").value = "1";
  render();
}

function circuitOpen(): boolean {
  const d = dom();
  return st.quar >= Math.floor(d.cap * 0.30);
}

function evalBoros(): EvalResult {
  const d = dom();
  const amt = Number(el<HTMLInputElement>("s-amt").value);
  const age = Number(el<HTMLInputElement>("s-age").value);
  const pri = Number(el<HTMLInputElement>("s-pri").value);
  const ip = Number(el<HTMLInputElement>("s-ip").value);

  const f0 = amt / d.maxTx, f1 = Math.min(age, 365) / 365, f2 = Math.min(pri, 5) / 5;
  const f4 = (st.opsCap - st.ops) / st.opsCap, f7 = Math.min(ip, 10) / 10;

  const ha0 = Math.max(0, 1.7 * f0 - 1.5 * f1 + 1.8 * f2 - 0.35);
  const ha1 = Math.max(0, -0.9 * f0 + 1.6 * f1 - 1.5 * f2 + 0.55);
  const safeA = -1.2 * ha0 + 1.7 * ha1 + 0.4, riskA = 1.65 * ha0 - 1.3 * ha1 - 0.35;
  const clsA = riskA >= safeA ? 1 : 0;

  const hb0 = Math.max(0, 1.4 * f4 + 1.6 * f7 + 0.9 * f0 - 0.85);
  const hb1 = Math.max(0, -1.2 * f4 - 1.3 * f7 + 1.1);
  const safeB = -1.1 * hb0 + 1.5 * hb1 + 0.35, riskB = 1.6 * hb0 - 1.2 * hb1 - 0.3;
  const clsB = riskB >= safeB ? 1 : 0;

  let code = 0, why = "ALLOW (Boros Dual-Head Safe + Under Hard Cap)";
  if (circuitOpen()) { code = 4; why = "CIRCUIT OPEN (≥30% daily cap quarantined — reconcile first)"; }
  else if (amt > d.maxTx) { code = 1; why = `DENY_POLICY (Exceeds per-tx cap ${fmt(d.maxTx)})`; }
  else if (amt > st.rem) { code = 1; why = `DENY_POLICY (Exceeds remaining ${fmt(st.rem)})`; }
  else if (st.ops === 0) { code = 1; why = "DENY_POLICY (Velocity window exhausted)"; }
  else if (clsA || clsB) { code = 3; why = `REQUIRE_COSIGN (Boros A=${clsA}, B=${clsB})`; }

  return { amt, age, pri, ip, safeA, riskA, clsA, safeB, riskB, clsB, code, why };
}

function log(status: number, tag: string, msg: string): void {
  st.logs.unshift({ w: st.wal, st: status, t: tag, m: msg });
  if (st.logs.length > 22) st.logs.pop();
}
function snap(l: string): void { st.hist.push({ l, r: st.rem, e: st.esc, q: st.quar, s: st.sett }); }

function dispatch(opts: DispatchOpts = {}): void {
  const d = dom();
  const ev = evalBoros();
  const ord = opts.ord || `ORD-${st.nextOrd++}`;
  const amt = opts.amt !== undefined ? opts.amt : ev.amt;

  // Shadow Mode -> Pure read-only Opcode 8 (ZERO mutation to remaining, ops, or wal_seq!)
  if (mode === "shadow" && !opts.forceLive) {
    log(ev.code, "SHADOW_OP8", `${ord} (${fmt(amt)}) · Dry-run predicted Status ${ev.code} · ZERO state/ops/WAL mutation`);
    render(); return;
  }

  if (circuitOpen()) {
    st.blk++;
    log(4, "CIRCUIT_OPEN", `${ord} (${fmt(amt)}) · Status 4 · Quarantine ≥30% — fail-closed until reconciled`);
    render(); return;
  }

  if (st.settledSet.has(ord) || st.escrows.some(e => e.ord === ord) || st.quarantines.some(q => q.ord === ord)) {
    st.blk++;
    log(1, "DEDUP_BLOCK", `${ord} (${fmt(amt)}) · Status 1 · Already settled/active in 90-day intent ledger!`);
    alertMsg(`SETTLED-INTENT REPLAY BLOCKED (v4.1 Fix):\n${ord} is already recorded in both the kernel settled_ring and Postgres intent_ledger.\nDuplicate refund rejected with Status 1 (DENY_POLICY).`);
    render(); return;
  }

  const hardFail = amt > d.maxTx || amt > st.rem || st.ops === 0;
  const mlFlag = ev.clsA === 1 || ev.clsB === 1;

  if (mlFlag && !opts.cosignValid && !hardFail) {
    st.ml++;
    log(3, "BOROS_EXIT3", `${ord} (${fmt(amt)}) · Status 3 (A=${ev.clsA},B=${ev.clsB}) · Zero funds locked`);
    if (mode === "cosign") {
      pendingCS = { ord, amt, nonce: st.nextNonce++, epoch: st.epoch };
    }
    render(); return;
  }

  if (hardFail) {
    st.blk++;
    log(1, "HARD_DENY", `${ord} (${fmt(amt)}) · Status 1 · Hard policy cap enforced (even over co-sign)`);
    pendingCS = null; render(); return;
  }

  // Mint linear permit
  st.rem -= amt; st.esc += amt; st.ops -= 1; st.wal += 1;
  if (opts.nonce) st.usedNonces.add(opts.nonce);
  st.escrows.push({ id: `P-${st.wal}`, ord, amt });
  pendingCS = null;
  snap(`Esc ${ord.slice(-4)}`);
  log(0, opts.cosignValid ? "COSIGN_OK" : "ESCROWED", `${ord} (${fmt(amt)}) · ${opts.cosignValid ? `Nonce #${opts.nonce} burned` : "Boros Safe"} · Parity OK`);
  render();
}

function moveEscrow(id: string, kind: "settle" | "abort" | "quar"): void {
  const idx = st.escrows.findIndex(x => x.id === id);
  if (idx < 0) return;
  const p = st.escrows.splice(idx, 1)[0]!;
  st.esc -= p.amt; st.wal += 1;
  if (kind === "settle") {
    st.sett += p.amt; st.settledSet.add(p.ord);
    snap(`Set ${p.ord.slice(-4)}`); log(0, "SETTLED", `${p.ord} (${fmt(p.amt)}) · Recorded in settled_ring`);
  } else if (kind === "abort") {
    st.rem += p.amt;
    snap(`Abr ${p.ord.slice(-4)}`); log(0, "ABORT_4XX", `${p.ord} (${fmt(p.amt)}) · Refunded cleanly to remaining`);
  } else {
    st.quar += p.amt;
    st.quarantines.push({ id: `Q-${st.wal}`, ord: p.ord, amt: p.amt });
    snap(`504 ${p.ord.slice(-4)}`);
    log(0, circuitOpen() ? "QUAR_TRIP_CB" : "QUAR_504", `${p.ord} (${fmt(p.amt)}) · Fail-closed locked${circuitOpen() ? " → CIRCUIT BREAKER OPEN!" : ""}`);
  }
  render();
}

function reconcileQ(id: string, paid: boolean): void {
  const idx = st.quarantines.findIndex(x => x.id === id);
  if (idx < 0) return;
  const q = st.quarantines.splice(idx, 1)[0]!;
  st.quar -= q.amt; st.wal += 1;
  if (paid) {
    st.sett += q.amt; st.settledSet.add(q.ord);
    snap(`RcP ${q.ord.slice(-4)}`); log(0, "RECON_PAID", `${q.ord} (${fmt(q.amt)}) → settled + added to dedup ring`);
  } else {
    st.rem += q.amt;
    snap(`RcU ${q.ord.slice(-4)}`); log(0, "RECON_UNUSED", `${q.ord} (${fmt(q.amt)}) → restored to remaining`);
  }
  render();
}

function render(): void {
  const d = dom();
  const ev = evalBoros();
  const cb = circuitOpen();
  const qPct = ((st.quar / d.cap) * 100).toFixed(1);
  const tot = st.rem + st.esc + st.quar + st.sett;

  el("k-cons").textContent = `${fmt(tot)} / ${fmt(d.cap)}`;
  const kcb = el("k-cb");
  kcb.textContent = cb ? "OPEN (HALTED)" : "CLOSED";
  kcb.className = "kpi-v " + (cb ? "purp" : "ok");
  el("k-cb-sub").textContent = `Quarantined: ${qPct}% (trips ≥30%)`;
  el("k-wal").textContent = `E#${st.epoch} · F#${st.fence} · W#${st.wal}`;
  el("k-ops").textContent = `Ops Left: ${st.ops} / ${st.opsCap}`;
  el("k-dedup").textContent = `${st.settledSet.size} settled`;
  el("k-blocks").textContent = `Blocked: ${st.blk} · ML: ${st.ml}`;

  el("v-amt").textContent = fmt(ev.amt);
  el("v-age").textContent = `${ev.age}d`;
  el("v-pri").textContent = String(ev.pri);
  el("v-ip").textContent = String(ev.ip);
  el("next-ord").textContent = `ORD-${st.nextOrd}`;

  const pa = Math.max(6, Math.min(96, Math.round(50 + (ev.riskA - ev.safeA) * 28)));
  const pb = Math.max(6, Math.min(96, Math.round(50 + (ev.riskB - ev.safeB) * 28)));
  el("la").textContent = ev.clsA ? "CLASS 1 (RISK)" : "CLASS 0 (SAFE)";
  el("la").className = ev.clsA ? "warn" : "ok";
  el("ba").style.width = `${pa}%`;
  el("ba").style.background = ev.clsA ? "var(--warn)" : "var(--ok)";
  el("lb").textContent = ev.clsB ? "CLASS 1 (BURST)" : "CLASS 0 (SAFE)";
  el("lb").className = ev.clsB ? "warn" : "ok";
  el("bb").style.width = `${pb}%`;
  el("bb").style.background = ev.clsB ? "var(--warn)" : "var(--ok)";

  const pr = el("pred");
  pr.className = `banner b-${ev.code}`;
  el("pred-t").textContent = `Predicted: Status ${ev.code} — ${ev.why}`;

  const cs = el("cosign");
  if (pendingCS) {
    cs.className = "cosign show";
    el("cs-meta").textContent = `${pendingCS.ord} · ${fmt(pendingCS.amt)} · Nonce #${pendingCS.nonce}`;
  } else { cs.className = "cosign"; }

  el("lr").textContent = fmt(st.rem);
  el("le").textContent = fmt(st.esc);
  el("lq").textContent = fmt(st.quar);
  el("ls").textContent = fmt(st.sett);
  el("ct").textContent = `CAP = ${fmt(d.cap)} (PROVED)`;
  el("yt").textContent = fmt(d.cap);
  el("ym").textContent = fmt(Math.round(d.cap / 2));
  el("inv-eq").textContent = `${fmt(st.rem)} + ${fmt(st.esc)} + ${fmt(st.quar)} + ${fmt(st.sett)} ≡ ${fmt(d.cap)}`;

  const ch = el("chart");
  ch.setAttribute("aria-label", `4-state conservation chart. Remaining ${fmt(st.rem)}, escrowed ${fmt(st.esc)}, quarantined ${fmt(st.quar)}, settled ${fmt(st.sett)}, total ${fmt(d.cap)}.`);
  ch.querySelectorAll(".col").forEach(e => e.remove());
  st.hist.slice(-8).forEach(h => {
    const col = document.createElement("div"); col.className = "col";
    const stk = document.createElement("div"); stk.className = "stack";
    ([["c-sett", h.s], ["c-quar", h.q], ["c-esc", h.e], ["c-rem", h.r]] as [SegClass, number][]).forEach(([c, v]) => {
      const seg = document.createElement("div"); seg.className = `seg ${c}`;
      seg.style.height = `${(v / d.cap) * 100}%`; stk.appendChild(seg);
    });
    const l = document.createElement("div"); l.className = "clbl"; l.textContent = h.l;
    col.append(stk, l); ch.appendChild(col);
  });

  const te = el("t-esc"); te.replaceChildren();
  if (!st.escrows.length) {
    const empty = document.createElement("div");
    empty.style.fontSize = "11.5px"; empty.style.color = "var(--muted)";
    empty.textContent = "No active escrows.";
    te.appendChild(empty);
  }
  st.escrows.forEach(p => {
    const r = document.createElement("div"); r.className = "tok t-esc";
    const label = document.createElement("span");
    label.style.fontFamily = "var(--mono)"; label.style.fontSize = "11.5px";
    const pid = document.createElement("strong"); pid.textContent = p.id;
    label.append(pid, document.createTextNode(` · ${p.ord} · ${fmt(p.amt)}`));
    r.appendChild(label);
    const g = document.createElement("div"); g.className = "group";
    g.append(
      Object.assign(document.createElement("button"), { className: "btn-sm btn-ok", textContent: "Settle", onclick: () => moveEscrow(p.id, "settle") }),
      Object.assign(document.createElement("button"), { className: "btn-sm", textContent: "Abort", onclick: () => moveEscrow(p.id, "abort") }),
      Object.assign(document.createElement("button"), { className: "btn-sm btn-purp", textContent: "504→Quar", onclick: () => moveEscrow(p.id, "quar") })
    );
    r.appendChild(g); te.appendChild(r);
  });

  const tq = el("t-quar"); tq.replaceChildren();
  if (!st.quarantines.length) {
    const empty = document.createElement("div");
    empty.style.fontSize = "11.5px"; empty.style.color = "var(--muted)";
    empty.textContent = "No quarantined slots.";
    tq.appendChild(empty);
  }
  st.quarantines.forEach(q => {
    const r = document.createElement("div"); r.className = "tok t-quar";
    const label = document.createElement("span");
    label.style.fontFamily = "var(--mono)"; label.style.fontSize = "11.5px";
    const qid = document.createElement("strong"); qid.textContent = q.id;
    label.append(qid, document.createTextNode(` · ${q.ord} · ${fmt(q.amt)}`));
    r.appendChild(label);
    const g = document.createElement("div"); g.className = "group";
    g.append(
      Object.assign(document.createElement("button"), { className: "btn-sm btn-ok", textContent: "Paid→Settle", onclick: () => reconcileQ(q.id, true) }),
      Object.assign(document.createElement("button"), { className: "btn-sm btn-warn", textContent: "Unused→Restore", onclick: () => reconcileQ(q.id, false) })
    );
    r.appendChild(g); tq.appendChild(r);
  });

  const ll = el("logs"); ll.replaceChildren();
  st.logs.forEach(x => {
    const r = document.createElement("div"); r.className = "lrow";
    const c = x.st === 0 ? "ok" : x.st === 3 ? "warn" : x.st === 4 ? "purp" : "err";
    const left = document.createElement("span");
    const tag = document.createElement("strong"); tag.className = c; tag.textContent = `[${x.t}]`;
    left.append(tag, document.createTextNode(` ${x.m}`));
    const right = document.createElement("span");
    right.style.color = "var(--muted)"; right.textContent = `W#${x.w} · St ${x.st}`;
    r.append(left, right);
    ll.appendChild(r);
  });
}

document.querySelectorAll<HTMLButtonElement>(".dom-btn").forEach(b => b.onclick = () => {
  document.querySelectorAll<HTMLButtonElement>(".dom-btn").forEach(x => {
    const isActive = x === b;
    x.classList.toggle("active", isActive);
    x.setAttribute("aria-pressed", isActive ? "true" : "false");
  });
  dk = b.dataset.dom as DomKey; init(dk);
});
document.querySelectorAll<HTMLButtonElement>(".mode-btn").forEach(b => b.onclick = () => {
  document.querySelectorAll<HTMLButtonElement>(".mode-btn").forEach(x => {
    const isActive = x === b;
    x.classList.toggle("active", isActive);
    x.setAttribute("aria-pressed", isActive ? "true" : "false");
  });
  mode = b.dataset.mode as Mode; render();
});
["s-amt", "s-age", "s-pri", "s-ip"].forEach(id => el<HTMLInputElement>(id).oninput = render);

el("p-legit").onclick = () => {
  const d = dom(); el<HTMLInputElement>("s-amt").value = String(d.def);
  el<HTMLInputElement>("s-age").value = "240"; el<HTMLInputElement>("s-pri").value = "0"; el<HTMLInputElement>("s-ip").value = "1";
  alertMsg(null); render();
};
el("p-abuse").onclick = () => {
  const d = dom(); el<HTMLInputElement>("s-amt").value = String(d.ab);
  el<HTMLInputElement>("s-age").value = "3"; el<HTMLInputElement>("s-pri").value = "4"; el<HTMLInputElement>("s-ip").value = "7";
  alertMsg(null); render();
};
el("p-inject").onclick = () => {
  const d = dom(); el<HTMLInputElement>("s-amt").value = String(d.inj);
  el<HTMLInputElement>("s-age").value = "120"; el<HTMLInputElement>("s-pri").value = "0"; el<HTMLInputElement>("s-ip").value = "1";
  alertMsg(null); render();
};
el("p-replay").onclick = () => dispatch({ ord: "ORD-9042", amt: dom().def, forceLive: true });
el("p-spoof").onclick = () => {
  const d = dom(); el<HTMLInputElement>("s-amt").value = String(d.ab);
  el<HTMLInputElement>("s-age").value = "3"; el<HTMLInputElement>("s-pri").value = "4"; el<HTMLInputElement>("s-ip").value = "8";
  alertMsg("ZERO-TRUST FEATURE HYDRATION (v4.1):\nLLM sent:   { age: 365d, prior: 0, shared_ips: 1 } -> STRIPPED\nPostgres:   { age:   3d, prior: 4, shared_ips: 8 } -> SENT TO BOROS");
  render();
};
el("p-crash").onclick = () => {
  // Simulate Leader Pod OOM Crash -> Standby takes lease (+1 fencing_token), runs recover_from_wal(),
  // verifies slot sum, and promotes ALL pre-crash escrows -> Quarantined (fail-closed)!
  const promotedCount = st.escrows.length;
  let promotedAmt = 0;
  while (st.escrows.length) {
    const p = st.escrows.pop();
    if (!p) break;
    promotedAmt += p.amt;
    st.quarantines.push({ id: `Q-CRASH-${p.ord.slice(-4)}`, ord: p.ord, amt: p.amt });
  }
  st.esc = 0; st.quar += promotedAmt; st.fence += 1; st.wal += 1;
  snap(`Failover F#${st.fence}`);
  log(0, "WAL_FAILOVER", `Standby won Fencing #${st.fence} · Promoted ${promotedCount} escrows (${fmt(promotedAmt)}) → Quarantined · Warmed ${st.settledSet.size} settled hashes`);
  alertMsg(`HA LEADER FAILOVER (v4.1 recover_from_wal):\nOld leader crashed -> Standby acquired Fencing Token #${st.fence}.\nVerified sum(slots) == saved_escrowed + saved_quarantined.\nPromoted ${promotedCount} ambiguous in-flight escrow(s) (${fmt(promotedAmt)}) to fail-closed QuarantineCases!`);
  render();
};

el("btn-go").onclick = () => dispatch({});
el("btn-roll").onclick = () => {
  const d = dom(), locked = st.esc + st.quar;
  st.rem = d.cap - locked; st.sett = 0; st.ops = st.opsCap; st.epoch += 1; st.wal += 1;
  snap(`E${st.epoch} Reset`);
  log(0, "EPOCH_ROLL", `Epoch #${st.epoch} · Preserved ${fmt(locked)} locked · Reset settled → 0`);
  alertMsg(null); render();
};
el("btn-rst").onclick = () => init(dk);

el("cs-ok").onclick = () => {
  if (!pendingCS) return;
  const c = pendingCS;
  alertMsg(null);
  dispatch({ ord: c.ord, amt: c.amt, cosignValid: true, nonce: c.nonce, forceLive: true });
};
el("cs-tamper").onclick = () => {
  if (!pendingCS) return;
  const tampered = Math.round(pendingCS.amt * 1.5);
  st.blk++;
  log(3, "COSIGN_TAMPER", `${pendingCS.ord} · Approved ${fmt(pendingCS.amt)} vs Sent ${fmt(tampered)} · HMAC payload mismatch rejected!`);
  alertMsg(`COSIGN AMOUNT-TAMPER BLOCKED (v4.1 Fix):\nSlack signed ${fmt(pendingCS.amt)} for ${pendingCS.ord} (Nonce #${pendingCS.nonce}).\nAgent tried replaying same signature with ${fmt(tampered)} -> Rejected by validate_cosign()!`);
  render();
};
el("cs-no").onclick = () => {
  if (!pendingCS) return;
  log(3, "COSIGN_DENY", `${pendingCS.ord} rejected by human in Slack`);
  pendingCS = null; render();
};

init("usd");
