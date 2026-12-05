"""SRP-1.0 swap-review evidence: compute R1-R7 and the mechanical outcome for each proposal.

Implements the prospectively-specified rubric (docs/evaluation/swap-review-protocol.md) deterministically
from the saved runs. With --reviewer it stamps an experimental review ledger (reviewer name, decision,
timestamp, non_blind) — an experimental record, NOT the app's authenticated approval (detectforge review,
which validates a reviewer key) and NOT cryptographic signing. No model calls.
"""

import argparse
import json
from datetime import UTC, datetime
from pathlib import Path

from detectforge.ui.lookalikes import firing_lookalikes, load_lookalikes


def _now() -> str:
    return datetime.now(UTC).isoformat()


def _criteria(d: dict, lookalikes) -> dict:
    run = d["run"]
    he = d.get("heldout_evaluation") or {}
    final = run.get("final_rule_yaml") or ""
    gave_up = run.get("final_source") != "accepted" or run.get("status") != "passed" or not final.strip()
    hb, ha = he.get("evasion_resistance_before"), he.get("evasion_resistance_after")
    per = he.get("per_transform") or {}

    cat_regress = any(
        e.get("attacks", 0) > 0
        and e.get("resistance_before") is not None
        and e.get("resistance_after") is not None
        and e["resistance_after"] < e["resistance_before"] - 1e-9
        for e in per.values()
    )
    lost = len(he.get("lost_event_ids") or [])
    fa_scored = he.get("false_alarms_after")
    fa_look = None if gave_up else len(firing_lookalikes(final, lookalikes))

    r = {
        "R1_gate": "pass" if (run.get("gate") or {}).get("passed") else "fail",
        "R2_aggregate": "pass" if (hb is None or ha is None or ha >= hb - 1e-9) else "fail",
        "R3_category": "fail" if cat_regress else "pass",
        "R4_event": "fail" if lost > 0 else "pass",
        "R5_scored_fp": "pass" if fa_scored == 0 else ("unavailable" if fa_scored is None else "fail"),
        "R6_lookalike_fp": "n/a" if fa_look is None else ("pass" if fa_look == 0 else "fail"),
        "R7_evidence": "pass" if (hb is not None and ha is not None) else "unavailable",
    }
    codes = {
        "R1_gate": "R1_GATE",
        "R2_aggregate": "R2_AGGREGATE_REGRESSION",
        "R3_category": "R3_CATEGORY_REGRESSION",
        "R4_event": "R4_EVENT_REGRESSION",
        "R5_scored_fp": "R5_BENIGN_FP",
        "R6_lookalike_fp": "R6_LOOKALIKE_FP",
        "R7_evidence": "R7_INSUFFICIENT_EVIDENCE",
    }
    if gave_up:
        decision, reasons = "not-reviewable", ["NO_CANDIDATE"]
    else:
        reasons = [codes[k] for k, v in r.items() if v == "fail"]
        decision = "reject" if reasons else "approve"
        if any(v == "unavailable" for v in r.values()):
            decision, reasons = "not-reviewable", [*reasons, "R7_INSUFFICIENT_EVIDENCE"]
    return {
        "technique": run.get("technique"),
        "heldout_before": hb,
        "heldout_after": ha,
        "scored_fp": fa_scored,
        "lookalike_fp": fa_look,
        "criteria": r,
        "mechanical_outcome": decision,
        "reason_codes": sorted(set(reasons)),
    }


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--runs", required=True, type=Path)
    ap.add_argument("--data", type=Path, default=Path("data"))
    ap.add_argument("--out", type=Path, help="write decision scaffold jsonl here")
    ap.add_argument("--reviewer", help="ratify: stamp the mechanical outcome as this reviewer's decision")
    args = ap.parse_args()
    lookalikes = load_lookalikes(args.data)

    rows, scaffold = [], []
    for f in sorted(args.runs.glob("*.json")):
        if f.name.endswith(".review.json"):
            continue
        d = json.loads(f.read_text(encoding="utf-8-sig"))
        if not isinstance(d, dict) or d.get("run", {}).get("mode") != "harden":
            continue
        ev = _criteria(d, lookalikes)
        tid = d["run"]["trace_id"]
        rows.append((tid, ev))
        entry = {"run_id": tid, "protocol": "SRP-1.0", **ev, "final_decision": None, "reviewer": None}
        if args.reviewer:  # human ratifies; records a reviewer name (not signing, not app approval)
            entry["final_decision"] = ev["mechanical_outcome"]
            entry["reviewer"] = args.reviewer
            entry["decided_at"] = _now()
            entry["non_blind"] = True  # reviewer had prior exposure to aggregate results
        scaffold.append(entry)

    print(f"SRP-1.0 evidence for {len(rows)} proposals (mechanical outcome; human ratifies + records)\n")
    print(f"{'run':8} {'tech':11} {'held b->a':>12} {'sFP':>4} {'lookFP':>7} outcome   reasons")
    for tid, ev in rows:
        hb = "n/a" if ev["heldout_before"] is None else f"{round(100 * ev['heldout_before'])}%"
        ha = "n/a" if ev["heldout_after"] is None else f"{round(100 * ev['heldout_after'])}%"
        lf = "-" if ev["lookalike_fp"] is None else ev["lookalike_fp"]
        print(
            f"{tid[:8]:8} {ev['technique']:11} {hb + '->' + ha:>12} {ev['scored_fp']!s:>4} {lf!s:>7} "
            f"{ev['mechanical_outcome']:9} {','.join(ev['reason_codes'])}"
        )
    counts = {
        k: sum(1 for _, e in rows if e["mechanical_outcome"] == k)
        for k in ("approve", "reject", "not-reviewable")
    }
    a, rj, nr = counts["approve"], counts["reject"], counts["not-reviewable"]
    print(f"\nmechanical: {a} approve, {rj} reject, {nr} not-reviewable (of {len(rows)})")
    if args.out:
        args.out.write_text("\n".join(json.dumps(s) for s in scaffold) + "\n", encoding="utf-8")
        print(f"scaffold -> {args.out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
