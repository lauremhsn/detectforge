"""#24: record the per-event VM verification as a side artifact.

The VM behavior check already verified whether each disguised command still carries out the attack;
the verdicts sit in vm_results.jsonl. This records a verified flag per event from those verdicts,
WITHOUT editing the frozen events (that would change events_sha and break the committed agent-run
matching). Base attacks ran as the reference, so they're verified true. Deterministic, post-hoc.

    df scripts/record_verified.py
"""

import argparse
import json
from collections import Counter
from pathlib import Path

from detectforge.config import get_settings
from detectforge.events import load_events

KEPT = {"same-outcome", "effect-preserved"}  # disguise still carries out the attack
BROKE = {"outcome-differs", "effect-lost"}  # disguise no longer works -> shouldn't count as evasion


def _verified(verdict: str) -> bool | None:
    if verdict in KEPT:
        return True
    if verdict in BROKE:
        return False
    return None  # inconclusive


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--vm", type=Path, default=Path("data/eval/results/vm_results.jsonl"))
    ap.add_argument("--out", type=Path, default=Path("data/eval/results/verified.json"))
    args = ap.parse_args()

    d = get_settings().data_dir
    base = load_events(d / "eval" / "base_events.jsonl")
    muts = load_events(d / "eval" / "mutations.jsonl")
    vm = [json.loads(line) for line in args.vm.read_text(encoding="utf-8-sig").splitlines() if line.strip()]

    verdict_by_id = {r["event_id"]: r["verdict"] for r in vm}
    ran_bases = {r["base_id"] for r in vm}  # a base is verified if the VM ran it as the reference

    verified = {}
    for e in muts:
        if e.event_id in verdict_by_id:
            verified[e.event_id] = {
                "verified": _verified(verdict_by_id[e.event_id]),
                "verdict": verdict_by_id[e.event_id],
            }
    for e in base:
        if e.event_id in ran_bases:
            verified[e.event_id] = {"verified": True, "verdict": "base-ran"}

    total = len(base) + len(muts)
    dist = Counter(v["verified"] for v in verified.values())
    print(f"events: {total} ({len(base)} base + {len(muts)} mutations)")
    print(f"verification recorded for: {len(verified)}  (uncovered: {total - len(verified)})")
    print(f"  verified true:  {dist[True]}")
    print(f"  verified false: {dist[False]}  (disguise broke the attack - excluded from evasion scoring)")
    print(f"  inconclusive:   {dist[None]}")

    args.out.parent.mkdir(parents=True, exist_ok=True)
    payload = {
        "source": args.vm.name,
        "summary": {
            "events": total,
            "recorded": len(verified),
            "verified_true": dist[True],
            "verified_false": dist[False],
            "inconclusive": dist[None],
        },
        "verified": verified,
    }
    args.out.write_text(json.dumps(payload, indent=2), encoding="utf-8")
    print(f"\nwrote {args.out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
