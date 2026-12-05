"""Authoritative diagnostic: selects the SAME runs `eval compare --split test` uses,
by matching each rule's saved runs on the current per-rule setup key (so runs scored on
an older frozen dataset are excluded). Separates observed held-out behaviour from the
human decision. Reads only; no model calls, no reruns.
"""

import sys
from collections import defaultdict
from pathlib import Path

import yaml

from detectforge.agent.batch import _completed_runs
from detectforge.agent.runner import run_provenance, scope_events
from detectforge.config import get_settings
from detectforge.eval.arms import _match_key
from detectforge.events import load_events
from detectforge.reference.index import ReferenceIndex

EPS = 1e-9


def decision_for(trace_id: str, runs_dir: Path) -> str:
    import json

    f = runs_dir / f"{trace_id}.review.json"
    if not f.exists():
        return "none"
    d = json.loads(f.read_text(encoding="utf-8-sig"))
    return d[-1]["decision"] if isinstance(d, list) and d else "none"


def pct(x):
    return "n/a" if x is None else f"{round(100 * x)}%"


def authoritative_main():
    s = get_settings()
    data = s.data_dir
    runs_dir = Path("data/snapshot/runs")
    split = sys.argv[1] if len(sys.argv) > 1 else "test"
    sel = yaml.safe_load((data / "eval" / "selection.yml").read_text(encoding="utf-8"))
    test_rules = [r for r in sel["rules"] if r["split"] == split]
    index = ReferenceIndex.load(data / "sigmahq")
    by_id = {r.id: r for r in index.rules}
    events = (
        load_events(data / "eval" / "base_events.jsonl")
        + load_events(data / "eval" / "mutations.jsonl")
        + load_events(data / "eval" / "benign_events.jsonl")
    )
    done = _completed_runs(runs_dir)
    by_match = defaultdict(list)
    for outs in done.values():
        for o in outs:
            if (o.run.final_rule_yaml or "").strip():
                by_match[_match_key(o.provenance)].append(o)

    rows = []
    for rule in test_rules:
        ref = by_id.get(rule["id"])
        if ref is None:
            continue
        in_scope = scope_events(events, rule["technique"], set(rule["base_attacks"]))
        key = _match_key(run_provenance(ref.rule_yaml, in_scope, None, s.model))
        for o in sorted(by_match.get(key, []), key=lambda o: o.run.trace_id):
            r, he = o.run, o.heldout_evaluation
            hb, ha = he.evasion_resistance_before, he.evasion_resistance_after
            bh = he.before.hits if he.before else 0
            newly = len(he.newly_detected_event_ids or [])
            mut = he.mutated_attacks or 0
            rows.append(
                {
                    "tech": r.technique,
                    "rule": (ref.rule_yaml.split("title:")[1].splitlines()[0].strip()[:34]),
                    "id": r.trace_id[:6],
                    "evsha": o.provenance.events_sha[:6],
                    "tb": r.tuning_evasion_resistance_before,
                    "ta": r.tuning_evasion_resistance_after,
                    "hb": hb,
                    "ha": ha,
                    "gate": bool(r.gate.passed),
                    "status": r.status,
                    "src": r.final_source,
                    "dec": decision_for(r.trace_id, runs_dir),
                    "union": (bh + newly) / mut if mut else None,
                    "fa_scored": he.false_alarms_after,
                }
            )
    return rows


def behaviour(x):
    hb, ha, tb, ta = x["hb"], x["ha"], x["tb"], x["ta"]
    if x["src"] != "accepted" or x["status"] != "passed":
        return "gave-up"
    if ha is not None and hb is not None and ha < hb - EPS:
        return "regression"
    if ha is not None and hb is not None and ha > hb + EPS:
        return "held-out gain"
    if hb is not None and hb >= 1.0 - EPS:
        return "already robust (held-out at ceiling)"
    if ta is not None and tb is not None and ta > tb + EPS:
        return "overfit (seen fixed, unseen flat with room)"
    return "no change"


def report(rows):
    split = sys.argv[1] if len(sys.argv) > 1 else "test"
    print(f"AUTHORITATIVE COHORT (matches eval compare --split {split}): {len(rows)} runs\n")
    print(
        "single events_sha per rule?",
        len({(r["tech"], r["rule"], r["evsha"]) for r in rows}),
        "rule+sha combos",
    )
    print(f"\n{'tech':10} {'rule':34} {'evsha':7} {'tune':>9} {'held':>9} {'union':>6} gate dec   behaviour")
    for x in sorted(rows, key=lambda r: (r["tech"], r["rule"], r["id"])):
        print(
            f"{x['tech']:10} {x['rule']:34} {x['evsha']:7} "
            f"{pct(x['tb']) + '->' + pct(x['ta']):>9} {pct(x['hb']) + '->' + pct(x['ha']):>9} "
            f"{pct(x['union']):>6} {'Y' if x['gate'] else 'n':>4} {x['dec'][:4]:4} {behaviour(x)}"
        )

    from collections import Counter

    print("\n[behaviour taxonomy]")
    for k, n in Counter(behaviour(x) for x in rows).most_common():
        print(f"  {n:>2}  {k}")
    print("\n[held-out gains cross-tab with human decision]")
    gains = [x for x in rows if behaviour(x) == "held-out gain"]
    for k, n in Counter(x["dec"] for x in gains).most_common():
        print(f"  {n:>2}  gain + {k}")
    print(f"  (total held-out gains: {len(gains)} of {len(rows)} runs)")

    def mean(v):
        v = [x for x in v if x is not None]
        return sum(v) / len(v) if v else None

    print("\n[stage coverage, mean over runs]")
    print(f"  before (community):   {pct(mean([x['hb'] for x in rows]))}")
    print(f"  after proposal:       {pct(mean([x['ha'] for x in rows]))}")
    print(f"  after gate:           {pct(mean([x['ha'] if x['gate'] else x['hb'] for x in rows]))}")
    print(
        f"  after human review:   {pct(mean([x['ha'] if x['dec'] == 'approved' else x['hb'] for x in rows]))}"
    )
    print(f"  additive (union):     {pct(mean([x['union'] for x in rows]))}")

    gp = [x for x in rows if x["gate"]]
    improved = [x for x in gp if x["ha"] is not None and x["hb"] is not None and x["ha"] > x["hb"] + EPS]
    print(f"\n[gate] {len(gp)}/{len(rows)} passed; of those, {len(improved)} improved held-out")
    print(f"[scored false alarms after] total = {sum(x['fa_scored'] or 0 for x in rows)} across runs")


if __name__ == "__main__":
    sys.exit(report(authoritative_main()) or 0)
