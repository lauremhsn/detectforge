"""#133: audit the rules a SIEM already runs. Import the full SigmaHQ set and baseline-score every rule
we have an attack for, so a team sees where its turned-on rules are exposed.

We can only test a rule where we have an attack for its technique, so the report splits into: rules we
can test (coverage) vs rules we can't (a gap); of the testable ones, which fire on our attack and how
well they survive disguises. Deterministic, no model calls, post-hoc.

    df scripts/audit_rules.py
"""

import argparse
import json
from pathlib import Path

from detectforge.config import get_settings
from detectforge.eval.metrics import score_rule
from detectforge.events import load_events
from detectforge.reference.index import ReferenceIndex


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--out", type=Path, default=Path("data/eval/results/rule_audit.json"))
    ap.add_argument("--exposed-below", type=float, default=0.8, help="resistance under this = exposed")
    args = ap.parse_args()

    d = get_settings().data_dir
    index = ReferenceIndex.load(d / "sigmahq")
    attacks = load_events(d / "eval" / "base_events.jsonl") + load_events(d / "eval" / "mutations.jsonl")
    benign = load_events(d / "eval" / "benign_events.jsonl")
    our_techs = {e.technique for e in attacks if e.label == "attack"}
    ev_by_tech: dict[str, list] = {}
    for e in attacks:
        ev_by_tech.setdefault(e.technique, []).append(e)

    rows = []
    for r in index.rules:
        techs = sorted(set(r.techniques) & our_techs)
        if not techs:
            rows.append({"rule_id": r.id, "title": r.title, "tested": False})
            continue
        events = [e for t in techs for e in ev_by_tech[t]] + benign
        try:
            res = score_rule(
                r.rule_yaml,
                events,
                rule_id=r.id,
                title=r.title,
                technique=techs[0],
                selection_split="test",
                source="community",
            )
        except Exception as exc:  # a rule that won't parse/convert is itself an audit finding
            rows.append(
                {
                    "rule_id": r.id,
                    "title": r.title,
                    "technique": techs[0],
                    "tested": True,
                    "error": str(exc)[:80],
                }
            )
            continue
        applicable = res.base_detected > 0
        rows.append(
            {
                "rule_id": r.id,
                "title": r.title,
                "technique": techs[0],
                "tested": True,
                "applicable": applicable,
                "base": f"{res.base_detected}/{res.base_total}",
                "evasion_resistance": res.evasion_resistance if applicable else None,
                "false_alarm_rate": res.false_alarm_rate,
            }
        )

    tested = [x for x in rows if x.get("tested")]
    applicable = [x for x in tested if x.get("applicable")]
    scored = [x for x in applicable if x.get("evasion_resistance") is not None]
    exposed = sorted(
        (x for x in scored if x["evasion_resistance"] < args.exposed_below),
        key=lambda x: x["evasion_resistance"],
    )
    summary = {
        "total_rules": len(rows),
        "testable": len(tested),
        "coverage_gap": len(rows) - len(tested),
        "fire_on_our_attack": len(applicable),
        "exposed": len(exposed),
        "exposed_below": args.exposed_below,
    }

    print(f"audited {summary['total_rules']} SigmaHQ rules")
    print(f"  testable (we have an attack for the technique): {summary['testable']}")
    print(f"  coverage gap (no attack, can't test):           {summary['coverage_gap']}")
    print(f"  fire on our attack (applicable):                {summary['fire_on_our_attack']}")
    print(f"  exposed (<{args.exposed_below:.0%} evasion resistance):          {summary['exposed']}")
    print("\nmost exposed rules (fire on the attack, miss disguises):")
    for x in exposed[:10]:
        print(f"  {x['evasion_resistance']:>4.0%}  {x['technique']:12} {x['title'][:50]}")

    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps({"summary": summary, "rules": rows}, indent=2), encoding="utf-8")
    print(f"\nwrote {args.out}")


if __name__ == "__main__":
    main()
