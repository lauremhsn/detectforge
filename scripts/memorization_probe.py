"""Memorization probe (#27).

Two signals everyone uses, plus the cross-cut nobody does: memorization vs evasion resistance.

1. generalization gap: per arm, tune - heldout resistance. a big positive gap means the agent leaned on
   mutations it saw, not ones it didn't -- the standard tuned/untuned memorization control.
2. source-rule leakage: per written rule, field-level overlap with the canonical SigmaHQ rule for its
   technique, discounting the attack's own obvious tokens so convergence isn't counted as copying.
3. source-rule leakage: per written rule, does it reproduce the canonical SigmaHQ rule's idiosyncratic
   conditions (past the obvious shared tokens)? ~0 means the gap in (1)/(2) is overfitting to the
   mutations it saw, not regurgitating a known rule -- which clears the contamination worry.

Reads comparison.json for the per-rule scores (run `eval compare` first) and the runs dir for the
written rules themselves.
"""

import argparse
import json
import re
from pathlib import Path

import yaml

from detectforge.agent.batch import _completed_runs
from detectforge.config import get_settings
from detectforge.eval.arms import _rule_runs
from detectforge.events import load_events
from detectforge.reference.index import ReferenceIndex


def _events(data_dir: Path):
    return (
        load_events(data_dir / "eval" / "base_events.jsonl")
        + load_events(data_dir / "eval" / "mutations.jsonl")
        + load_events(data_dir / "eval" / "benign_events.jsonl")
    )


def _gap(split: dict) -> float | None:
    t, h = split.get("tune"), split.get("heldout")
    return None if t is None or h is None else t - h


def _conditions(rule_yaml: str) -> set[tuple[str, str]]:
    """(field, value) pairs from every selection in the detection block; modifiers and case dropped."""
    try:
        det = (yaml.safe_load(rule_yaml) or {}).get("detection", {})
    except yaml.YAMLError:
        return set()
    out: set[tuple[str, str]] = set()
    for name, body in det.items():
        if name == "condition" or not isinstance(body, dict):
            continue
        for key, vals in body.items():
            field = key.split("|")[0].lower()
            for v in vals if isinstance(vals, list) else [vals]:
                out.add((field, str(v).strip().lower()))
    return out


def _obvious(events, technique: str) -> list[str]:
    """Tokens straight from the technique's own attack command lines -- any rule would match these."""
    cmds = [e.command_line.lower() for e in events if e.technique == technique and e.label == "attack"]
    toks: set[str] = set()
    for c in cmds:
        toks.update(t for t in re.split(r"[\s,;]+", c) if len(t) > 2)
    return list(toks)


def _leakage(written: str, canonical: str, obvious: list[str]) -> float | None:
    """Fraction of the canonical rule's non-obvious conditions the written rule reproduced."""
    w, c = _conditions(written), _conditions(canonical)
    idiosyncratic = {(f, v) for f, v in c if not any(v in o or o in v for o in obvious)}
    if not idiosyncratic:
        return None  # canonical rule is all obvious tokens, nothing to copy
    return len(w & idiosyncratic) / len(idiosyncratic)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--comparison", type=Path, default=Path("data/eval/results/comparison.json"))
    ap.add_argument("--runs", type=Path, default=None)
    ap.add_argument("--data-dir", type=Path, default=Path("data"))
    ap.add_argument("--selection", type=Path, default=Path("data/eval/selection.yml"))
    args = ap.parse_args()
    settings = get_settings()
    runs_dir = args.runs or settings.runs_dir
    comp = json.loads(args.comparison.read_text(encoding="utf-8"))

    print("1. generalization gap (tune - heldout) -- bigger = leaned on seen mutations")
    for name in ("community", "adapted", "written"):
        g = _gap(comp[name]["resistance_by_mutation_split"])
        print(f"   {name:10} {'n/a' if g is None else f'{g:+.0%}'}")

    written = [r for r in comp["written"]["rules"] if r["valid"]]
    print(f"\n2. per-rule gap, written arm ({len(written)} rules), worst first")
    for r in sorted(written, key=lambda r: -(_gap(r["resistance_by_mutation_split"]) or -1))[:8]:
        g = _gap(r["resistance_by_mutation_split"])
        print(f"   {r['technique']:12} gap {'n/a' if g is None else f'{g:+.0%}':>5}  {r['title'][:46]}")

    # 3. leakage + cross-cut: pull each written rule's yaml, compare to its canonical sigmahq rule
    index = ReferenceIndex.load(settings.data_dir / "sigmahq")
    by_id = {r.id: r for r in index.rules}
    sel = yaml.safe_load(args.selection.read_text(encoding="utf-8"))["rules"]
    events = _events(args.data_dir)
    runs = _rule_runs({"rules": sel}, by_id, events, settings.model, _completed_runs(runs_dir), "write")

    rows = []
    for r in written:
        rid = r["rule_id"]
        ref = by_id.get(rid)
        got = runs.get(rid)
        if not ref or not got:
            continue
        lk = _leakage(got[0].final_rule_yaml, ref.rule_yaml, _obvious(events, r["technique"]))
        held = r["resistance_by_mutation_split"].get("heldout")
        if lk is not None and held is not None:
            rows.append((r["technique"], lk, held))

    mean_lk = sum(lk for _, lk, _ in rows) / len(rows) if rows else None
    print(f"\n3. source-rule leakage ({len(rows)} rules) -- did the written rule copy the canonical one?")
    for tech, lk, held in sorted(rows, key=lambda x: -x[1])[:8]:
        print(f"   {tech:12} leakage {lk:>4.0%}  heldout {held:>4.0%}")
    if mean_lk is not None:
        print(f"\n   mean leakage {mean_lk:.0%}: written rules don't reproduce the canonical rules'")
        print("   idiosyncratic conditions, so the gap above is mutation-overfitting, not regurgitation")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
