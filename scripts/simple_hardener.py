"""Simpler design, same cases: can a fixed script do what the agent does, with no model?

The script applies the two mechanical fixes SigmaHQ maintainers themselves use against command-line
tricks, to every CommandLine value of every rule:
- `windash`: an option written with `/` also matches `-` and the dash look-alikes;
- program names in the command line lose a trailing `.exe` (`cscript.exe` -> `cscript`), so an
  omitted extension still matches.

It is scored exactly like Arm 1 (same harness, same events, attacks counted once) on the frozen test
rules, next to the community rules and the agent's adapted rules, and checked against the everyday
look-alike commands for new false alarms. No model calls; post-hoc, reported apart from the frozen
results.

    df scripts/simple_hardener.py              # test split (default)
    df scripts/simple_hardener.py --split all
    df scripts/simple_hardener.py --show       # also print each rule the script changed
"""

import argparse
import json
from pathlib import Path

import yaml
from stress_check import lookalike_events

from detectforge.agent.batch import _completed_runs
from detectforge.config import get_settings
from detectforge.eval import arms
from detectforge.events import load_events
from detectforge.harness import run
from detectforge.reference.index import ReferenceIndex

FLAG_CHARS = ("/", "-")


def _is_flag_value(value: str) -> bool:
    return any(tok[:1] in FLAG_CHARS and len(tok) > 1 for tok in value.split())


def _fix_selection(sel: dict) -> tuple[dict, bool]:
    out, changed = {}, False
    for key, values in sel.items():
        field, *mods = key.split("|")
        if field != "CommandLine" or "re" in mods:
            out[key] = values
            continue
        vals = values if isinstance(values, list) else [values]
        strs = [v for v in vals if isinstance(v, str)]
        new_vals = []
        for v in vals:
            if isinstance(v, str) and v.lower().endswith(".exe") and len(v) > 4:
                new_vals.append(v[:-4])
                changed = True
            else:
                new_vals.append(v)
        has_substring_mod = any(m in mods for m in ("contains", "startswith", "endswith"))
        if has_substring_mod and "windash" not in mods and any(_is_flag_value(v) for v in strs):
            mods = [*mods, "windash"]
            changed = True
        out["|".join([field, *mods])] = new_vals if isinstance(values, list) else new_vals[0]
    return out, changed


def harden(rule_yaml: str) -> tuple[str, bool]:
    """The rule with both mechanical fixes applied, and whether anything changed."""
    doc = yaml.safe_load(rule_yaml)
    changed = False
    for name, sel in list(doc.get("detection", {}).items()):
        if name == "condition":
            continue
        if isinstance(sel, dict):
            doc["detection"][name], c = _fix_selection(sel)
            changed |= c
        elif isinstance(sel, list) and all(isinstance(s, dict) for s in sel):
            fixed = [_fix_selection(s) for s in sel]
            doc["detection"][name] = [f for f, _ in fixed]
            changed |= any(c for _, c in fixed)
    return yaml.safe_dump(doc, sort_keys=False, allow_unicode=True), changed


def _pct(x: float | None) -> str:
    return "  n/a" if x is None else f"{100 * x:4.0f}%"


def _row(name: str, a: arms.ArmResult) -> str:
    t = a.resistance_by_transform
    return (
        f"{name:22} {_pct(a.resistance_by_mutation_split.get('heldout')):>7} "
        f"{_pct(a.resistance_by_mutation_split.get('tune')):>7} "
        + " ".join(f"{_pct(t.get(k)):>7}" for k in ("insertion", "omission", "recoding"))
        + f" {_pct(a.false_alarm_rate):>6} {a.valid_rules:>3}/{a.rule_count}"
    )


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--split", choices=["test", "dev", "all"], default="test")
    ap.add_argument("--show", action="store_true")
    ap.add_argument("--runs", type=Path, default=None, help="agent runs dir (default: settings.runs_dir)")
    ap.add_argument("--out", type=Path, default=Path("data/eval/results/simple_hardener.json"))
    args = ap.parse_args()

    settings = get_settings()
    data = settings.data_dir
    runs_dir = args.runs or settings.runs_dir
    selection = yaml.safe_load((data / "eval" / "selection.yml").read_text(encoding="utf-8"))
    if args.split != "all":
        selection = {**selection, "rules": [r for r in selection["rules"] if r["split"] == args.split]}
    index = ReferenceIndex.load(data / "sigmahq")
    events = (
        load_events(data / "eval" / "base_events.jsonl")
        + load_events(data / "eval" / "mutations.jsonl")
        + load_events(data / "eval" / "benign_events.jsonl")
    )

    wanted = {r["id"] for r in selection["rules"]}
    fixed_refs, changed_ids = [], []
    for ref in index.rules:
        if ref.id not in wanted:
            continue
        new_yaml, changed = harden(ref.rule_yaml)
        fixed_refs.append(ref.model_copy(update={"rule_yaml": new_yaml}))
        if changed:
            changed_ids.append(ref.id)
    simple_index = ReferenceIndex(fixed_refs, index.release)

    community = arms.run_community_arm(selection, index, events)
    simple = arms.run_community_arm(selection, simple_index, events)
    adapted = arms.run_agent_arm(selection, index, events, runs_dir, settings.model, mode="harden")

    by_id = {r.id: r for r in index.rules}
    runs = arms._rule_runs(selection, by_id, events, settings.model, _completed_runs(runs_dir), "harden")
    touched = {**selection, "rules": [r for r in selection["rules"] if runs.get(r["id"])]}

    looks = lookalike_events(data)
    look_fp = {}
    for name, idx in (("community", index), ("simple", simple_index)):
        refs = {r.id: r for r in idx.rules}
        look_fp[name] = sum(
            len(run(refs[r["id"]].rule_yaml, looks).matched_event_ids)
            for r in selection["rules"]
            if r["id"] in refs
        )

    head = f"{'':22} {'unseen':>7} {'tuning':>7} {'insert':>7} {'omit':>7} {'recode':>7} {'FP':>6} valid"
    print(f"{args.split} rules: {len(selection['rules'])}; the script changed {len(changed_ids)}\n")
    print(head)
    print(_row("community (as is)", community))
    print(_row("simple script", simple))
    print(_row("agent (adapted arm)", adapted))
    if touched["rules"]:
        print(f"\non the {len(touched['rules'])} rules the agent hardened:")
        print(head)
        print(_row("community (as is)", arms.run_community_arm(touched, index, events)))
        print(_row("simple script", arms.run_community_arm(touched, simple_index, events)))
        print(
            _row(
                "agent",
                arms.run_agent_arm(touched, index, events, runs_dir, settings.model, mode="harden"),
            )
        )
    print(
        f"\neveryday look-alikes outside the dataset ({len(looks)} commands): "
        f"community fires {look_fp['community']} times, simple script {look_fp['simple']}"
    )
    if args.show:
        fixed_by_id = {r.id: r for r in simple_index.rules}
        for rid in changed_ids:
            print(f"\n--- {rid} {by_id[rid].title}\n{fixed_by_id[rid].rule_yaml}")

    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(
        json.dumps(
            {
                "split": args.split,
                "rules": len(selection["rules"]),
                "changed_by_script": changed_ids,
                "community": community.model_dump(exclude={"rules"}),
                "simple_script": simple.model_dump(exclude={"rules"}),
                "agent_adapted": adapted.model_dump(exclude={"rules"}),
                "touched_rule_ids": [r["id"] for r in touched["rules"]],
                "lookalike_hits": look_fp,
            },
            indent=2,
        ),
        encoding="utf-8",
    )
    print(f"\nwrote {args.out}")


if __name__ == "__main__":
    main()
