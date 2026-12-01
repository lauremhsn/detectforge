"""Re-score the three arms without the mutations the VM check found don't keep the attack's behavior.

The VM behavior check (scripts/vm/behavior_check.ps1) runs every attack mutation and its original on
Windows. A mutation whose behavior differs (curl given "/k" or a Unicode dash instead of "-k": curl reads
it as a URL and downloads nothing) isn't a real attack, so a rule "missing" it isn't a real miss.

Saved agent runs are matched to rules on the full event set (its fingerprint is part of each run's
setup key) and then scored on the reduced set, so no run is lost. Post-hoc; no model calls.

    df scripts/vm_rescore.py --runs data/snapshot/runs
    df scripts/vm_rescore.py --vm data/eval/results/vm_results.jsonl \\
        --vm data/eval/results/vm_results_tasks.jsonl
"""

import argparse
import json
from pathlib import Path

import yaml

from detectforge.agent.batch import _completed_runs
from detectforge.config import get_settings
from detectforge.eval import arms
from detectforge.events import load_events
from detectforge.reference.index import ReferenceIndex

# From the VM run of Dec 1: curl given "/" or a Unicode dash in place of "-" exits with "bad URL".
CURL_SUBSTITUTIONS = [f"T1105-b{b:02d}-sub{s}" for b in (1, 3, 4, 5) for s in (1, 2, 3, 4)]
BROKEN_VERDICTS = ("effect-lost", "outcome-differs")


def broken_from_vm(paths: list[Path]) -> set[str]:
    """Mutation ids the VM check found not to keep the behavior; later files override earlier ones."""
    verdicts: dict[str, str] = {}
    for path in paths:
        for line in path.read_text(encoding="utf-8-sig").splitlines():
            if line.strip():
                row = json.loads(line)
                verdicts[row["event_id"]] = row["verdict"]
    return {eid for eid, v in verdicts.items() if v in BROKEN_VERDICTS}


def agent_arm(selection, index, all_events, kept_events, runs_dir, model, mode):
    """run_agent_arm, but matching runs on all_events and scoring on kept_events."""
    by_id = {r.id: r for r in index.rules}
    runs = arms._rule_runs(selection, by_id, all_events, model, _completed_runs(runs_dir), mode)
    skipped = {
        r["id"]: arms._batch_skipped(by_id.get(r["id"]), r, all_events, mode)
        for r in selection["rules"]
        if not runs[r["id"]]
    }

    def yaml_at(rule, slot):
        found = runs[rule["id"]]
        if found:
            return found[slot % len(found)].final_rule_yaml or None
        ref = by_id.get(rule["id"])
        return ref.rule_yaml if mode == "harden" and ref is not None and skipped[rule["id"]] else None

    arm = "written" if mode == "write" else "adapted"
    slots = [
        arms._arm_result(arm, arms._score_arm(selection, kept_events, arm, lambda r, i=i: yaml_at(r, i)))
        for i in range(arms.REPEATS)
    ]
    return slots, {r["id"] for r in selection["rules"] if runs[r["id"]]}


def mean(values):
    xs = [v for v in values if v is not None]
    return sum(xs) / len(xs) if xs else None


def pct(x):
    return "  n/a" if x is None else f"{100 * x:4.0f}%"


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--runs", type=Path, default=Path("data/snapshot/runs"))
    ap.add_argument(
        "--vm", type=Path, action="append", default=[], help="VM result files (default: the known list)"
    )
    ap.add_argument("--split", choices=["test", "dev", "all"], default="test")
    args = ap.parse_args()

    settings = get_settings()
    data = settings.data_dir
    selection = yaml.safe_load((data / "eval" / "selection.yml").read_text(encoding="utf-8"))
    if args.split != "all":
        selection = {**selection, "rules": [r for r in selection["rules"] if r["split"] == args.split]}
    index = ReferenceIndex.load(data / "sigmahq")
    events = (
        load_events(data / "eval" / "base_events.jsonl")
        + load_events(data / "eval" / "mutations.jsonl")
        + load_events(data / "eval" / "benign_events.jsonl")
    )
    broken = broken_from_vm(args.vm) if args.vm else set(CURL_SUBSTITUTIONS)
    kept = [e for e in events if e.event_id not in broken]
    print(
        f"{args.split} rules: {len(selection['rules'])}; "
        f"mutations dropped as not behavior-preserving: {len(broken)}"
    )

    def community(evts, sel=selection):
        return arms.run_community_arm(sel, index, evts)

    def row(name, results):
        results = results if isinstance(results, list) else [results]
        split = [r.resistance_by_mutation_split for r in results]
        return (
            f"{name:34} {pct(mean([s.get('heldout') for s in split])):>7} "
            f"{pct(mean([s.get('tune') for s in split])):>7}"
        )

    print(f"\n{'':34} {'unseen':>7} {'tuning':>7}")
    for label, evts in (("all mutations", events), ("behavior-preserving only", kept)):
        adapted, touched = agent_arm(selection, index, events, evts, args.runs, settings.model, "harden")
        written, _ = agent_arm(selection, index, events, evts, args.runs, settings.model, "write")
        sub = {**selection, "rules": [r for r in selection["rules"] if r["id"] in touched]}
        adapted_sub, _ = agent_arm(sub, index, events, evts, args.runs, settings.model, "harden")
        print(f"-- {label}")
        print(row("community", community(evts)))
        print(row("adapted (system view)", adapted))
        print(row("written", written))
        print(row(f"community, the {len(sub['rules'])} hardened rules", community(evts, sub)))
        print(row(f"agent, the {len(sub['rules'])} hardened rules", adapted_sub))


if __name__ == "__main__":
    main()
