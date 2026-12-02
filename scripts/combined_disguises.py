"""Stacked disguises: does the result hold when an attacker combines tricks?

Every mutation in the dataset uses one trick. Real attackers stack them (quotes inserted, `-` for `/` and
no `.exe`, all at once). This script builds stacked variants of the test attacks by running the same
disguise engine again on an already-disguised command (two or three different tricks), and scores the
community rules, the no-agent script, the agent's hardened rules and its written rules on them.

A stack counts as unseen if it contains any trick the agent never tuned on (insertion, omission,
recoding). Curl's option-prefix substitution is left out: the VM check showed curl rejects it. Saved agent
runs are matched on the original events and scored on the stacked ones (no model calls). Post-hoc; the
stacked events are not part of the frozen dataset.

    df scripts/combined_disguises.py --runs data/snapshot/runs
"""

import argparse
import itertools
import json
from collections import defaultdict
from pathlib import Path

import yaml
from simple_hardener import harden
from vm_rescore import agent_arm, mean

from detectforge.config import get_settings
from detectforge.dataset.argfuscator import Capability, load_capability
from detectforge.dataset.mutate import SPLIT_OF, mutate_command
from detectforge.eval import arms
from detectforge.events import load_events
from detectforge.reference.index import ReferenceIndex

TUNING = {"substitution", "reordering"}
PER_STACK = 2  # variants kept per (base attack, trick order)


def stacks(command: str, cap: Capability, binary: str, depth: int) -> dict[tuple[str, ...], list[str]]:
    """Variants made by applying `depth` different tricks in sequence, keyed by the trick order."""
    out: dict[tuple[str, ...], list[str]] = {}
    names = ["insertion", "substitution", "omission", "reordering", "recoding"]
    for order in itertools.permutations(names, depth):
        if binary == "curl" and "substitution" in order:
            continue  # the VM check: curl rejects "/" and Unicode dashes as option prefixes
        current = [command]
        for trick in order:
            nxt = []
            for c in current:
                nxt += mutate_command(c, cap).get(trick, [])[:PER_STACK]
            current = list(dict.fromkeys(nxt))[:PER_STACK]
            if not current:
                break
        if current:
            out[order] = current
    return out


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--runs", type=Path, default=Path("data/snapshot/runs"))
    ap.add_argument("--depth", type=int, nargs="+", default=[2, 3])
    ap.add_argument("--out", type=Path, default=Path("data/eval/results/combined_disguises.json"))
    ap.add_argument(
        "--events-out",
        type=Path,
        default=Path("data/eval/results/stacked_events.jsonl"),
        help="the stacked disguises as events, for the VM check (behavior_check.ps1 -MutationsFile)",
    )
    args = ap.parse_args()

    settings = get_settings()
    data = settings.data_dir
    selection = yaml.safe_load((data / "eval" / "selection.yml").read_text(encoding="utf-8"))
    selection = {**selection, "rules": [r for r in selection["rules"] if r["split"] == "test"]}
    index = ReferenceIndex.load(data / "sigmahq")
    base = load_events(data / "eval" / "base_events.jsonl")
    original = (
        base
        + load_events(data / "eval" / "mutations.jsonl")
        + load_events(data / "eval" / "benign_events.jsonl")
    )
    benign = [e for e in original if e.label == "benign"]
    wanted = {b for r in selection["rules"] for b in r["base_attacks"]}

    stacked = []
    for b in base:
        if b.event_id not in wanted or b.label != "attack":
            continue
        binary = b.image.split("\\")[-1].lower().removesuffix(".exe")
        cap = load_capability(binary, data / "argfuscator") or Capability(binary=binary)
        for depth in args.depth:
            for order, variants in stacks(b.command_line, cap, binary, depth).items():
                unseen = any(t not in TUNING for t in order)
                held = next((t for t in order if t not in TUNING), order[0])
                for i, command in enumerate(variants, 1):
                    stacked.append(
                        b.model_copy(
                            update={
                                "event_id": f"{b.event_id}-x{'-'.join(t[:3] for t in order)}{i}",
                                "command_line": command,
                                "transform": held,
                                "base_id": b.event_id,
                                "split": "heldout" if unseen else SPLIT_OF[held],
                            }
                        )
                    )
    events = base + stacked + benign
    args.events_out.parent.mkdir(parents=True, exist_ok=True)
    args.events_out.write_text("".join(e.model_dump_json() + "\n" for e in stacked), encoding="utf-8")
    print(
        f"test rules: {len(selection['rules'])}; stacked disguises: {len(stacked)} "
        f"({sum(e.split == 'heldout' for e in stacked)} contain a trick the agent never saw)"
    )

    simple_index = ReferenceIndex(
        [
            r.model_copy(update={"rule_yaml": harden(r.rule_yaml)[0]})
            for r in index.rules
            if r.id in {x["id"] for x in selection["rules"]}
        ],
        index.release,
    )

    def unseen(results):
        results = results if isinstance(results, list) else [results]
        return mean([r.resistance_by_mutation_split.get("heldout") for r in results])

    adapted, touched = agent_arm(selection, index, original, events, args.runs, settings.model, "harden")
    written, _ = agent_arm(selection, index, original, events, args.runs, settings.model, "write")
    sub = {**selection, "rules": [r for r in selection["rules"] if r["id"] in touched]}
    adapted_sub, _ = agent_arm(sub, index, original, events, args.runs, settings.model, "harden")
    table = {
        "community, all test rules": unseen(arms.run_community_arm(selection, index, events)),
        "script, all test rules": unseen(arms.run_community_arm(selection, simple_index, events)),
        "agent (system view), all test rules": unseen(adapted),
        "written from scratch, all test rules": unseen(written),
        f"community, the {len(sub['rules'])} hardened rules": unseen(
            arms.run_community_arm(sub, index, events)
        ),
        f"script, the {len(sub['rules'])} hardened rules": unseen(
            arms.run_community_arm(sub, simple_index, events)
        ),
        f"agent, the {len(sub['rules'])} hardened rules": unseen(adapted_sub),
    }
    fa = {
        "community": arms.run_community_arm(selection, index, events).false_alarm_rate,
        "agent": mean([a.false_alarm_rate for a in adapted]),
        "written": mean([a.false_alarm_rate for a in written]),
    }
    print(f"\n{'stacked disguises with an unseen trick, caught':52} share")
    for name, value in table.items():
        print(f"{name:52} {'n/a' if value is None else f'{value:.0%}'}")
    print("held-out false-alarm rate:", {k: (None if v is None else round(v, 3)) for k, v in fa.items()})

    by_depth: dict[str, int] = defaultdict(int)
    for e in stacked:
        by_depth[str(e.event_id.count("-x") and e.event_id.split("-x")[1].count("-") + 1)] += 1
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(
        json.dumps(
            {"stacked": len(stacked), "by_depth": by_depth, "unseen_caught": table, "false_alarm_rate": fa},
            indent=2,
        ),
        encoding="utf-8",
    )
    print(f"wrote {args.out}")


if __name__ == "__main__":
    main()
