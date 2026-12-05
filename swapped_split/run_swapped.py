"""Second experiment (Dec 4): the same frozen agent, with the trick split swapped.

The agent practises on insertion/omission/recoding and is scored on substitution/reordering (the
original experiment did the opposite). Nothing in the repo changes: events are relabelled in memory,
and runs are saved only in this folder (data/runs/ is gitignored; the Review page doesn't read
subfolders). Delete this folder to drop the experiment entirely.

    df data/runs/swapped_split/run_swapped.py --dry-run
    df data/runs/swapped_split/run_swapped.py
"""

import json
import sys
from pathlib import Path

from detectforge.agent.batch import SelectedRule, harden_selection, load_selection
from detectforge.config import get_settings
from detectforge.events import load_events
from detectforge.harness.run import run
from detectforge.llm import OpenAICompatibleClient
from detectforge.reference.index import ReferenceIndex

HERE = Path(__file__).parent
SWAP = {"tune": "heldout", "heldout": "tune"}


def main() -> int:
    dry = "--dry-run" in sys.argv
    settings = get_settings()
    index = ReferenceIndex.load(Path("data/sigmahq"))
    by_id = {r.id: r for r in index.rules}
    attacks = load_events("data/eval/base_events.jsonl") + load_events("data/eval/mutations.jsonl")
    # Only the attack disguises swap sides; base attacks and the look-alikes keep their split.
    events = [e.model_copy(update={"split": SWAP[e.split]}) if e.transform != "none" else e for e in attacks]
    events += load_events("data/eval/benign_events.jsonl")

    frozen = {r.id: r for r in load_selection(Path("data/eval/selection.yml"))}
    audit = json.loads(Path("data/eval/results/rule_audit.json").read_text(encoding="utf-8"))["rules"]
    selection = []
    for a in audit:
        if not a.get("applicable") or a["rule_id"] not in by_id:
            continue
        if a["rule_id"] in frozen:  # same base attacks as the main experiment
            bases = frozen[a["rule_id"]].base_attacks
        else:  # the base attacks this published rule actually detects
            rule_yaml = by_id[a["rule_id"]].rule_yaml
            bases = [e.event_id for e in attacks
                     if e.technique == a["technique"] and e.transform == "none" and run(rule_yaml, [e]).hits]
        unseen = [e for e in events if e.split == "heldout" and e.base_id in set(bases)
                  and e.transform != "none"]
        if not unseen:  # nothing to score it on: running it would only spend model calls
            continue
        selection.append(SelectedRule(id=a["rule_id"], title=a["title"], technique=a["technique"],
                                      split="swapped", base_attacks=bases))

    client = None if dry else OpenAICompatibleClient.from_settings(settings)
    items = harden_selection(selection, events, index, client, settings.model, HERE, None,
                             split="swapped", dry_run=dry, settings=settings)
    for i in items:
        print(f"{i.action:9} {i.technique:10} unseen {i.heldout_before} -> {i.heldout_after} "
              f"(n={i.heldout_mutations}) calls={i.model_calls} {i.title[:50]} {i.note}")
    (HERE / ("plan.json" if dry else "results.json")).write_text(
        json.dumps([i.model_dump() for i in items], indent=2), encoding="utf-8")
    return 0


if __name__ == "__main__":
    sys.exit(main())
