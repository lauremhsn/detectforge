"""Were the reviewer's decisions right? Score every saved agent rule, approved and rejected, on real logs.

The reviewer rejected some rules that passed every automatic check, because they fired on everyday admin
commands written by hand (e.g. `reg query HKLM\\SYSTEM\\...`). That judgment rested on a few hand-written
commands. This script checks it on Windows's own records: every process start Sysmon logged in the VM
that isn't one of our attacks is treated as normal activity, and each saved rule (its final version) is
scored on it, grouped by the reviewer's latest decision.

If the decisions were right, rejected rules should raise more false alarms on real activity than approved
ones. Only rules for the techniques whose attacks ran are meaningful for detection, but any rule can fire
on normal activity, so all of them are scored. No model calls; post hoc.

    df scripts/reviewer_check.py                                   # the VM logs we already have
    df scripts/reviewer_check.py --sysmon admin_session.jsonl      # after scripts/vm/admin_session.ps1
"""

import argparse
import json
from collections import Counter, defaultdict
from pathlib import Path

from detectforge.agent.runner import HardeningOutcome
from detectforge.events import load_events
from detectforge.harness import run
from detectforge.schemas import Event


def normal_activity(sysmon: Path, attack_lines: set[str]) -> list[Event]:
    """Every logged process start whose command line isn't one of our attacks, as a benign event."""
    out = []
    for i, line in enumerate(sysmon.read_text(encoding="utf-8-sig").splitlines()):
        if not line.strip():
            continue
        r = json.loads(line)
        cmd = r.get("command_line") or ""
        if cmd in attack_lines:
            continue
        eid = f"sysmon-{i}"
        out.append(
            Event(
                event_id=eid,
                image=r.get("image") or "",
                command_line=cmd,
                parent_image=r.get("parent_image") or "",
                original_file_name=r.get("original_file_name") or None,
                parent_command_line=r.get("parent_command_line") or None,
                label="benign",
                technique="T0000",
                transform="none",
                base_id=eid,
                split="heldout",
            )
        )
    return out


def decision(run_file: Path) -> str:
    review = run_file.with_name(run_file.stem + ".review.json")
    if not review.exists():
        return "not reviewed"
    history = json.loads(review.read_text(encoding="utf-8"))
    return history[-1]["decision"] if history else "not reviewed"


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--sysmon", type=Path, default=Path("data/eval/results/sysmon_events.jsonl"))
    ap.add_argument("--runs", type=Path, default=Path("data/snapshot/runs"))
    ap.add_argument("--out", type=Path, default=Path("data/eval/results/reviewer_check.json"))
    args = ap.parse_args()

    attacks = {e.command_line for f in ("base_events.jsonl", "mutations.jsonl")
               for e in load_events(Path("data/eval") / f)}  # fmt: skip
    stacked = Path("data/eval/results/stacked_events.jsonl")
    if stacked.exists():
        attacks |= {e.command_line for e in load_events(stacked)}
    benign = normal_activity(args.sysmon, attacks)
    by_id = {e.event_id: e for e in benign}

    rows = []
    for path in sorted(args.runs.glob("*.json")):
        if path.name.endswith(".review.json"):
            continue
        try:
            outcome = HardeningOutcome.model_validate_json(path.read_text(encoding="utf-8"))
        except ValueError:
            continue
        r = outcome.run
        if not r.final_rule_yaml or r.status != "passed":
            continue  # only rules that reached a reviewer
        card = run(r.final_rule_yaml, benign)
        fired = [by_id[i].command_line for i in card.matched_event_ids] if card.valid else []
        rows.append(
            {
                "run": path.stem[:8],
                "technique": r.technique,
                "mode": r.mode,
                "decision": decision(path),
                "valid": card.valid,
                "false_alarms": len(fired),
                "fired_on": sorted(set(fired))[:5],
            }
        )

    groups: dict[str, list[dict]] = defaultdict(list)
    for row in rows:
        groups[row["decision"]].append(row)
    summary = {
        d: {
            "rules": len(rs),
            "rules_with_false_alarms": sum(1 for x in rs if x["false_alarms"]),
            "false_alarms": sum(x["false_alarms"] for x in rs),
        }
        for d, rs in sorted(groups.items())
    }
    print(f"Normal activity: {len(benign)} real process starts (attacks left out)\n")
    print(f"{'decision':<14}{'rules':>7}{'firing':>9}{'alerts':>9}")
    for d, s in summary.items():
        print(f"{d:<14}{s['rules']:>7}{s['rules_with_false_alarms']:>9}{s['false_alarms']:>9}")
    noisy = [x for x in rows if x["false_alarms"]]
    if noisy:
        print("\nRules that fire on normal activity:")
        for x in sorted(noisy, key=lambda x: (x["decision"], -x["false_alarms"])):
            print(
                f"  {x['decision']:<9} {x['run']} {x['technique']} {x['mode']:<7} {x['false_alarms']:>3}  "
                f"e.g. {x['fired_on'][0][:90]}"
            )
    common = Counter(c for x in rows for c in x["fired_on"])
    args.out.write_text(
        json.dumps(
            {
                "normal_records": len(benign),
                "summary": summary,
                "rules": rows,
                "most_common": common.most_common(20),
            },
            indent=2,
        ),
        encoding="utf-8",
    )
    print(f"\nWrote {args.out}")


if __name__ == "__main__":
    main()
