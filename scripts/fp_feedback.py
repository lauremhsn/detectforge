"""#134: learn from a reported false alarm. Turn a real SIEM false alarm into a normal-activity test
event the next decision is scored against, and try to fix it safely.

Loop: a benign command the community rule fired on (found in the real Sysmon logs) -> a benign event ->
propose an exclusion that kills it (a command-line token in the FP, absent from every attack) ->
check no attack is lost AND run it through the gate's evasion-aware ratchet. A command-line exclusion
is 'free' (the attacker types whatever they want), so the gate should refuse it: the loop then escalates
to rule redesign instead of silently weakening the rule. Deterministic, post-hoc.

    df scripts/fp_feedback.py
"""

import argparse
import json
from pathlib import Path

import yaml

from detectforge.config import get_settings
from detectforge.events import Event, load_events
from detectforge.gate import _anchor, _bypassable
from detectforge.harness.run import run
from detectforge.reference.index import ReferenceIndex

RULE_ID = "cc36992a-4671-4f21-a91d-6c2b72a2edf5"  # the rule the real-logs eval caught false-alarming


def _benign(command, technique, i):
    return Event(
        event_id=f"fp-{i}",
        image="C:\\WINDOWS\\system32\\wevtutil.exe",
        command_line=command,
        parent_image="C:\\WINDOWS\\system32\\cmd.exe",
        label="benign",
        technique=technique,
        transform="none",
        base_id=f"fp-{i}",
        split="heldout",
    )


def _with_exclusion(rule_yaml, value):
    d = yaml.safe_load(rule_yaml)
    det = d["detection"]
    det["_fp_excl"] = {"CommandLine|contains": value}
    det["condition"] = f"({det['condition']}) and not _fp_excl"
    return yaml.safe_dump(d, sort_keys=False)


def _distinguisher(fp_cmd, attacks):
    # the most specific token in the FP absent from every attack -- what an exclusion would key on
    atk_text = " ".join(a.command_line for a in attacks).lower()
    toks = [t for t in fp_cmd.split() if len(t) > 2 and ".exe" not in t.lower() and t.lower() not in atk_text]
    return max(toks, key=len) if toks else None


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--out", type=Path, default=Path("data/eval/results/fp_feedback.json"))
    args = ap.parse_args()

    d = get_settings().data_dir
    rule = next(r for r in ReferenceIndex.load(d / "sigmahq").rules if r.id == RULE_ID)
    attacks = [
        e
        for e in load_events(d / "eval" / "base_events.jsonl")
        if e.label == "attack" and e.technique in rule.techniques
    ]
    fps = json.loads((d / "eval" / "results" / "real_logs_eval.json").read_text(encoding="utf-8-sig"))
    reported = fps["community"]["benign_commands_alerted"]

    results = []
    for i, fp in enumerate(reported, 1):
        ev = _benign(fp["command_line"], rule.techniques[0], i)
        fires = ev.event_id in run(rule.rule_yaml, [ev]).matched_event_ids
        tok = _distinguisher(ev.command_line, attacks)
        row = {"fp": fp["command_line"], "rule_fires": fires, "exclusion": tok}
        if fires and tok:
            excl = _with_exclusion(rule.rule_yaml, tok)
            row["fp_fixed"] = ev.event_id not in run(excl, [ev]).matched_event_ids
            caught = {
                a.event_id for a in attacks if a.event_id in run(rule.rule_yaml, attacks).matched_event_ids
            }
            still = {a.event_id for a in attacks if a.event_id in run(excl, attacks).matched_event_ids}
            row["attacks_kept"] = f"{len(still)}/{len(caught)}"
            row["anchor"] = _anchor("CommandLine", tok)
            row["bypassable"] = _bypassable(excl, "CommandLine", tok, attacks)
            row["verdict"] = (
                "SAFE" if row["anchor"] == "privileged" and not row["bypassable"] else "REFUSED -> escalate"
            )
        results.append(row)

    print(f"rule: {rule.title}\nreported false alarms fed back as test events: {len(results)}\n")
    for r in results:
        print(f"- {r['fp'][:58]}")
        if "verdict" in r:
            print(
                f"    excl '{r['exclusion']}' fixes FP={r['fp_fixed']}, attacks kept {r['attacks_kept']}, "
                f"anchor={r['anchor']}, bypassable={r['bypassable']} -> {r['verdict']}"
            )
        else:
            print(f"    rule_fires={r['rule_fires']} (no clean distinguisher)")
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps({"rule": rule.title, "feedback": results}, indent=2), encoding="utf-8")
    print(f"\nwrote {args.out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
