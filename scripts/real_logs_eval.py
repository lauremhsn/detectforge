"""Score the rules on real Sysmon logs from the Windows VM, not on our synthetic events.

In the VM, Sysmon recorded every process: the disguised attacks run by the behavior check (single and
stacked), the check's own admin commands, Windows itself, and a session of normal use. This script turns
those records into events (attacks = a command line that exactly matches one in our dataset; everything
else = benign) and scores the community rules, the no-agent script, the agent's hardened rules and its
written rules on them:
- fidelity: how many of the commands we ran Sysmon logged with exactly the command line our data assumes;
- detection on the real attack records, unseen disguise types only, single tricks and stacked tricks
  apart, on all test rules and on the rules the agent changed; disguises the VM check showed don't do
  the attack (curl option prefixes, broken base64) are left out;
- false alarms on real benign activity, split into PowerShell children (admin commands) and the rest
  (Windows and apps), with the commands that fired.

    df scripts/real_logs_eval.py --sysmon data/eval/results/sysmon_events.jsonl --runs data/snapshot/runs
    (defaults: the VM check's vm_results_sysmon.jsonl and vm_results_stacked.jsonl for --vm)
"""

import argparse
import json
from collections import defaultdict
from pathlib import Path

import yaml
from simple_hardener import harden

from detectforge.agent.batch import _completed_runs
from detectforge.agent.runner import scope_events
from detectforge.config import get_settings
from detectforge.eval import arms
from detectforge.events import load_events
from detectforge.harness import run
from detectforge.reference.index import ReferenceIndex
from detectforge.schemas import Event

SHELLS = ("\\powershell.exe", "\\pwsh.exe", "\\cmd.exe")
BROKEN = {"outcome-differs", "effect-lost"}  # the VM check: the disguise doesn't do what the original does


def broken_disguises(vm_files: list[Path]) -> set[str]:
    """Event ids of disguises the VM check found don't perform the attack."""
    out = set()
    for f in vm_files:
        if f.exists():
            for line in f.read_text(encoding="utf-8-sig").splitlines():
                if line.strip() and (r := json.loads(line))["verdict"] in BROKEN:
                    out.add(r["event_id"])
    return out


def captured_events(
    sysmon: Path, known: dict[str, Event], skip: set[str]
) -> tuple[list[Event], dict[str, str], dict[str, str]]:
    """Sysmon records as events, each benign event's category, and each attack's source event id."""
    events, category, source = [], {}, {}
    for i, line in enumerate(sysmon.read_text(encoding="utf-8-sig").splitlines()):
        if not line.strip():
            continue
        r = json.loads(line)
        cmd, image, parent = r.get("command_line") or "", r.get("image") or "", r.get("parent_image") or ""
        common = {
            "event_id": f"sysmon-{i}",
            "image": image,
            "command_line": cmd,
            "parent_image": parent,
            "original_file_name": r.get("original_file_name") or None,
            "parent_command_line": r.get("parent_command_line") or None,
        }
        if cmd in skip:
            continue  # a disguise that doesn't do the attack: neither an attack nor normal activity
        if cmd in known:
            k = known[cmd]
            source[common["event_id"]] = k.event_id
            # An unmutated original keeps its own id as base_id (schema rule); only disguises are scored.
            base_id = common["event_id"] if k.transform == "none" else k.base_id
            events.append(
                Event(
                    **common,
                    label="attack",
                    technique=k.technique,
                    transform=k.transform,
                    base_id=base_id,
                    split=k.split,
                )
            )
        else:
            eid = common["event_id"]
            events.append(
                Event(
                    **common,
                    label="benign",
                    technique="T0000",
                    transform="none",
                    base_id=eid,
                    split="heldout",
                )
            )
            category[eid] = (
                "admin (PowerShell/cmd children)" if parent.lower().endswith(SHELLS) else "Windows and apps"
            )
    return events, category, source


def rule_sets(selection, index, original, runs_dir, model) -> dict[str, list[tuple[str, str]]]:
    """Per arm: (rule id, rule yaml) pairs; the agent arms list every saved run of a rule."""
    by_id = {r.id: r for r in index.rules}
    out: dict[str, list[tuple[str, str]]] = {"community": [], "script": [], "agent": [], "written": []}
    for r in selection["rules"]:
        if r["id"] in by_id:
            out["community"].append((r["id"], by_id[r["id"]].rule_yaml))
            out["script"].append((r["id"], harden(by_id[r["id"]].rule_yaml)[0]))
    done = _completed_runs(runs_dir)
    for mode, arm in (("harden", "agent"), ("write", "written")):
        runs = arms._rule_runs(selection, by_id, original, model, done, mode)
        for r in selection["rules"]:
            yamls = [x.final_rule_yaml for x in runs[r["id"]] if x.final_rule_yaml]
            if yamls:
                out[arm] += [(r["id"], y) for y in yamls]
            elif mode == "harden" and r["id"] in by_id:
                out[arm] += [(r["id"], by_id[r["id"]].rule_yaml)] * arms.REPEATS  # left alone: community rule
    return out


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--sysmon", type=Path, default=Path("data/eval/results/sysmon_events.jsonl"))
    ap.add_argument("--stacked", type=Path, default=Path("data/eval/results/stacked_events.jsonl"))
    ap.add_argument("--runs", type=Path, default=Path("data/snapshot/runs"))
    ap.add_argument(
        "--vm",
        type=Path,
        nargs="*",
        default=[
            Path("data/eval/results/vm_results_sysmon.jsonl"),
            Path("data/eval/results/vm_results_stacked.jsonl"),
        ],
        help="VM check results: disguises found not to do the attack are left out",
    )
    ap.add_argument("--out", type=Path, default=Path("data/eval/results/real_logs_eval.json"))
    args = ap.parse_args()

    settings = get_settings()
    data = settings.data_dir
    selection = yaml.safe_load((data / "eval" / "selection.yml").read_text(encoding="utf-8"))
    selection = {**selection, "rules": [r for r in selection["rules"] if r["split"] == "test"]}
    index = ReferenceIndex.load(data / "sigmahq")
    base = load_events(data / "eval" / "base_events.jsonl")
    mutations = load_events(data / "eval" / "mutations.jsonl")
    original = base + mutations + load_events(data / "eval" / "benign_events.jsonl")
    stacked = load_events(args.stacked) if args.stacked.exists() else []
    known = {e.command_line: e for e in base + mutations + stacked if e.label == "attack"}
    broken = broken_disguises(args.vm)
    skip = {e.command_line for e in mutations + stacked if e.event_id in broken}
    stacked_ids = {e.event_id for e in stacked}

    events, category, source = captured_events(args.sysmon, known, skip)
    attacks = [e for e in events if e.label == "attack"]
    benign = [e for e in events if e.label == "benign"]
    seen_cmds = {e.command_line for e in attacks}
    ran = {e.command_line for e in mutations + stacked if e.label == "attack"} - skip
    print(f"left out: {len(broken)} disguises the VM check found don't do the attack")
    print(f"Sysmon records: {len(events)} ({len(attacks)} our attacks, {len(benign)} benign)")
    print(
        f"fidelity: {len(seen_cmds & ran)} of {len(ran)} disguised commands we ran appear in Sysmon "
        "with the exact command line our data assumes"
    )
    per_cat = defaultdict(int)
    for e in benign:
        per_cat[category[e.event_id]] += 1
    print("benign records:", dict(per_cat))

    report = {}
    sets = rule_sets(selection, index, original, args.runs, settings.model)
    community_yaml = dict(sets["community"])
    touched = {rid for rid, y in sets["agent"] if y != community_yaml.get(rid)}
    print(f"rules the agent changed: {len(touched)}")
    cols = ["single", "stacked", "single, changed", "stacked, changed"]
    print(f"\n{'unseen caught':10} " + " ".join(f"{c:>17}" for c in cols) + f" {'benign alerted':>15}")
    tech_of = {r["id"]: (r["technique"], set(r["base_attacks"])) for r in selection["rules"]}
    for arm, pairs in sets.items():
        hits: dict[str, int] = defaultdict(int)
        total: dict[str, int] = defaultdict(int)
        fired: dict[str, set[str]] = defaultdict(set)
        for rule_id, rule_yaml in pairs:
            technique, bases = tech_of[rule_id]
            scoped = scope_events(events, technique, bases)
            card = run(rule_yaml, scoped)
            matched = set(card.matched_event_ids)
            unseen = [
                e for e in scoped if e.label == "attack" and e.split == "heldout" and e.transform != "none"
            ]
            for e in unseen:
                kind = "stacked" if source[e.event_id] in stacked_ids else "single"
                for col in (kind, f"{kind}, changed") if rule_id in touched else (kind,):
                    hits[col] += e.event_id in matched
                    total[col] += 1
            for e in scoped:
                if e.label == "benign" and e.event_id in matched:
                    fired[rule_id].add(e.event_id)
        alerted = {eid for ids in fired.values() for eid in ids}
        by_cmd = defaultdict(set)
        for e in benign:
            if e.event_id in alerted:
                by_cmd[(category[e.event_id], e.command_line)].add(e.event_id)
        caught = {c: (hits[c] / total[c] if total[c] else None) for c in cols}
        shown = " ".join(
            f"{('n/a' if caught[c] is None else f'{caught[c]:.0%} of {total[c]}'):>17}" for c in cols
        )
        print(f"{arm:10} {shown} {len(by_cmd):>15}")
        report[arm] = {
            "unseen_caught": caught,
            "unseen_total": dict(total),
            "rules_firing_on_benign": sorted(fired),
            "benign_commands_alerted": [
                {"category": c, "command_line": cmd, "times": len(ids)}
                for (c, cmd), ids in sorted(by_cmd.items())
            ],
        }
        for (c, cmd), ids in sorted(by_cmd.items()):
            print(f"    [{c}] x{len(ids)}  {cmd[:150]}")

    approved = sorted((args.runs / "approved").glob("*.yml"))
    noisy = {}
    for p in approved:
        card = run(p.read_text(encoding="utf-8"), benign)
        if card.matched_event_ids:
            noisy[p.stem[:8]] = sorted(
                {e.command_line[:150] for e in benign if e.event_id in set(card.matched_event_ids)}
            )
    print(f"\nall {len(approved)} approved agent rules (dev and test) on the real benign activity: "
          f"{len(noisy)} fire on something")  # fmt: skip
    for rid, cmds in noisy.items():
        print(f"    {rid}: {cmds[:3]}")

    report["fidelity"] = {"ran": len(ran), "logged_exactly": len(seen_cmds & ran)}
    report["left_out_broken"] = sorted(broken)
    report["rules_changed"] = sorted(touched)
    report["benign_records"] = dict(per_cat)
    report["approved_rules_firing_on_benign"] = noisy
    args.out.write_text(json.dumps(report, indent=2), encoding="utf-8")
    print(f"\nwrote {args.out}")


if __name__ == "__main__":
    main()
