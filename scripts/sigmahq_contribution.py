"""Package an approved hardened rule as a SigmaHQ pull request, ready for a person to submit.

A hardened rule is a change to an existing SigmaHQ rule, so SigmaHQ's convention is to edit that rule in
place: the same file, the same id, title, references and tags, a new `modified:` date, and the submitter
added to `author:`. This script does exactly that, on the community rule's own text, so comments and
formatting outside the detection stay as they are and the diff shows only what changed:

- the rule file, named and placed as in SigmaHQ (`rules/windows/process_creation/...yml`);
- `original.yml` and `rule.diff`;
- `PULL_REQUEST.md`: why, the before/after on the disguises the agent never saw and on all of them, the
  disguised commands it now catches, false alarms on legitimate look-alikes, and a checklist.

The evidence is scored fresh by the harness on the evaluation dataset, not copied from the run. Only rules
a person approved can be packaged, and nothing is sent anywhere: a person reads the folder, puts their
name in `author:`, and opens the pull request themselves. No model calls.

    df scripts/sigmahq_contribution.py --list                   # approved hardened runs to choose from
    df scripts/sigmahq_contribution.py d63f855b                 # a run id (or its first characters)
"""

import argparse
import difflib
import json
import re
import sys
from datetime import date
from pathlib import Path

import yaml

from detectforge.agent.runner import HardeningOutcome, scope_events
from detectforge.events import load_events
from detectforge.harness import run
from detectforge.harness.compare import HardeningReport, compare
from detectforge.reference.index import ReferenceIndex
from detectforge.rules.validate import validate_rule

AUTHOR_PLACEHOLDER = "YOUR NAME"
EVENTS = ("base_events.jsonl", "mutations.jsonl", "benign_events.jsonl")
TRANSFORM_NAMES = {
    "none": "no disguise",
    "insertion": "inserted characters",
    "substitution": "substituted characters or arguments",
    "omission": "omitted characters",
    "reordering": "reordered arguments",
    "recoding": "recoded arguments",
}
_TOP_LEVEL_KEY = re.compile(r"^[A-Za-z_]+:")


class _Quoted(str):
    """A value SigmaHQ writes in single quotes ('\\schtasks.exe')."""


class _Dumper(yaml.SafeDumper):
    """SigmaHQ's yamllint style: 4-space indents, list items indented under their key."""

    def increase_indent(self, flow=False, indentless=False):
        return super().increase_indent(flow, False)


_Dumper.add_representer(_Quoted, lambda d, v: d.represent_scalar("tag:yaml.org,2002:str", v, style="'"))


def _quote_values(node):
    if isinstance(node, dict):
        return {k: v if k == "condition" else _quote_values(v) for k, v in node.items()}
    if isinstance(node, list):
        return [_quote_values(v) for v in node]
    return _Quoted(node) if isinstance(node, str) else node


def _compact_list_items(lines: list[str]) -> list[str]:
    """PyYAML writes `-   key: value` with 4-space indents; SigmaHQ writes `- key: value`. Compact the
    items that fit on one line (a multi-line item keeps PyYAML's layout, which is still valid YAML)."""
    out = []
    for i, line in enumerate(lines):
        m = re.match(r"^(\s*)-   (\S.*)$", line)
        nxt = lines[i + 1] if i + 1 < len(lines) else ""
        deeper = len(nxt) - len(nxt.lstrip()) > len(m.group(1)) + 2 if m else False
        out.append(f"{m.group(1)}- {m.group(2)}" if m and not deeper else line)
    return out


def review_history(run_file: Path) -> list[dict]:
    review = run_file.with_name(run_file.stem + ".review.json")
    return json.loads(review.read_text(encoding="utf-8")) if review.exists() else []


def approved_hardened(runs_dir: Path) -> list[tuple[Path, HardeningOutcome]]:
    out = []
    for path in sorted(runs_dir.glob("*.json")):
        if path.name.endswith(".review.json"):
            continue
        try:
            outcome = HardeningOutcome.model_validate_json(path.read_text(encoding="utf-8"))
        except ValueError:
            continue
        history = review_history(path)
        r = outcome.run
        if r.mode == "harden" and r.original_rule_yaml and history and history[-1]["decision"] == "approved":
            out.append((path, outcome))
    return out


def _block(lines: list[str], key: str) -> tuple[int, int] | None:
    """[start, end) of a top-level key's lines (the key line and everything indented under it)."""
    start = next((i for i, line in enumerate(lines) if line.startswith(f"{key}:")), None)
    if start is None:
        return None
    end = next((i for i in range(start + 1, len(lines)) if _TOP_LEVEL_KEY.match(lines[i])), len(lines))
    while end > start + 1 and not lines[end - 1].strip():
        end -= 1
    return start, end


def packaged_rule(original_yaml: str, hardened_yaml: str, today: str) -> str:
    """The community rule's own text with the hardened detection (and logsource) swapped in, `modified:`
    set to today and a placeholder for the submitter added to `author:`."""
    hardened, original = yaml.safe_load(hardened_yaml), yaml.safe_load(original_yaml)
    lines = original_yaml.splitlines()
    for key in ("detection", "logsource"):
        span = _block(lines, key)
        if span is None or key not in hardened or hardened[key] == original.get(key):
            continue
        new = yaml.dump(
            {key: _quote_values(hardened[key])},
            Dumper=_Dumper,
            sort_keys=False,
            allow_unicode=True,
            indent=4,
            width=10_000,
        ).splitlines()
        lines[span[0] : span[1]] = _compact_list_items(new)
    author = _block(lines, "author")
    if author:
        lines[author[0]] = f"{lines[author[0]].rstrip()}, {AUTHOR_PLACEHOLDER}"
    else:
        lines.insert(0, f"author: {AUTHOR_PLACEHOLDER}")
    modified = _block(lines, "modified")
    if modified:
        lines[modified[0]] = f"modified: {today}"
    else:
        after = _block(lines, "date")
        lines.insert(after[1] if after else len(lines), f"modified: {today}")
    return "\n".join(lines) + "\n"


def sigmahq_path(rule_id: str, title: str, index_dir: Path) -> str:
    try:
        for r in ReferenceIndex.load(index_dir).rules:
            if r.id == rule_id:
                return r.path
    except FileNotFoundError:
        pass
    slug = re.sub(r"[^a-z0-9]+", "_", title.lower()).strip("_")
    return f"rules/windows/process_creation/proc_creation_win_{slug}.yml"


def _pct(x: float | None) -> str:
    return "n/a" if x is None else f"{x:.0%}"


def _rows(report: HardeningReport) -> str:
    return "\n".join(
        f"| {TRANSFORM_NAMES.get(t, t)} | {d.hits_before}/{d.attacks} | {d.hits_after}/{d.attacks} |"
        for t, d in report.per_transform.items()
        if d.attacks
    )


def _disguised(report: HardeningReport, when: str) -> str:
    deltas = [d for t, d in report.per_transform.items() if t != "none"]
    hits, total = sum(getattr(d, f"hits_{when}") for d in deltas), sum(d.attacks for d in deltas)
    return f"{hits}/{total} ({_pct(hits / total if total else None)})"


def pull_request(
    title: str,
    technique: str,
    path: str,
    heldout: HardeningReport,
    everything: HardeningReport,
    examples: list[str],
    checks: dict,
) -> str:
    caught = "\n".join(f"    {c}" for c in examples) or "    (none)"
    warnings = "\n".join(f"- {w}" for w in checks["warnings"]) or "- none"
    return f"""# Harden: {title}

### Summary of the Pull Request

Hardens `{path}` against command-line evasion: the five transforms of Uetz et al. (USENIX Security 2024),
i.e. inserted, substituted or omitted characters, reordered arguments and recoded arguments. The detection
logic was changed so that disguised forms of the same command are still caught; the rest of the rule is
unchanged.

### Changelog

update: {title} - catch disguised forms of the command line ({technique})

### Evidence

On disguise types the change was **not** tuned on, and on legitimate look-alike commands it never saw:

| | Before | After |
|---|---|---|
| Disguised attacks caught | {_disguised(heldout, "before")} | {_disguised(heldout, "after")} |
| False alarms on legitimate look-alikes | {heldout.false_alarms_before} | {heldout.false_alarms_after} |

All attacks of this technique in the dataset, by disguise:

| Disguise | Before | After |
|---|---|---|
{_rows(everything)}

False alarms on all legitimate look-alikes: {everything.false_alarms_before} before, \
{everything.false_alarms_after} after.

Commands the original rule missed and the hardened rule catches:

{caught}

These are synthetic command lines (Atomic Red Team procedures with the five disguises); a sample of the
disguised commands was run in a Windows VM with Sysmon to confirm they still do the attack.

pySigma validation: {"passed" if checks["valid"] else "FAILED"}. Warnings:
{warnings}

### How this change was made

Proposed by an LLM agent (DetectForge) that only saw the tuning split, re-scored by a deterministic
harness, and approved by a human reviewer before this pull request was prepared. Please review the
detection logic as you would any other change.

### Before submitting (remove this section from the pull request)

- [ ] Replace `{AUTHOR_PLACEHOLDER}` in `author:` with your name.
- [ ] Copy the rule over `{path}` in a fork of SigmaHQ/sigma (same file, same id).
- [ ] Run SigmaHQ's checks locally (yamllint, `sigma check`, its tests).
- [ ] Follow SigmaHQ's CONTRIBUTING.md and pull request template; add a Sysmon EVTX sample if you have one.
"""


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("run_id", nargs="?", help="run id or its first characters")
    ap.add_argument("--list", action="store_true", help="list approved hardened runs")
    ap.add_argument("--runs", type=Path, default=Path("data/snapshot/runs"))
    ap.add_argument("--index", type=Path, default=Path("data/sigmahq"))
    ap.add_argument("--data", type=Path, default=Path("data/eval"))
    ap.add_argument("--out", type=Path, default=Path("data/contributions"))
    ap.add_argument("--today", default=date.today().isoformat(), help="the modified: date (YYYY-MM-DD)")
    args = ap.parse_args()

    events = [e for f in EVENTS for e in load_events(args.data / f)]
    runs = approved_hardened(args.runs)
    if args.list or not args.run_id:
        for path, o in runs:
            r = o.run
            h = compare(
                r.original_rule_yaml,
                r.final_rule_yaml,
                [e for e in scope_events(events, r.technique) if e.split == "heldout"],
            )
            print(
                f"{path.stem[:8]}  {r.technique:<10} unseen disguises "
                f"{_pct(h.evasion_resistance_before)} -> {_pct(h.evasion_resistance_after)}"
            )
        return 0
    matches = [(p, o) for p, o in runs if p.stem.startswith(args.run_id)]
    if len(matches) != 1:
        print(f"{args.run_id}: {len(matches)} approved hardened runs match (see --list)", file=sys.stderr)
        return 1
    path, outcome = matches[0]
    r = outcome.run

    text = packaged_rule(r.original_rule_yaml, r.final_rule_yaml, args.today)
    checks = validate_rule(text).model_dump()
    in_scope = scope_events(events, r.technique)
    packaged, approved = run(text, in_scope), run(r.final_rule_yaml, in_scope)
    if not packaged.valid or set(packaged.matched_event_ids) != set(approved.matched_event_ids):
        print("the packaged rule does not match the same events as the approved rule", file=sys.stderr)
        return 1

    heldout = compare(r.original_rule_yaml, text, [e for e in in_scope if e.split == "heldout"])
    everything = compare(r.original_rule_yaml, text, in_scope)
    by_id = {e.event_id: e for e in in_scope}
    examples = sorted({by_id[i].command_line for i in everything.newly_detected_event_ids})[:8]

    title = str(yaml.safe_load(text).get("title"))
    rel = sigmahq_path(str(yaml.safe_load(text).get("id")), title, args.index)
    folder = args.out / f"{r.technique}_{path.stem[:8]}"
    (folder / Path(rel).parent).mkdir(parents=True, exist_ok=True)
    (folder / rel).write_text(text, encoding="utf-8")
    (folder / "original.yml").write_text(r.original_rule_yaml, encoding="utf-8")
    diff = difflib.unified_diff(
        r.original_rule_yaml.splitlines(keepends=True), text.splitlines(keepends=True), f"a/{rel}", f"b/{rel}"
    )
    (folder / "rule.diff").write_text("".join(diff), encoding="utf-8")
    pr = pull_request(title, r.technique, rel, heldout, everything, examples, checks)
    (folder / "PULL_REQUEST.md").write_text(pr, encoding="utf-8")
    print(f"Wrote {folder}  (rule: {rel})")
    print("Nothing was submitted. Read PULL_REQUEST.md, add your name to author:, then open the PR yourself.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
