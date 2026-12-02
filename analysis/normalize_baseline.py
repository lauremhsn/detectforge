"""B: a deterministic normalize-then-match baseline, scored as a 4th arm.

The competing defense to rule-hardening is input normalization: canonicalize the command line, then
match the unmodified community rule. It can undo the cheap obfuscations (insertion wraps flags in
quotes / adds carets+zero-width; substitution swaps '-' for '/' or a dash lookalike) but not omission
(dropped .exe) or recoding (re-encoded payload). So this says whether adapting learns something a cheap
normalizer doesn't already get. Reuses the community scorer on normalized events; commits nothing.
"""

import re
import sys
from pathlib import Path

import yaml

from detectforge.config import get_settings
from detectforge.eval import arms
from detectforge.events import load_events
from detectforge.reference.index import ReferenceIndex

_ZERO_WIDTH = tuple(chr(c) for c in (0x200B, 0x200C, 0x200D, 0x00AD, 0xFEFF))
_DASHES = tuple(chr(c) for c in (0x2010, 0x2011, 0x2012, 0x2013, 0x2014, 0x2212))  # hyphen..minus


def normalize(cmd: str) -> str:
    """strip insertion junk and canonicalize substitution prefixes; leaves omission/recoding alone"""
    s = cmd
    for z in _ZERO_WIDTH:
        s = s.replace(z, "")
    s = s.replace("^", "")  # cmd.exe caret escaping
    s = s.replace('"', "").replace("'", "")  # insertion wraps flags in quotes
    for d in _DASHES:
        s = s.replace(d, "-")  # substitution swaps '-' for a dash lookalike
    s = re.sub(r"(?<=\s)/(?=[A-Za-z])", "-", s)  # '/x' option -> '-x' (not //url or \path)
    return " ".join(s.split())  # collapse inserted whitespace


def _load(split: str):
    d = get_settings().data_dir
    selection = yaml.safe_load((d / "eval" / "selection.yml").read_text(encoding="utf-8"))
    selection = {**selection, "rules": [r for r in selection["rules"] if r["split"] == split]}
    index = ReferenceIndex.load(d / "sigmahq")
    events = (
        load_events(d / "eval" / "base_events.jsonl")
        + load_events(d / "eval" / "mutations.jsonl")
        + load_events(d / "eval" / "benign_events.jsonl")
    )
    return selection, index, events


def _pct(v):
    return "n/a" if v is None else f"{v:.0%}"


def main() -> int:
    split = sys.argv[1] if len(sys.argv) > 1 else "test"
    selection, index, events = _load(split)
    norm = [e.model_copy(update={"command_line": normalize(e.command_line)}) for e in events]
    normalized = arms.run_community_arm(selection, index, norm)

    # the three committed arms for side-by-side
    results = Path(get_settings().data_dir) / "eval" / "results" / f"comparison_{split}.json"
    import json

    committed = json.loads(results.read_text(encoding="utf-8")) if results.exists() else {}

    def row(name, overall, split_map, by_t):
        tune, held = _pct(split_map.get("tune")), _pct(split_map.get("heldout"))
        ins, sub = _pct(by_t.get("insertion")), _pct(by_t.get("substitution"))
        print(f"{name:11} {_pct(overall):>8} {tune:>7} {held:>9} {ins:>11} {sub:>13}")

    print(f"4-arm comparison ({split} split): resistance overall / tune / held-out, then by transform\n")
    print(f"{'arm':11} {'overall':>8} {'tune':>7} {'held-out':>9} {'insertion':>11} {'substitution':>13}")
    if "community" in committed:
        c = committed["community"]
        row(
            "community",
            c["overall_evasion_resistance"],
            c["resistance_by_mutation_split"],
            c["resistance_by_transform"],
        )
    row(
        "normalized",
        normalized.overall_evasion_resistance,
        normalized.resistance_by_mutation_split,
        normalized.resistance_by_transform,
    )
    for name in ("adapted", "written"):
        if name in committed:
            a = committed[name]
            row(
                name,
                a["overall_evasion_resistance"],
                a["resistance_by_mutation_split"],
                a["resistance_by_transform"],
            )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
