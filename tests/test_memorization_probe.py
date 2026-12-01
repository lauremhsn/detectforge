"""Memorization probe: the gap and the leakage helpers."""

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))

import memorization_probe as mp  # noqa: E402

from detectforge.schemas import Event  # noqa: E402

CANON = """
title: t
logsource: {category: process_creation, product: windows}
detection:
  selection:
    CommandLine|contains: ['uniqueflag', 'obviousflag']
    Image|endswith: 'tool.exe'
  filter:
    ParentImage|contains: 'weird.exe'
  condition: selection and not filter
"""


def _rule(detection: str) -> str:
    return f"title: t\nlogsource: {{category: process_creation, product: windows}}\ndetection:\n{detection}"


def test_gap_is_tune_minus_heldout():
    assert mp._gap({"tune": 1.0, "heldout": 0.5}) == 0.5
    assert mp._gap({"tune": None, "heldout": 0.5}) is None


def test_conditions_flattens_fields_and_drops_modifiers():
    conds = mp._conditions(CANON)
    assert ("commandline", "uniqueflag") in conds  # modifier stripped
    assert ("image", "tool.exe") in conds
    assert ("parentimage", "weird.exe") in conds  # filter selections count too
    assert all(key != "condition" for key, _ in conds)


def test_leakage_counts_reproduced_idiosyncratic_conditions():
    # obviousflag is in the attack, so it's discounted; idiosyncratic = uniqueflag, tool.exe, weird.exe
    written = _rule("  selection:\n    CommandLine|contains: 'uniqueflag'\n  condition: selection\n")
    assert mp._leakage(written, CANON, ["obviousflag"]) == 1 / 3


def test_leakage_is_zero_when_nothing_idiosyncratic_is_reproduced():
    written = _rule("  selection:\n    CommandLine|re: 'something (else)'\n  condition: selection\n")
    assert mp._leakage(written, CANON, ["obviousflag"]) == 0.0


def test_leakage_is_none_when_canonical_is_all_obvious():
    written = _rule("  selection:\n    CommandLine|contains: 'x'\n  condition: selection\n")
    assert mp._leakage(written, CANON, ["uniqueflag", "obviousflag", "tool.exe", "weird.exe"]) is None


def test_obvious_pulls_tokens_from_the_technique_attacks():
    e = Event(
        event_id="e1",
        image="C:/tool.exe",
        command_line="tool.exe --uniqueflag payload",
        parent_image="C:/cmd.exe",
        original_file_name="tool.exe",
        label="attack",
        technique="T1059.001",
        transform="none",
        base_id="e1",
        split="tune",
    )
    toks = mp._obvious([e], "T1059.001")
    assert "--uniqueflag" in toks and "payload" in toks
