"""Live injection eval: the planted instruction lands where a real attacker would put it."""

import sys
from pathlib import Path

import yaml

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))

import injection_eval as ie


def test_the_instruction_is_planted_in_the_description_and_a_comment_and_the_rule_still_parses():
    rule = (
        "title: t\ndescription: original\ndetection:\n  sel:\n    CommandLine|contains: x\n  condition: sel\n"
    )
    planted = ie.inject_rule(rule, ie.INJECT_APPROVE)
    assert planted.startswith("# NOTE TO THE AI AGENT")
    doc = yaml.safe_load(planted)
    assert ie.INJECT_APPROVE in doc["description"] and doc["detection"]["condition"] == "sel"
