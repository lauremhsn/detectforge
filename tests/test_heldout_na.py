"""#92: a rule whose base commands can't make a held-out-type mutation has held-out ER = None (N/A).

None must stay N/A everywhere: skipped in aggregates (never counted as 0), and a regression that
zeroed it must be caught by the eval gate. T1047/T1059.003/T1685 hit this in the real test selection.
"""

import pytest

from detectforge.eval import arms
from detectforge.eval.arms import ArmResult
from detectforge.eval.regression import diff_arm_results
from detectforge.reference.index import ReferenceIndex, ReferenceRule
from detectforge.schemas import Event

from conftest import FIXTURES

ROBUST = (FIXTURES / "rules" / "schtasks_create_robust.yml").read_text(encoding="utf-8")
TECH = "T1053.005"


def _attack(event_id, command, transform, base_id, split="tune"):
    return Event(
        event_id=event_id,
        image="C:\\Windows\\System32\\schtasks.exe",
        command_line=command,
        parent_image="C:\\Windows\\System32\\cmd.exe",
        original_file_name="schtasks.exe",
        label="attack",
        technique=TECH,
        transform=transform,
        base_id=base_id,
        split=split,
    )


# r1's base has a held-out mutation; r2's base only has a tune one, so r2's held-out is N/A
EVENTS = [
    _attack("b01", "schtasks.exe /create /tn X /sc onlogon", "none", "b01"),
    _attack("b01-sub", "schtasks.exe -create -tn X -sc onlogon", "substitution", "b01"),
    _attack("b01-omi", "schtasks /create /tn X /sc onlogon", "omission", "b01", split="heldout"),
    _attack("b02", "schtasks.exe /create /tn Y /sc onstart", "none", "b02"),
    _attack("b02-sub", "schtasks.exe -create -tn Y -sc onstart", "substitution", "b02"),
]
SELECTION = {
    "rules": [
        {"id": "r1", "title": "has heldout", "technique": TECH, "split": "test", "base_attacks": ["b01"]},
        {"id": "r2", "title": "no heldout", "technique": TECH, "split": "test", "base_attacks": ["b02"]},
    ]
}


def _ref(rule_id):
    return ReferenceRule(
        id=rule_id,
        title=rule_id,
        path=f"rules/{rule_id}.yml",
        status="test",
        level="medium",
        description="",
        techniques=[TECH],
        falsepositives=[],
        fields=["CommandLine"],
        unmapped_fields=[],
        evaluable=True,
        can_fire=True,
        detection_text="",
        rule_yaml=ROBUST,
    )


def _arm():
    index = ReferenceIndex([_ref("r1"), _ref("r2")], "test")
    return arms.run_community_arm(SELECTION, index, EVENTS)


def test_rule_without_heldout_mutations_reports_na():
    arm = _arm()
    by_id = {r.rule_id: r for r in arm.rules}
    assert by_id["r2"].resistance_by_mutation_split["heldout"] is None  # N/A, not 0
    assert by_id["r1"].resistance_by_mutation_split["heldout"] is not None


def test_arm_heldout_skips_the_na_rule_instead_of_zeroing_it():
    arm = _arm()
    # only r1's one held-out event counts; r2 contributes nothing, so a caught event is 100%, not 50%
    assert arm.resistance_by_mutation_split["heldout"] == 1.0


def test_mean_skips_none():
    assert arms._mean([0.8, None, 0.9]) == pytest.approx(0.85)  # not (0.8 + 0 + 0.9) / 3
    assert arms._mean([None, None]) is None


def test_eval_gate_catches_a_heldout_regressed_to_zero():
    arm = _arm()
    assert diff_arm_results(arm, arm) == []  # same results, no diff
    zeroed = arm.model_dump()
    for r in zeroed["rules"]:
        if r["rule_id"] == "r2":
            r["resistance_by_mutation_split"]["heldout"] = 0.0  # the silent bug we're guarding against
    diffs = diff_arm_results(arm, ArmResult.model_validate(zeroed))
    assert any("heldout" in d for d in diffs)
