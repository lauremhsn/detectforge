"""The evaluation's headline numbers, the same ones the report and the deck give.

Home, the Lab and the coverage report show them; all must say exactly what the report says, so they
share this one function. The percentages are the official runner's (`eval compare --split test`, saved
as comparison_test.json): every unseen disguised attack counted once. Without that file they fall back
to a mean per rule over the saved runs. The frozen result is the test split (techniques the prompts were never tuned on), runs
with the frozen prompts on the current tuning / held-out split, at the frozen model-call budget.
"""

import json
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path

import yaml
from pydantic import ValidationError

from detectforge.eval.arms import ArmResult, ThreeArmComparison
from detectforge.review import list_runs, load_run

FROZEN_PROMPTS = {"harden-v7", "write-v2"}
FROZEN_BUDGET = {"write": 15}
# The current split (substitution + reordering tuned; omission, insertion, recoding held out) dates
# from this change; older runs were scored on an earlier split.
SPLIT_SINCE = datetime(2026, 11, 21, 15, 13, 27, tzinfo=UTC)


@dataclass
class ArmNumbers:
    runs: int = 0
    rules: int = 0
    passed: int = 0
    approved: int = 0
    rejected: int = 0
    scored: int = 0  # runs whose rule has unseen variations
    before: float | None = None
    after: float | None = None
    new_false_alarm_runs: int = 0
    techniques: set[str] = field(default_factory=set)


@dataclass
class Headline:
    community_unseen: float | None = None  # Arm 1, test rules with unseen variations
    community_rules: int = 0
    community_scored: int = 0
    per_attack: bool = False  # the runner's numbers (each attack counted once), not a mean per rule
    hardened: ArmNumbers = field(default_factory=ArmNumbers)
    written: ArmNumbers = field(default_factory=ArmNumbers)


def _mean(values: list[float]) -> float | None:
    return sum(values) / len(values) if values else None


def headline(data_dir: Path, runs_dir: Path) -> Headline:
    out = Headline()
    try:
        selection = yaml.safe_load((data_dir / "eval" / "selection.yml").read_text(encoding="utf-8"))
    except (OSError, yaml.YAMLError):
        return out
    rules = selection.get("rules", [])
    dev = {r["technique"] for r in rules if r.get("split") == "dev"}
    test_ids = {r["id"] for r in rules if r.get("split") == "test"}

    try:
        arm1 = ArmResult.model_validate_json(
            (data_dir / "eval" / "results" / "arm1_community.json").read_text("utf-8")
        )
        test_rules = [r for r in arm1.rules if r.rule_id in test_ids]
        unseen = [r.resistance_by_mutation_split.get("heldout") for r in test_rules]
        unseen = [u for u in unseen if u is not None]
        out.community_rules, out.community_scored = len(test_rules), len(unseen)
        out.community_unseen = _mean(unseen)
    except (OSError, ValidationError):
        pass

    befores: dict[str, list[float]] = {"harden": [], "write": []}
    afters: dict[str, list[float]] = {"harden": [], "write": []}
    for s in list_runs(runs_dir):
        if s.prompt_version not in FROZEN_PROMPTS or s.created < SPLIT_SINCE or s.technique in dev:
            continue
        outcome = load_run(runs_dir, s.trace_id)
        run = outcome.run
        if run.model_calls and not run.model_calls[-1].ok:
            continue  # lost to a model outage, redone by the batch
        prov = outcome.provenance
        if s.mode in FROZEN_BUDGET and prov and prov.budgets.get("model_calls") != FROZEN_BUDGET[s.mode]:
            continue  # an ablation, reported apart
        arm = out.hardened if s.mode == "harden" else out.written
        arm.runs += 1
        arm.techniques.add(s.technique)
        arm.passed += s.status == "passed"
        decision = s.decision.decision if s.decision else None
        arm.approved += decision == "approved"
        arm.rejected += decision == "rejected"
        heldout = outcome.heldout_evaluation
        arm.new_false_alarm_runs += bool(heldout and heldout.new_false_alarm_event_ids)
        if s.heldout_mutations:
            arm.scored += 1
            befores[s.mode].append(s.heldout_before or 0.0)
            afters[s.mode].append(s.heldout_after or 0.0)
    for mode, arm in (("harden", out.hardened), ("write", out.written)):
        arm.before, arm.after = _mean(befores[mode]), _mean(afters[mode])
        arm.rules = len(arm.techniques)
    _use_runner(out, data_dir / "eval" / "results" / "comparison_test.json")
    return out


def _use_runner(out: Headline, path: Path) -> None:
    """Replace the percentages with the official runner's, when it has been run."""
    try:
        c = ThreeArmComparison.model_validate_json(path.read_text(encoding="utf-8"))
    except (OSError, ValidationError):
        return
    out.per_attack = True
    out.community_unseen = c.community.resistance_by_mutation_split.get("heldout")
    if c.adapted_effect:  # the agent's own lift, on just the rules it changed
        out.hardened.before = c.adapted_effect.community_heldout
        out.hardened.after = c.adapted_effect.adapted_heldout
        out.hardened.rules = c.adapted_effect.touched_rules
    out.written.before = 0.0  # no rule to start from
    out.written.after = c.written.resistance_by_mutation_split.get("heldout")


@dataclass
class BeyondDataset:
    """The checks outside our own events: the Windows VM, real Sysmon logs, stacked disguises."""

    vm_kept: int = 0  # disguises whose attack effect was confirmed in the VM
    vm_broken: int = 0  # disguises found not to do the attack (left out of the real-logs scoring)
    logged_exactly: int = 0
    logged_ran: int = 0
    real_before: float | None = None  # community, unseen single-trick disguises, real Sysmon records
    real_after: float | None = None  # agent-hardened, same records
    real_changed_before: float | None = None  # the rules the agent changed
    real_changed_after: float | None = None
    benign_records: int = 0
    approved_firing: int | None = None  # approved agent rules that fire on the real normal activity
    stacked_before: float | None = None  # community, the rules the agent changed, stacked disguises
    stacked_script: float | None = None
    stacked_after: float | None = None


def _read_json(path: Path) -> dict | None:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None


def beyond_dataset(data_dir: Path) -> BeyondDataset | None:
    """Read the committed results of the post-hoc checks; None when none of them has been run."""
    results = data_dir / "eval" / "results"
    out, found = BeyondDataset(), False
    for name in ("vm_results_sysmon.jsonl", "vm_results_stacked.jsonl"):
        try:
            lines = (results / name).read_text(encoding="utf-8-sig").splitlines()
        except OSError:
            continue
        found = True
        verdicts = [json.loads(line)["verdict"] for line in lines if line.strip()]
        out.vm_kept += verdicts.count("effect-preserved")
        out.vm_broken += verdicts.count("effect-lost") + verdicts.count("outcome-differs")
    real = _read_json(results / "real_logs_eval.json")
    if real:
        found = True
        out.logged_exactly = real["fidelity"]["logged_exactly"]
        out.logged_ran = real["fidelity"]["ran"]
        community, agent = real["community"]["unseen_caught"], real["agent"]["unseen_caught"]
        out.real_before, out.real_after = community.get("single"), agent.get("single")
        out.real_changed_before = community.get("single, changed")
        out.real_changed_after = agent.get("single, changed")
        out.benign_records = sum(real.get("benign_records", {}).values())
        out.approved_firing = len(real.get("approved_rules_firing_on_benign", {}))
    stacked = _read_json(results / "combined_disguises.json")
    if stacked:
        found = True
        # keys like "agent, the 3 hardened rules": the rules the agent changed
        changed = {k.split(",")[0]: v for k, v in stacked["unseen_caught"].items() if "hardened" in k}
        out.stacked_before = changed.get("community")
        out.stacked_script = changed.get("script")
        out.stacked_after = changed.get("agent")
    return out if found else None
