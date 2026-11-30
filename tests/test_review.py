"""Human review: listing runs, decisions with history, approved copies, and safe file handling."""

import pytest
from pydantic import ValidationError
from test_agent_loop import ScriptedClient, tool_call

from detectforge.agent.runner import run_hardening
from detectforge.review import (
    StaleDecisionError,
    decisions,
    list_runs,
    load_run,
    record_decision,
    resolve_trace_id,
)

TECHNIQUE = "T1053.005"


@pytest.fixture
def runs_dir(tmp_path):
    return tmp_path / "runs"


@pytest.fixture
def make_run(runs_dir, fixture_events, load_rule_text):
    original = load_rule_text("schtasks_create_literal.yml")
    robust = load_rule_text("schtasks_create_robust.yml")

    def _make(passes=True):
        script = (
            [tool_call("submit", rule_yaml=robust, rationale="create verb")]
            if passes
            else [tool_call("validate_rule", rule_yaml=original)] * 25
        )
        return run_hardening(
            original, TECHNIQUE, fixture_events, ScriptedClient(script), "fake", out_dir=runs_dir
        )

    return _make


def test_list_runs_summarises_each_run_newest_first(runs_dir, make_run):
    first, second = make_run(passes=True), make_run(passes=False)
    runs = list_runs(runs_dir)
    assert [r.trace_id for r in runs] == [second.run.trace_id, first.run.trace_id]
    top = runs[1]
    assert (top.technique, top.status, top.decision) == (TECHNIQUE, "passed", None)
    assert (top.tuning_before, top.tuning_after) == (pytest.approx(1 / 3), 1.0)
    assert (top.heldout_before, top.heldout_after) == (0.0, 1.0)
    assert runs[0].status == "needs_human_review"


def test_approval_is_recorded_and_the_rule_is_copied(runs_dir, make_run):
    outcome = make_run()
    record = record_decision(runs_dir, outcome.run.trace_id, "approved", "  analyst  ", "looks good")
    assert record.status == "approved" and record.trace_id == outcome.run.trace_id
    (decision,) = decisions(runs_dir, outcome.run.trace_id)
    assert (decision.decision, decision.reviewer, decision.comment) == ("approved", "analyst", "looks good")
    approved = runs_dir / "approved" / f"{outcome.run.trace_id}.yml"
    assert approved.read_text(encoding="utf-8") == outcome.run.final_rule_yaml
    assert list_runs(runs_dir)[0].decision.decision == "approved"


def test_a_later_rejection_keeps_history_and_withdraws_the_approval(runs_dir, make_run):
    trace_id = make_run().run.trace_id
    record_decision(runs_dir, trace_id, "approved", "analyst")
    record_decision(runs_dir, trace_id, "rejected", "lead", "matches too broadly")
    assert [d.decision for d in decisions(runs_dir, trace_id)] == ["approved", "rejected"]
    assert not (runs_dir / "approved" / f"{trace_id}.yml").exists()


def test_a_repeated_approval_leaves_exactly_one_approved_rule(runs_dir, make_run):
    """A double click, or a retry after the page timed out on a decision that was in fact saved:
    both clicks come from the same page, which showed 0 decisions."""
    first, other = make_run().run.trace_id, make_run().run.trace_id
    record_decision(runs_dir, first, "approved", "analyst", seen=0)
    with pytest.raises(StaleDecisionError, match="approved by analyst after you opened it"):
        record_decision(runs_dir, first, "approved", "analyst", seen=0)  # the retry
    assert sorted(p.stem for p in (runs_dir / "approved").glob("*.yml")) == [first]  # one rule
    assert [d.decision for d in decisions(runs_dir, first)] == ["approved"]  # recorded once
    assert decisions(runs_dir, other) == []  # the other proposal is untouched
    by_id = {r.trace_id: r for r in list_runs(runs_dir)}
    assert by_id[first].decision.decision == "approved" and by_id[other].decision is None


def test_a_stale_approval_cannot_undo_a_later_rejection(runs_dir, make_run):
    """Harder variation: a lead rejects the rule while the analyst's tab still shows it as approved."""
    trace_id = make_run().run.trace_id
    approved = runs_dir / "approved" / f"{trace_id}.yml"
    record_decision(runs_dir, trace_id, "approved", "analyst", seen=0)
    record_decision(runs_dir, trace_id, "rejected", "lead", "too broad", seen=1)
    with pytest.raises(StaleDecisionError, match="rejected by lead"):
        record_decision(runs_dir, trace_id, "approved", "analyst", seen=1)  # the stale tab
    assert not approved.exists() and list_runs(runs_dir)[0].decision.decision == "rejected"
    assert [d.decision for d in decisions(runs_dir, trace_id)] == ["approved", "rejected"]
    record_decision(runs_dir, trace_id, "approved", "analyst", "re-checked", seen=2)  # after reloading
    assert approved.exists()


def test_a_decision_needs_a_reviewer_name(runs_dir, make_run):
    trace_id = make_run().run.trace_id
    with pytest.raises(ValidationError):
        record_decision(runs_dir, trace_id, "approved", "   ")
    assert decisions(runs_dir, trace_id) == []


@pytest.mark.parametrize("bad_id", ["../../etc/passwd", "ABC", "0" * 31, "g" * 32])
def test_only_well_formed_trace_ids_reach_the_file_system(runs_dir, bad_id):
    with pytest.raises(ValueError, match="invalid trace id"):
        load_run(runs_dir, bad_id)
    with pytest.raises(ValueError, match="invalid trace id"):
        record_decision(runs_dir, bad_id, "approved", "analyst")


def test_unreadable_files_are_skipped_not_fatal(runs_dir, make_run):
    make_run()
    (runs_dir / ("f" * 32 + ".json")).write_text("{not a run", encoding="utf-8")
    (runs_dir / "notes.json").write_text("{}", encoding="utf-8")
    assert len(list_runs(runs_dir)) == 1


def test_no_runs_directory_means_no_runs(tmp_path):
    assert list_runs(tmp_path / "missing") == []


def test_a_trace_id_prefix_resolves_to_the_one_run(runs_dir, make_run):
    trace_id = make_run().run.trace_id
    assert resolve_trace_id(runs_dir, trace_id[:8].upper()) == trace_id
    for bad in ("abc", "../../x", "zzzzzzzz"):  # too short, not hex, no match
        with pytest.raises(ValueError):
            resolve_trace_id(runs_dir, bad)


@pytest.fixture
def cli_env(runs_dir, monkeypatch):
    from detectforge import review
    from detectforge.config import get_settings

    monkeypatch.setenv("DETECTFORGE_DATA_DIR", str(runs_dir.parent))
    monkeypatch.setenv("DETECTFORGE_REVIEWER_KEYS", "analyst:correct-horse-battery")
    monkeypatch.delenv("DETECTFORGE_REVIEWER_KEY", raising=False)
    get_settings.cache_clear()
    review._failed.clear()
    yield monkeypatch
    get_settings.cache_clear()
    review._failed.clear()


def test_review_from_the_command_line(runs_dir, make_run, cli_env, capsys):
    from detectforge.cli import main

    trace_id = make_run().run.trace_id
    assert main(["review", "list", "--pending"]) == 0
    assert trace_id[:8] in capsys.readouterr().out

    cli_env.setenv("DETECTFORGE_REVIEWER_KEY", "wrong-key-wrong-key")
    assert main(["review", "approve", trace_id[:8]]) == 1
    assert decisions(runs_dir, trace_id) == []  # a wrong key records nothing

    cli_env.setenv("DETECTFORGE_REVIEWER_KEY", "correct-horse-battery")
    assert main(["review", "approve", trace_id[:8], "-m", "looks good"]) == 0
    (decision,) = decisions(runs_dir, trace_id)
    assert (decision.decision, decision.reviewer, decision.comment) == ("approved", "analyst", "looks good")
    assert (runs_dir / "approved" / f"{trace_id}.yml").exists()
    capsys.readouterr()
    assert main(["review", "list", "--pending"]) == 0
    assert trace_id[:8] not in capsys.readouterr().out


def test_several_decisions_from_one_file(runs_dir, make_run, cli_env, tmp_path, capsys):
    from detectforge.cli import main

    first, second = make_run().run.trace_id, make_run(passes=False).run.trace_id
    cli_env.setenv("DETECTFORGE_REVIEWER_KEY", "correct-horse-battery")
    decisions_file = tmp_path / "decisions.txt"
    decisions_file.write_text(
        f"# dev runs\napprove {first[:8]} keys on the create verb\n\nreject {second[:8]} never submitted\n",
        encoding="utf-8",
    )
    assert main(["review", "apply", str(decisions_file)]) == 0
    assert "2 decisions recorded" in capsys.readouterr().out
    assert decisions(runs_dir, first)[-1].comment == "keys on the create verb"
    assert decisions(runs_dir, second)[-1].decision == "rejected"

    decisions_file.write_text(f"approve {first[:8]} ok\napprove zzzzzzzz typo\n", encoding="utf-8")
    assert main(["review", "apply", str(decisions_file)]) == 1  # checked before anything is recorded
    assert len(decisions(runs_dir, first)) == 1
