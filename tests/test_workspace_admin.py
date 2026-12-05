"""Admin features: discarding a proposal, approvers added in the app, editable settings, PDF, cancel."""

import threading

import pytest
from test_agent_loop import ScriptedClient, tool_call
from test_review import TECHNIQUE

from detectforge import workspace_config as wc
from detectforge.agent.runner import run_hardening
from detectforge.config import get_settings
from detectforge.gate import GateConfig
from detectforge.review import ReviewAuthError, _failed, authenticate, discard_run, list_runs, record_decision
from detectforge.ui import agent_jobs
from detectforge.ui.reports_page import report_pdf


@pytest.fixture
def workspace(tmp_path, monkeypatch):
    monkeypatch.setenv("DETECTFORGE_DATA_DIR", str(tmp_path))
    monkeypatch.setenv("DETECTFORGE_REVIEWER_KEYS", "server-alice:" + "a" * 20)
    monkeypatch.setenv("DETECTFORGE_UI_ADMIN_KEY", "")  # not whatever the local .env sets
    monkeypatch.chdir(tmp_path)  # pydantic reads ./.env; run where there's none so defaults hold
    get_settings.cache_clear()
    _failed.clear()
    yield tmp_path
    get_settings.cache_clear()
    _failed.clear()


@pytest.fixture
def saved_run(workspace, fixture_events, load_rule_text):
    rule = load_rule_text("schtasks_create_robust.yml")
    script = [tool_call("submit", rule_yaml=rule, rationale="create verb")]
    original = load_rule_text("schtasks_create_literal.yml")
    runs = workspace / "runs"
    return runs, run_hardening(
        original, TECHNIQUE, fixture_events, ScriptedClient(script), "fake", out_dir=runs
    )


def test_discard_moves_a_waiting_proposal_out_of_the_queue_reversibly(saved_run):
    runs, outcome = saved_run
    target = discard_run(runs, outcome.run.trace_id, "alice")
    assert list_runs(runs) == []
    assert (target / f"{outcome.run.trace_id}.json").exists()  # kept, so it can be restored
    assert "alice" in (target / "discarded.log").read_text(encoding="utf-8")


def test_a_decided_proposal_cannot_be_discarded(saved_run):
    runs, outcome = saved_run
    record_decision(runs, outcome.run.trace_id, "rejected", "alice")
    with pytest.raises(ValueError, match="reject"):
        discard_run(runs, outcome.run.trace_id, "alice")


def test_an_approver_added_in_the_app_is_listed_can_sign_and_is_stored_only_as_a_hash(workspace):
    key = wc.add_approver("bob")
    assert ("bob", "added here") in wc.approvers()
    assert key not in wc.path().read_text(encoding="utf-8")
    assert authenticate(wc.approver_keys(), key) == "bob"
    with pytest.raises(ValueError, match="already"):
        wc.add_approver("bob")


def test_removed_approvers_can_no_longer_sign_including_server_ones(workspace):
    key = wc.add_approver("bob")
    wc.remove_approver("bob")
    wc.remove_approver("server-alice")
    assert wc.approvers() == []
    with pytest.raises(ReviewAuthError):
        authenticate(wc.approver_keys(), key)


def test_saved_settings_apply_to_the_running_settings_and_the_gate(workspace):
    values = wc.current().model_copy(update={"max_model_calls": 7, "gate_min_evasion_resistance": 0.9})
    wc.save_settings(values)
    get_settings.cache_clear()
    wc.apply()
    assert get_settings().max_model_calls == 7
    assert GateConfig().min_evasion_resistance == 0.9


def test_a_hand_edited_settings_file_that_does_not_validate_is_ignored(workspace):
    wc.path().write_text('{"settings": {"max_model_calls": -3}}', encoding="utf-8")
    wc.apply()
    assert get_settings().max_model_calls == 10


def test_settings_are_read_only_without_an_admin_key(workspace):
    assert wc.admin_keys() == {}


def test_report_pdf_renders_headings_bullets_and_tables():
    pdf = report_pdf(
        "# Report\n\n## Summary\n\n- **3 of 4** rules → caught\n\n| a | b |\n|---|---|\n| x \\| y | ✓ |\n"
    )
    assert pdf.startswith(b"%PDF")


def test_a_cancelled_agent_job_stops_and_saves_nothing():
    started = threading.Event()

    def work(client):
        started.set()
        while True:
            client.chat([], [])

    class Slow:
        def chat(self, messages, tools):
            threading.Event().wait(0.05)
            return ScriptedClient([tool_call("validate_rule", rule_yaml="x")]).chat(messages, tools)

    job_id = agent_jobs.start("harden", "a rule", TECHNIQUE, 10, Slow(), work)
    started.wait(2)
    agent_jobs.cancel(job_id)
    job = agent_jobs.get(job_id)
    for _ in range(100):
        if job.state != "running":
            break
        threading.Event().wait(0.05)
    assert job.state == "cancelled" and job.outcome is None
    assert any("Asking the model" in line for line in job.log)
