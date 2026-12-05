"""The agent buttons: harden the rule under test (Rules, step 3) or write a new one (Threats).

Off unless agent runs are allowed and a model is connected: a public deployment must not let anyone
spend the model quota. The agent gets the technique's events and, as in the CLI, the runner gives it
only the tuning split. Runs happen in the background (agent_jobs), so they keep going while the user
moves around the app, show their progress, and can be cancelled.
"""

import streamlit as st

from detectforge.agent.runner import run_hardening, run_writing
from detectforge.config import get_settings
from detectforge.llm import OpenAICompatibleClient
from detectforge.reference.index import ReferenceIndex
from detectforge.schemas import Event
from detectforge.tracing import make_tracer
from detectforge.ui import agent_jobs
from detectforge.ui.navigation import go_button

JOB = "agent_job"


def agent_panel(before_yaml: str, events: list[Event], index: ReferenceIndex | None) -> None:
    """Must run before the "after" editor is created, because it may fill that editor."""
    settings = get_settings()
    technique = st.session_state.get("bench_technique", "(all)")
    if (proposal := st.session_state.pop("pending_after", None)) is not None:
        st.session_state["after_editor"] = proposal
    if job := agent_jobs.get(st.session_state.get(JOB)):
        _progress(job.id)
        return
    blocked = _blocked_reason(settings, technique, events)
    label = "Harden with the agent"
    help_text = (
        f"Up to {settings.max_model_calls} model calls: 2 to 6 minutes on the free models, under a minute "
        "on faster ones. It keeps running while you use the rest of the app. The agent only sees practice disguises; its proposal "
        "waits for a reviewer and is never deployed by itself."
    )
    if not blocked and settings.ui_agent_note:
        st.info(settings.ui_agent_note, icon=":material/info:")
    if blocked:
        st.button(label, disabled=True, help=help_text, icon=":material/auto_fix_high:")
        st.caption(blocked)
    elif st.button(label, type="primary", help=help_text, icon=":material/auto_fix_high:"):
        model, runs_dir, tracer = settings.model, settings.runs_dir, make_tracer(settings)
        st.session_state[JOB] = agent_jobs.start(
            "harden",
            st.session_state.get("rule_label", technique),
            technique,
            settings.max_model_calls,
            OpenAICompatibleClient.from_settings(settings),
            lambda client: run_hardening(
                before_yaml, technique, events, client, model, index, runs_dir, tracer
            ),
        )
        st.session_state.pop("last_agent_run", None)
        st.rerun()

    if last := st.session_state.get("last_agent_run"):
        trace_id, status = last
        st.success(
            f"The agent's proposal ({status.replace('_', ' ')}) is in the editor below, and waiting in "
            f"the review queue (run {trace_id[:8]})."
        )
        go_button("review", "Open the review queue →")


@st.fragment(run_every=2)
def _progress(job_id: str) -> None:
    """Live view of a running job: what it is doing now, the steps so far, elapsed time, Cancel."""
    job = agent_jobs.get(job_id)
    if job is None:
        return
    if job.state != "running":
        _finish(job)
        st.rerun(scope="app")
    with st.container(horizontal=True, vertical_alignment="center"):
        st.markdown(
            f"**The agent is working** · {job.elapsed} · {job.calls} of up to {job.max_calls} model calls"
        )
        st.space("stretch")
        cancelling = job.cancel.is_set()
        st.button(
            "Cancelling…" if cancelling else "Cancel",
            icon=":material/close:",
            key=f"cancel_{job.id}",
            disabled=cancelling,
            on_click=agent_jobs.cancel,
            args=(job.id,),
        )
    st.progress(min(job.calls / job.max_calls, 0.95), text=job.log[-1])
    with st.expander("Steps so far"):
        st.markdown("\n".join(f"{i}. {line}" for i, line in enumerate(job.log, 1)))
    st.caption("You can leave this page; the agent keeps working and the result waits for you here.")


def _finish(job: agent_jobs.Job) -> None:
    """Move a finished job's result into the session (once), and clear the job."""
    st.session_state.pop(JOB, None)
    if job.state == "done" and job.outcome is not None:
        run = job.outcome.run
        if job.kind == "harden":
            st.session_state["pending_after"] = run.final_rule_yaml  # the editor takes it on its next run
            st.session_state["last_agent_run"] = (run.trace_id, run.status)
        st.session_state["agent_message"] = (
            "success",
            f"The agent finished {job.label}: its proposal ({run.status.replace('_', ' ')}) is waiting in "
            f"Review (run {run.trace_id[:8]}).",
        )
    elif job.state == "failed":
        st.session_state["agent_message"] = ("error", f"The agent could not finish: {job.error}")
    elif job.state == "cancelled":
        st.session_state["agent_message"] = ("info", "The agent run was cancelled; nothing was saved.")


def background_status() -> None:
    """On every page: a one-line note while this session's agent run works, and when it is done."""
    if msg := st.session_state.pop("agent_message", None):
        kind, text = msg
        getattr(st, kind)(text)
        return
    if job := agent_jobs.get(st.session_state.get(JOB)):
        _status_line(job.id)


@st.fragment(run_every=3)
def _status_line(job_id: str) -> None:
    job = agent_jobs.get(job_id)
    if job is None:
        return
    if job.state != "running":
        _finish(job)
        st.rerun(scope="app")
    st.caption(f"⏳ The agent is working on {job.label} ({job.elapsed}): {job.log[-1].lower()}")


def write_panel(technique: str, events: list[Event], index: ReferenceIndex | None) -> None:
    """No usable community rule: ask the agent to write one (same switch and checks as hardening)."""
    settings = get_settings()
    if (job := agent_jobs.get(st.session_state.get(JOB))) and job.technique == technique:
        st.caption(f"⏳ Writing… {job.elapsed}")
        return
    blocked = _blocked_reason(settings, technique, events)
    label = "Write a rule"
    cost = (
        f"Up to {settings.write_max_model_calls} model calls, a few minutes; it runs in the background and "
        "the rule waits for a reviewer."
    )
    if blocked:
        st.button(label, disabled=True, key=f"write_{technique}", help=blocked)
        return
    if settings.ui_agent_note:
        st.info(settings.ui_agent_note, icon=":material/info:")
    if st.button(label, type="primary", key=f"write_{technique}", help=cost,
                 disabled=agent_jobs.get(st.session_state.get(JOB)) is not None):  # fmt: skip
        model, runs_dir, tracer = settings.model, settings.runs_dir, make_tracer(settings)
        st.session_state[JOB] = agent_jobs.start(
            "write",
            f"a new rule for {technique}",
            technique,
            settings.write_max_model_calls,
            OpenAICompatibleClient.from_settings(settings),
            lambda client: run_writing(technique, events, client, model, index, runs_dir, tracer),
        )
        st.rerun()


def _blocked_reason(settings, technique: str, events: list[Event]) -> str | None:
    if not settings.ui_allow_agent_runs:
        return (
            "Agent runs are turned off in this workspace, since each run spends model quota. The agent's "
            "earlier proposals are in Review; an admin can turn runs on in Settings."
        )
    key = settings.llm_api_key
    if key is None or not key.get_secret_value().strip():
        return "No AI model is connected to this workspace yet; the server admin can connect one."
    if technique == "(all)":
        return "This rule has no attack technique tag, so there are no attacks to harden it against."
    if not any(e.technique == technique and e.split == "tune" and e.label == "attack" for e in events):
        return f"No practice attacks for {technique} yet, so the agent has nothing to learn from."
    return None
