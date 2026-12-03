"""Settings: approvers, how approval works, the workspace, and the agent's model, budgets and checks.

An admin edits them here after unlocking with the admin key (DETECTFORGE_UI_ADMIN_KEY); changes are
saved in the workspace file (detectforge.workspace_config), never in git. Without an admin key the page
is read-only, so visitors of a public copy can't change anything. Approver keys are shown once, when
created, and stored only as hashes; the page shows names, never keys.
"""

from pathlib import Path

import streamlit as st
from pydantic import ValidationError

from detectforge import workspace_config as wc
from detectforge.config import get_settings
from detectforge.gate import GateConfig
from detectforge.review import ReviewAuthError, authenticate, list_runs
from detectforge.ui.components import md, table
from detectforge.ui.navigation import header

APPROVAL_FLOW = """
<style>.af{display:grid;grid-template-columns:repeat(3,minmax(0,1fr));gap:.8rem}.af div{background:#FBFAF7;
border:1px solid #E4DED4;border-radius:.7rem;padding:.8rem 1rem}.af b{display:block;color:#C2551F;
font-size:.8rem;letter-spacing:.05em;text-transform:uppercase}.af span{font-size:.9rem;color:#2A2622}
@media(max-width:800px){.af{grid-template-columns:1fr}}</style>
<div class="af"><div><b>1 · Issue a key</b><span>An admin adds an approver and hands over their
personal key.</span></div><div><b>2 · Sign each decision</b><span>The approver enters the key on
Review; the decision is saved with their name, time and comment.</span></div><div><b>3 · Ship</b>
<span>Only approved rules are exported to the SIEM. The agent can never approve its own work.</span>
</div></div>
"""
ADMIN = "settings_admin"


def admin_bar() -> bool:
    """Whether this session may edit; offers to unlock when an admin key exists."""
    if st.session_state.get(ADMIN):
        with st.container(horizontal=True, vertical_alignment="center"):
            st.success("Editing unlocked for this session.", icon=":material/lock_open:")
            st.button("Lock", icon=":material/lock:", on_click=st.session_state.pop, args=(ADMIN, None))
        return True
    keys = wc.admin_keys()
    if not keys:
        st.caption(
            ":material/lock: Read-only: this workspace has no admin set up, so nothing can be changed here."
        )
        return False
    with st.popover("Unlock editing", icon=":material/lock:"):
        key = st.text_input("Admin key", type="password", key="admin_key_input")
        if st.button("Unlock", type="primary"):
            try:
                authenticate(keys, key)
            except ReviewAuthError as e:
                st.error(f"Not unlocked: {e}.".replace("reviewer key", "admin key"))
            else:
                st.session_state[ADMIN] = True
                st.session_state.pop("admin_key_input", None)
                st.rerun()
    return False


def approvers_section(admin: bool) -> None:
    st.subheader(
        "Approvers",
        help="Their keys are never shown again, logged or stored with runs (only a hash is kept). Repeated "
        "wrong keys lock decisions for a while, from every session, so a key can't be guessed.",
    )
    if created := st.session_state.pop("created_key", None):
        name, key = created
        st.warning(f"New key for **{md(name)}**, shown only this once. Give it to them privately:")
        st.code(key, language=None)
    try:
        people = wc.approvers()
    except ValueError as e:
        st.error(f"The approver configuration is invalid: {md(str(e))}")
        return
    if not people:
        st.info("No approvers yet." + (" Add the first one below." if admin else ""))
    for name, source in people:
        with st.container(horizontal=True, vertical_alignment="center", key=f"row_appr_{name}"):
            st.markdown(f":material/person: **{md(name)}**")
            st.space("stretch")
            st.caption(source)
            if admin:
                st.button("", icon=":material/person_remove:", key=f"remove_{name}", type="tertiary",
                          help=f"Remove {name}", on_click=_remove, args=(name,))  # fmt: skip
    if admin:
        with st.popover("Add an approver", icon=":material/person_add:"):
            name = st.text_input("Name", key="new_approver", placeholder="e.g. alice")
            if st.button("Create key", type="primary", disabled=not name.strip()):
                try:
                    st.session_state["created_key"] = (name.strip(), wc.add_approver(name))
                except ValueError as e:
                    st.error(str(e))
                else:
                    st.rerun()


def _remove(name: str) -> None:
    wc.remove_approver(name)
    st.toast(f"{name} can no longer approve.")


def agent_section(admin: bool) -> None:
    settings, gate = get_settings(), GateConfig()
    if not admin:
        c1, c2, c3 = st.columns(3)
        c1.metric("Minimum catch rate (practice disguises)", f"{gate.min_evasion_resistance:.0%}",
                  help="A proposal must catch at least this share of the disguises it was tuned on.")  # fmt: skip
        c2.metric(
            "False alarms allowed", gate.max_false_alarms, help="On the legitimate look-alikes it can see."
        )
        c3.metric("Model calls per rule", f"{settings.max_model_calls} / {settings.write_max_model_calls}",
                  help="Hardening / writing. When spent, the run stops and asks a person.")  # fmt: skip
        st.markdown(
            f"**Model:** `{md(settings.model)}`, fallback `{md(settings.fallback_model or 'none')}` · "
            f"**daily request limit:** {settings.daily_request_limit} · "
            f"**agent runs:** {'on' if settings.ui_allow_agent_runs else 'off'}"
        )
        return
    now = wc.current()
    with st.form("agent_settings"):
        st.markdown("**Agent**")
        runs = st.toggle("Allow agent runs", now.ui_allow_agent_runs, help="Each run spends model quota.")
        c1, c2 = st.columns(2)
        model = c1.text_input("Model", now.model)
        fallback = c2.text_input(
            "Fallback model", now.fallback_model or "", help="Used when the model fails."
        )
        st.markdown("**Budgets**")
        b1, b2, b3, b4, b5 = st.columns(5)
        calls = b1.number_input("Model calls, hardening", 1, 50, now.max_model_calls)
        write_calls = b2.number_input("Model calls, writing", 1, 50, now.write_max_model_calls)
        iterations = b3.number_input("Test runs per rule", 1, 20, now.max_iterations)
        tokens = b4.number_input("Tokens per rule", 1_000, 5_000_000, now.max_tokens_per_rule, step=10_000)
        daily = b5.number_input("Requests per day", 1, 10_000, now.daily_request_limit)
        st.markdown("**Quality checks**")
        q1, q2 = st.columns(2)
        rate = q1.slider("Minimum catch rate on practice disguises", 0, 100,
                         round(now.gate_min_evasion_resistance * 100), format="%d%%")  # fmt: skip
        alarms = q2.number_input("False alarms allowed", 0, 100, now.gate_max_false_alarms)
        if st.form_submit_button("Save", type="primary"):
            try:
                wc.save_settings(
                    wc.Editable(
                        ui_allow_agent_runs=runs,
                        model=model.strip(),
                        fallback_model=fallback.strip() or None,
                        daily_request_limit=daily,
                        max_iterations=iterations,
                        max_model_calls=calls,
                        write_max_model_calls=write_calls,
                        max_tokens_per_rule=tokens,
                        gate_min_evasion_resistance=rate / 100,
                        gate_max_false_alarms=alarms,
                    )
                )
            except ValidationError as e:
                st.error(f"Not saved: {e.errors()[0]['loc'][0]} {e.errors()[0]['msg']}.")
            else:
                st.toast("Saved. New agent runs use these settings.")
    st.caption("Changes apply to new runs; earlier runs keep the setup they were made with.")


def settings_page(data_dir: Path, runs_dir: Path) -> None:
    header("settings", "Who can approve rules, the agent's model and budgets, and the quality checks.")
    admin = admin_bar()
    team, agent, workspace = st.tabs(["Team & access", "Agent & checks", "Workspace"])

    with team:
        approvers_section(admin)
        st.subheader("How approval works")
        st.html(APPROVAL_FLOW)
        st.subheader("Roles")
        table(
            [
                {"role": "Viewer (manager, auditor)", "can": "see posture and reports", "how": "single sign-on group"},
                {"role": "Detection engineer", "can": "test rules, ask the agent to harden or write", "how": "single sign-on group"},
                {"role": "Approver", "can": "approve or reject proposals", "how": "personal key or SSO role; not the person who asked for the change"},
                {"role": "Admin", "can": "add and remove approvers, set the model, budgets and checks", "how": "admin key"},
            ]
        )  # fmt: skip

    with agent:
        agent_section(admin)

    with workspace:
        runs = list_runs(runs_dir)
        evaluation = sorted((data_dir / "eval").glob("*.jsonl"))
        lines = {p.name: sum(1 for _ in p.open(encoding="utf-8")) for p in evaluation}
        c1, c2, c3 = st.columns(3)
        c1.metric("Agent runs saved", len(runs))
        c2.metric("Decisions recorded", sum(r.decision is not None for r in runs))
        c3.metric("Test events", sum(lines.values()))
        st.markdown("**Where things live**")
        table(
            [
                {"what": "Community rules", "where": f"{data_dir / 'sigmahq'}", "note": "a pinned SigmaHQ release"},
                {"what": "Attack library", "where": f"{data_dir / 'eval'}", "note": ", ".join(f"{k} ({v})" for k, v in lines.items())},
                {"what": "Agent runs and decisions", "where": f"{runs_dir}", "note": "one file per run, plus .review.json"},
                {"what": "Approved rules", "where": f"{runs_dir / 'approved'}", "note": "ready to deploy"},
                {"what": "Workspace settings", "where": f"{wc.path()}", "note": "what an admin changed on this page"},
            ]
        )  # fmt: skip
        st.caption(
            "To start from your own rules, use Rules → Import; to check rules against legitimate commands "
            "from your environment, add them to the look-alike set."
        )
