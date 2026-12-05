"""Review: an inbox of the agent's proposals, and one decision at a time with its evidence.

Left, the proposals (waiting first). Right, the open one: a plain-language verdict, the few numbers a
reviewer decides on, what changed, then the deeper evidence folded away (every variation, the quality
checks, what the agent did, the audit trail), and the decision itself. Evaluation vocabulary stays in
the audit trail; the verdict says "variations the agent never saw", not "held-out".
"""

import difflib
import json
from pathlib import Path
from typing import Literal

import streamlit as st
from pydantic import BaseModel, ValidationError

from detectforge.agent.runner import HardeningOutcome
from detectforge.config import get_settings
from detectforge.review import (
    ReviewAuthError,
    ReviewDecision,
    RunSummary,
    authenticate,
    decide,
    decisions,
    discard_run,
    latest_prompt_versions,
    list_runs,
    load_run,
)
from detectforge.rules.export_pack import SIEMS, pack_files, pack_zip
from detectforge.rules.export_pr import ExportPRError, open_pull_request
from detectforge.ui import techniques as tx
from detectforge.ui.components import delta_pct, export_button, md, pct, rule_title, table
from detectforge.ui.lookalikes import Lookalike, firing_lookalikes, load_lookalikes
from detectforge.ui.navigation import header
from detectforge.ui.review_visuals import check_chips, story, variation_chart
from detectforge.workspace_config import approver_keys

FILTERS = {"pending review": "Waiting", "approved": "Approved", "rejected": "Rejected", "all": "All"}


class Verdict(BaseModel):
    """What the reviewer should know first, in one headline and one or two sentences."""

    kind: Literal["success", "warning", "error", "info"]
    headline: str
    text: str


def verdict(
    outcome: HardeningOutcome, decision: ReviewDecision | None, extra_hits: list[Lookalike] | None = None
) -> Verdict:
    """extra_hits: everyday commands outside the dataset that the proposed rule fires on."""
    run, heldout = outcome.run, outcome.heldout_evaluation
    if decision is not None:
        when = f"{decision.decided_at.astimezone():%b %d %H:%M}"
        if decision.decision == "approved":
            return Verdict(
                kind="success",
                headline="Approved",
                text=f"Approved by {md(decision.reviewer)} on {when}; the rule is saved in approved/, "
                "ready to deploy. You can still change the decision below.",
            )
        return Verdict(
            kind="info",
            headline="Rejected",
            text=f"Rejected by {md(decision.reviewer)} on {when}. You can still change the decision below.",
        )
    if not run.final_rule_yaml:
        return Verdict(
            kind="error",
            headline="Nothing to approve",
            text="The agent produced no valid rule. Reject it to clear it from the queue.",
        )
    new_alarms = heldout.new_false_alarm_event_ids if heldout else []
    if new_alarms:
        return Verdict(
            kind="error",
            headline="Check before approving",
            text=f"It raises {len(new_alarms)} new false alarm(s) on legitimate commands the agent never "
            f"saw: {', '.join(new_alarms)}. Look at them below before approving.",
        )
    if extra_hits:
        return Verdict(
            kind="error",
            headline="Check before approving",
            text=f"It fires on {len(extra_hits)} everyday legitimate command(s) that aren't in the test "
            "data, so the quality checks couldn't see them. Look at them below: approving means these "
            "would raise alerts.",
        )
    failed = [c.name.replace("_", " ") for c in run.gate.checks if c.blocking and not c.passed]
    if failed:
        return Verdict(
            kind="warning",
            headline="Needs your judgement",
            text=f"The quality checks did not accept it ({', '.join(failed)}). Approving overrides them, "
            "so say why in the comment.",
        )
    return Verdict(kind="success", headline="Ready for your decision", text=_gain(heldout))


def _gain(heldout) -> str:
    if heldout is None or heldout.mutated_attacks == 0:
        return (
            "There are no disguised attacks the agent never saw for this technique, so the improvement "
            "can't be measured on unseen ones. No new false alarms."
        )
    before, after = heldout.evasion_resistance_before or 0.0, heldout.evasion_resistance_after or 0.0
    better = "more" if after > before else "no more"
    return (
        f"It catches {better} of the disguised attacks it never saw than the rule before, with no new "
        "false alarms on legitimate commands."
    )


def review_tab(runs_dir: Path) -> None:
    header(
        "review", "Proposals waiting for a decision, with the evidence. Nothing ships until you approve it."
    )
    # Shown first: after a decision the run may leave the current filter (e.g. "Waiting").
    if message := st.session_state.pop("review_message", None):
        (st.error if message.startswith("Could not") else st.success)(message)
    runs = list_runs(runs_dir)
    if not runs:
        st.info("No agent runs yet. Ask the agent from the Rules area, or run `detectforge harden`.")
        return

    latest = latest_prompt_versions(runs)
    runs = [r for r in runs if r.prompt_version in latest]  # older prompt versions: history, in the Lab
    counts = {k: sum(_state(r) == k for r in runs) for k in FILTERS if k != "all"}
    counts["all"] = len(runs)
    # Open on what's waiting; when nothing is, on the approved work (an empty page tells a visitor nothing).
    st.session_state.setdefault("review_show", "pending review" if counts["pending review"] else "approved")
    show = st.radio(
        "Show",
        list(FILTERS),
        format_func=lambda k: f"{FILTERS[k]} ({counts[k]})",
        horizontal=True,
        key="review_show",
        label_visibility="collapsed",
    )
    if show == "approved":
        _pack_download(runs_dir / "approved")
    runs = [r for r in runs if show == "all" or _state(r) == show]
    if not runs:
        st.info("Nothing is waiting for a decision." if show == "pending review" else "No runs here.")
        return

    outcomes = {r.trace_id: load_run(runs_dir, r.trace_id) for r in runs}
    groups: dict[str, list[RunSummary]] = {}
    for r in runs:  # newest first, so each group's first run is its newest attempt
        groups.setdefault(_rule_key(r, outcomes[r.trace_id]), []).append(r)
    firsts = [g[0].trace_id for g in groups.values()]
    group_of = {g[0].trace_id: g for g in groups.values()}
    if show != "pending review":  # decided work: measured improvements first, unmeasured (n/a) last
        newest = {i: group_of[i][0] for i in firsts}
        firsts.sort(
            key=lambda i: (
                not newest[i].heldout_mutations,
                -((newest[i].heldout_after or 0) - (newest[i].heldout_before or 0)),
            )
        )
    titles = {r.trace_id: _title_of(r, outcomes[r.trace_id]) for r in runs}
    inbox, detail = st.columns([1, 2.6], gap="large")
    find = inbox.text_input(
        "Find a rule",
        key="review_find",
        placeholder="Find a rule (schtasks, passwords, T1053…)",
        label_visibility="collapsed",
    )
    if words := find.lower().split():
        haystack = {
            i: f"{titles[i]} {group_of[i][0].technique} {_line(group_of[i][0])}".lower() for i in firsts
        }
        firsts = [i for i in firsts if all(w in haystack[i] for w in words)]
        if not firsts:
            inbox.info("No rule matches. Try a technique ID like T1053, or clear the search.")
            return
    if st.session_state.get("review_pick") not in firsts:
        st.session_state["review_pick"] = firsts[0]
    with inbox, st.container(key="inbox", height=620):
        chosen_group = st.radio(
            "Proposals",
            firsts,
            format_func=lambda i: md(titles[i]),
            captions=[_line(group_of[i][0], len(group_of[i])) for i in firsts],
            key="review_pick",
            label_visibility="collapsed",
        )
    with detail:
        attempts = group_of[chosen_group]
        chosen = chosen_group
        top = st.container()  # the title and status go above the attempt picker
        if len(attempts) > 1:
            chosen = st.selectbox(
                "Attempt",
                [a.trace_id for a in attempts],
                format_func=lambda i: _attempt_label(i, attempts),
                key=f"attempt_{chosen_group}",
                help="The agent tried this rule more than once; the newest attempt is shown first.",
            )
        outcome = outcomes[chosen]
        history = decisions(runs_dir, chosen)
        run_detail(outcome, titles[chosen], history, runs_dir, top=top)


@st.cache_data(show_spinner="Converting the approved rules…")
def _pack(files: tuple[tuple[str, float], ...], siem: str) -> bytes:
    return pack_zip([Path(name) for name, _ in files], siem)  # the mtimes are only the cache key


def _pack_download(approved_dir: Path) -> None:
    """The approved rules, for the SIEM the team runs: a download, or a pull request to its rules repo."""
    files = tuple((str(f), f.stat().st_mtime) for f in sorted(approved_dir.glob("*.yml")))
    if not files:
        return
    settings = get_settings()
    st.caption(
        "Export the approved rules for your SIEM. Every rule is imported turned off until a person "
        "turns it on."
    )
    with st.container(horizontal=True, vertical_alignment="bottom"):
        siem = st.selectbox(
            "Export for", list(SIEMS), format_func=lambda k: SIEMS[k][0], key="export_siem", width=240
        )
        st.download_button(
            "Download", _pack(files, siem), file_name=f"detectforge-approved-{siem}.zip",
            mime="application/zip", icon=":material/download:", key="export_pack",
        )  # fmt: skip
        token = settings.export_github_token
        connected = bool(settings.export_github_repo and token and token.get_secret_value().strip())
        if connected and st.button("Open a pull request", icon=":material/merge:", key="export_pr"):
            _pr_dialog(tuple(name for name, _ in files), siem)
    if not settings.export_github_repo:
        st.caption(
            "To send exports as a pull request to your detection-rules repository, an admin sets "
            "DETECTFORGE_EXPORT_GITHUB_REPO and DETECTFORGE_EXPORT_GITHUB_TOKEN."
        )
    if url := st.session_state.pop("export_pr_url", None):
        st.success(f"Pull request opened: {url}. It is merged in your repository, by a person.")


@st.dialog("Open a pull request")
def _pr_dialog(files: tuple[str, ...], siem: str) -> None:
    settings = get_settings()
    repo, base = settings.export_github_repo, settings.export_github_base
    st.markdown(
        f"{len(files)} approved rules, exported for **{md(SIEMS[siem][0])}**, go to a new branch of "
        f"**{md(repo)}** as a pull request into `{md(base)}`, under `{md(settings.export_github_folder)}/`. "
        "Nothing is merged: a person merges it in that repository."
    )
    keys = approver_keys()
    key = st.text_input("Reviewer key", type="password", key="export_pr_key", disabled=not keys)
    if not keys:
        st.caption("Opening pull requests needs a reviewer key, and none are set in this workspace.")
    if st.button("Open pull request", type="primary", disabled=not keys):
        try:
            who = authenticate(keys, key)
            token = settings.export_github_token
            body = (
                f"{len(files)} detection rules approved in DetectForge, exported for {SIEMS[siem][0]}. "
                f"Opened by {who}. Every rule is imported disabled; see README.md in the folder for how "
                "to import them. Merging is a separate decision in this repository."
            )
            url = open_pull_request(
                pack_files([Path(f) for f in files], siem),
                repo,
                token.get_secret_value() if token else "",
                base=base,
                folder=settings.export_github_folder,
                title=f"DetectForge: {len(files)} approved rules for {SIEMS[siem][0]}",
                body=body,
            )
        except (ReviewAuthError, ExportPRError) as e:
            st.error(f"No pull request opened: {e}.")
            return
        st.session_state["export_pr_url"] = url
        st.rerun()


def _rule_key(r: RunSummary, outcome: HardeningOutcome) -> str:
    """Attempts at the same rule: same path, technique and starting rule (writes: same technique)."""
    start = " ".join(outcome.run.original_rule_yaml.split()) if r.mode == "harden" else ""
    budget = outcome.provenance.budgets.get("model_calls") if outcome.provenance else None
    return f"{r.mode}|{r.technique}|{budget}|{start}"


def _title_of(r: RunSummary, outcome: HardeningOutcome) -> str:
    run = outcome.run
    return rule_title(run.final_rule_yaml or run.original_rule_yaml, f"New rule for {r.technique}")


def _attempt_label(trace_id: str, attempts: list[RunSummary]) -> str:
    i, r = next((n, a) for n, a in enumerate(attempts, 1) if a.trace_id == trace_id)
    state = {"approved": "approved", "rejected": "rejected"}.get(_state(r), "waiting")
    newest = " (newest)" if i == 1 else ""
    return f"Attempt {len(attempts) - i + 1} of {len(attempts)}{newest} · {state}"


def _state(r: RunSummary) -> str:
    return r.decision.decision if r.decision else "pending review"


def _line(r: RunSummary, attempts: int = 1) -> str:
    """The inbox row's second line: the attack in plain words and the state. Numbers live in the detail."""
    state = {"approved": "✓ approved", "rejected": "✗ rejected"}.get(_state(r), "● waiting")
    path = "new rule" if r.mode == "write" else "fix"
    return f"{path} · {state}"


def run_detail(
    outcome: HardeningOutcome, title: str, history: list[ReviewDecision], runs_dir: Path, top=None
) -> None:
    """Title and actions, the verdict and three numbers, the checks, then the decision. The rule, the
    agent's trace and the export sit behind icons."""
    decision = history[-1] if history else None
    run, heldout = outcome.run, outcome.heldout_evaluation
    state = decision.decision if decision else "pending review"
    with top if top is not None else st.container():
        with st.container(horizontal=True, gap="small", vertical_alignment="center"):
            st.markdown(f"### {md(title)}")
            st.space("stretch")
            if st.button("", icon=":material/difference:", key=f"diff_{run.trace_id}", type="tertiary",
                         help="What changed in the rule"):  # fmt: skip
                _rule_dialog(run)
            if st.button("", icon=":material/receipt_long:", key=f"trace_{run.trace_id}", type="tertiary",
                         help="How the agent worked (trace)"):  # fmt: skip
                _trace_dialog(outcome)
            if run.final_rule_yaml:
                export_button(run.final_rule_yaml, f"proposal-{run.trace_id[:8]}")
            if decision is None and st.button("", icon=":material/delete:", key=f"discard_{run.trace_id}",
                                              type="tertiary", help="Discard this proposal"):  # fmt: skip
                _discard_dialog(runs_dir, run.trace_id, title)
        colour = {"approved": "green", "rejected": "red"}.get(state, "orange")
        words = {"approved": "Approved", "rejected": "Rejected"}.get(state, "Waiting for a decision")
        path = "New rule" if run.mode == "write" else "Hardened community rule"
        st.markdown(
            f":{colour}-badge[{words}] :gray-badge[{path}] :blue-badge[{tx.technique(run.technique).name}]"
        )

    extra_hits = firing_lookalikes(run.final_rule_yaml, load_lookalikes(get_settings().data_dir))
    v = verdict(outcome, decision, extra_hits)
    getattr(st, v.kind)(f"**{v.headline}.** {v.text}")
    if extra_hits:
        st.caption("Fires on these everyday commands: " + " · ".join(f"`{md(x.cmd)}`" for x in extra_hits))

    blocking = [c for c in run.gate.checks if c.blocking]
    new_alarms = heldout.new_false_alarm_event_ids if heldout else []
    c1, c2, c3 = st.columns(3)
    c1.metric(
        "Unseen disguises caught",
        pct(heldout.evasion_resistance_after if heldout and heldout.mutated_attacks else None),
        delta=delta_pct(heldout.evasion_resistance_before, heldout.evasion_resistance_after)
        if heldout and heldout.mutated_attacks
        else None,
        help="Disguised attacks of kinds the agent never saw while working, measured afterwards. The arrow "
        f"is the change from the rule before. On the disguises it practised on: "
        f"{pct(run.tuning_evasion_resistance_before)} → {pct(run.tuning_evasion_resistance_after)}.",
    )
    c2.metric(
        "New false alarms",
        len(new_alarms) if heldout else "n/a",
        help="Legitimate look-alike commands the rule now fires on, among ones the agent never saw.",
    )
    c3.metric(
        "Quality checks passed",
        f"{sum(c.passed for c in blocking)} of {len(blocking)}",
        help="Automatic checks every proposal must pass: valid, deployable, not overfitted, no lost "
        "attacks, no new false alarms.",
    )
    if chart := variation_chart(heldout) if heldout else None:
        st.markdown("**Unseen disguises, by type**")
        st.vega_lite_chart(chart, width="stretch")
    with st.container():
        with st.container(horizontal=True, vertical_alignment="center"):
            st.markdown("**Quality checks**")
            with st.popover("", icon=":material/list:", help="Every check, with its detail"):
                table(
                    [
                        {
                            "check": c.name.replace("_", " "),
                            "result": "pass" if c.passed else ("FAIL" if c.blocking else "warning"),
                            "detail": c.detail,
                        }
                        for c in run.gate.checks
                    ]
                )
        st.html(check_chips(run.gate.checks))
    story(outcome)
    decision_form(runs_dir, outcome, history)


@st.dialog("What changed", width="large")
def _rule_dialog(run) -> None:
    if run.mode == "write":
        st.caption("Written by the agent; community rules for this technique were hidden from it.")
        if run.final_rule_yaml:
            st.code(run.final_rule_yaml, language="yaml")
        else:
            st.info("The agent produced no valid rule. Nothing to approve.")
    else:
        _hardening_diff(run)


@st.dialog("How the agent worked", width="large")
def _trace_dialog(outcome: HardeningOutcome) -> None:
    run = outcome.run
    st.markdown(
        f"{len(run.model_calls)} model calls · {len(run.tool_calls)} tool calls · "
        f"{run.prompt_tokens + run.completion_tokens:,} tokens · {run.duration_s:.0f}s"
    )
    table(
        [
            {
                "#": i,
                "model": c.model,
                "ok": "yes" if c.ok else f"NO: {c.error}",
                "seconds": round(c.latency_ms / 1000, 1),
                "tokens in/out": f"{c.prompt_tokens}/{c.completion_tokens}",
                "fallback": "yes" if c.used_fallback else "",
            }
            for i, c in enumerate(run.model_calls, start=1)
        ]
    )
    table(
        [
            {"#": i, "tool": c.tool, "ok": "yes" if c.ok else f"NO: {c.error}", "ms": c.latency_ms}
            for i, c in enumerate(run.tool_calls, start=1)
        ]
    )
    if outcome.trace_url:
        st.markdown(f"[Open the full trace in Langfuse]({outcome.trace_url})")
    if not run.transcript:
        st.caption("This run was saved before conversations were recorded.")
    else:
        with st.expander("The agent's conversation"):
            conversation_view(run.transcript)
    st.caption(
        f"Run `{run.trace_id}` · model `{run.model}` · prompt `{run.prompt_version}` · result `{run.status}`"
        + (f" · why it needed review: {md('; '.join(run.reasons))}" if run.reasons else "")
    )
    if p := outcome.provenance:
        commit = (p.git_commit or "unknown") + (" + uncommitted changes" if p.git_dirty else "")
        st.caption(f"Setup `{p.setup_key}` · code `{p.code_sha}` (commit {commit}) · {p.event_count} events")


def _hardening_diff(run) -> None:
    st.markdown("**What changed**")
    diff = "\n".join(
        difflib.unified_diff(
            run.original_rule_yaml.splitlines(),
            run.final_rule_yaml.splitlines(),
            "original (community rule)",
            f"proposed ({run.final_source.replace('_', ' ')})",
            lineterm="",
        )
    )
    if diff:
        st.code(diff, language="diff")
    else:
        st.info("No change: the proposal is the original rule.")
    left, right = st.columns(2)
    left.markdown("**Original rule**")
    left.code(run.original_rule_yaml, language="yaml")
    right.markdown("**Proposed rule**")
    right.code(run.final_rule_yaml, language="yaml")


MAX_SHOWN = 3000


def conversation_view(transcript: list[dict]) -> None:
    """Every step the agent took. Model text is shown as plain text: it's untrusted output."""
    step = 0
    for message in transcript:
        role, content = message.get("role"), message.get("content") or ""
        if role == "system":
            st.markdown("**Instructions given to the agent**")
            st.text(_shorten(content))
        elif role == "user":
            st.markdown("**Task**" if step == 0 else "**Reminder from the loop**")
            st.code(_shorten(content), language=None)
        elif role == "assistant":
            step += 1
            st.markdown(f"**Step {step}: the agent**")
            if content.strip():
                st.text(_shorten(content))
            for call in message.get("tool_calls") or []:
                name, arguments = call["function"]["name"], call["function"]["arguments"]
                st.markdown(f"calls `{name}`")
                rule = _rule_argument(arguments)
                st.code(_shorten(rule or arguments), language="yaml" if rule else "json")
        elif role == "tool":
            st.markdown("result:")
            st.code(_shorten(_pretty(content)), language="json")


def _rule_argument(arguments: str) -> str | None:
    try:
        value = json.loads(arguments).get("rule_yaml")
    except (json.JSONDecodeError, AttributeError):
        return None
    return value if isinstance(value, str) else None


def _pretty(content: str) -> str:
    try:
        return json.dumps(json.loads(content), indent=1, ensure_ascii=False)
    except json.JSONDecodeError:
        return content


def _shorten(text: str) -> str:
    return (
        text
        if len(text) <= MAX_SHOWN
        else text[:MAX_SHOWN] + f"\n… ({len(text) - MAX_SHOWN} more characters)"
    )


@st.dialog("Discard this proposal?")
def _discard_dialog(runs_dir: Path, trace_id: str, title: str) -> None:
    st.markdown(
        f"**{md(title)}** leaves the review queue. Nothing is deleted: the run moves to the "
        "`discarded` folder, where an admin can restore it."
    )
    keys = approver_keys()
    key = st.text_input("Reviewer key", type="password", key=f"discard_key_{trace_id}", disabled=not keys)
    if st.button("Discard", type="primary", disabled=not keys):
        try:
            who = authenticate(keys, key)
            discard_run(runs_dir, trace_id, who)
        except (ReviewAuthError, ValueError) as e:
            st.error(f"Not discarded: {e}.")
            return
        st.session_state["review_message"] = "Discarded; it is no longer in the queue."
        st.session_state.pop("review_pick", None)
        st.rerun()


def decision_form(runs_dir: Path, outcome: HardeningOutcome, history: list[ReviewDecision]) -> None:
    trace_id = outcome.run.trace_id
    st.markdown("**Your decision**" if not history else "**Decision history**")
    for d in history:
        st.caption(
            f"{d.decided_at.astimezone():%b %d %H:%M} — **{d.decision}** by {md(d.reviewer)}"
            + (f": {md(d.comment)}" if d.comment else "")
        )
    if outcome.run.status != "passed":
        st.caption("The quality checks did not accept this rule; approving it overrides them, so say why.")

    try:
        keys = approver_keys()
        off = None if keys else "no approvers are set up yet (Settings → Approvers)"
    except ValueError as e:
        keys, off = {}, f"the reviewer keys are misconfigured: {e}"
    if off:
        st.caption(f"Approving and rejecting are off here: {off}.")
    with st.container(border=True):
        k, c = st.columns([1, 2])
        reviewer_key = k.text_input(
            "Reviewer key", key="reviewer_key", type="password", disabled=bool(off),
            help="Your personal approver key, issued by your admin (see Settings → Team & access). The "
            "decision is recorded under the name the key belongs to, so nobody can approve as someone else.",
        )  # fmt: skip
        comment = c.text_input(
            "Comment", key=f"comment_{trace_id}", disabled=bool(off), placeholder="Why approve or reject"
        )
        b1, b2, _ = st.columns([1, 1, 4])
        for column, label, decision, kind in [
            (b1, "Approve", "approved", "primary"),
            (b2, "Reject", "rejected", "secondary"),
        ]:
            column.button(
                label,
                type=kind,
                key=f"{decision}_{trace_id}",
                disabled=bool(off),
                width="stretch",
                on_click=_decide,
                args=(runs_dir, trace_id, decision, reviewer_key, keys, comment, len(history)),
            )


def record_reviewer(record, keys: dict[str, str], reviewer_key: str) -> str:
    """Who decided, for the confirmation message (never the key itself)."""
    return md(keys.get(reviewer_key, "you"))


def _decide(
    runs_dir: Path,
    trace_id: str,
    decision: str,
    reviewer_key: str,
    keys: dict[str, str],
    comment: str,
    seen: int | None = None,
) -> None:
    try:
        # seen: the history this page showed; a double click or stale tab is refused, not applied twice
        record = decide(runs_dir, trace_id, decision, reviewer_key, keys, comment, seen)
    except ReviewAuthError as e:
        st.session_state["review_message"] = f"Could not save: {e}."
        return
    except ValidationError:
        st.session_state["review_message"] = "Could not save: the comment is too long."
        return
    finally:
        st.session_state["reviewer_key"] = ""  # never keep a key in the session after use
    where = " It's saved with the approved rules, ready to deploy." if decision == "approved" else ""
    nxt = " The next proposal is open." if st.session_state.get("review_show") == "pending review" else ""
    st.session_state["review_message"] = (
        f"Rule {record.status} by {record_reviewer(record, keys, reviewer_key)}.{where}{nxt}"
    )
