"""Rules: pick a rule from the table, test it against disguised attacks, then harden it.

Three steps on one page, shown as a progress bar: a step opens only once the one before it is done
(picking a rule opens the test; the test opens hardening). Every number comes from the same library
functions as the CLI (validate_rule, run, compare), computed live when a rule is tested.
"""

from pathlib import Path

import streamlit as st
import yaml

from detectforge.config import get_settings
from detectforge.harness import run
from detectforge.harness.compare import compare, evasion_resistance
from detectforge.reference.index import ReferenceIndex, ReferenceRule, techniques_from_tags
from detectforge.review import list_runs, load_run
from detectforge.rules.validate import validate_rule
from detectforge.schemas import Event, Scorecard
from detectforge.ui import techniques as tx
from detectforge.ui import workspace
from detectforge.ui.agent_panel import agent_panel
from detectforge.ui.components import export_button, md, pct, table, yaml_button
from detectforge.ui.navigation import go, header, open_rule
from detectforge.ui.testbench import grid

STEPS = {"pick": "Pick a rule", "test": "Test it", "harden": "Harden it"}
ORDER = list(STEPS)
ALL = "(all)"
LEVEL_COLOUR = {"critical": "red", "high": "red", "medium": "orange", "low": "blue", "informational": "gray"}
PAGE_SIZES = [10, 25, 50]


def rules_page(events: list[Event], all_events: list[Event], index: ReferenceIndex | str) -> None:
    header(
        "rules",
        "Pick a rule, replay it against disguised attacks and legitimate look-alike commands, then harden "
        "it with the agent or by hand.",
    )
    step = st.session_state.setdefault("rules_step", "pick")
    reached = max(ORDER.index(step), ORDER.index(st.session_state.get("rules_reached", "pick")))
    if st.session_state.get("before_yaml") is None:
        reached = 0
    st.session_state["rules_reached"] = ORDER[reached]
    stepper(step, reached)
    if step == "pick" or not st.session_state.get("before_yaml"):
        pick_step(index)
    elif step == "test":
        test_step(events)
    else:
        harden_step(events, all_events, index if isinstance(index, ReferenceIndex) else None)


def stepper(step: str, reached: int) -> None:
    """A progress bar that walks: done steps turn green with a check, the line between steps fills as
    you go, the current step is highlighted, and a step not reached yet is greyed out and can't be
    opened. "All rules" goes back to the list without losing the rule or its hardening."""
    now = ORDER.index(step)
    with st.container(key="stepper", horizontal=True, gap="small", vertical_alignment="center"):
        if step != "pick":
            st.button("All rules", icon=":material/arrow_back:", type="tertiary", key="back_to_list",
                      on_click=st.session_state.update, kwargs={"rules_step": "pick"})  # fmt: skip
        for i, (key, title) in enumerate(STEPS.items()):
            if i:
                state = "on" if i <= reached and i <= now else ("now" if i <= reached else "")
                st.html(f"<div class='sl {state}'></div>", width="stretch")
            done = i < reached and i != now
            with st.container(key=f"done_{key}") if done else st.container():
                st.button(
                    f"✓ {title}" if done else f"{i + 1}  {title}",
                    key=f"step_{key}",
                    type="primary" if key == step else "secondary",
                    disabled=i > reached,
                    on_click=st.session_state.update,
                    kwargs={"rules_step": key},
                )


# ---- 1 pick ----------------------------------------------------------------------------------


def _matches(rule: ReferenceRule, technique: str, words: list[str]) -> bool:
    if technique != ALL and not any(t == technique or t.startswith(technique + ".") for t in rule.techniques):
        return False
    text = f"{rule.title} {rule.description} {rule.detection_text}".lower()
    return all(w in text for w in words)


def pick_step(index: ReferenceIndex | str) -> None:
    if st.session_state.get("before_yaml") and (reached := st.session_state.get("rules_reached")) != "pick":
        label = st.session_state.get("rule_label", "your rule")
        st.button(f"Continue with {label}", icon=":material/arrow_forward:", type="secondary",
                  key="resume_rule", on_click=st.session_state.update, kwargs={"rules_step": reached})  # fmt: skip
    top = st.container(horizontal=True, gap="small", vertical_alignment="bottom")
    if isinstance(index, str):
        with top:
            st.space("stretch")
            import_button()
        st.info(index)
        return
    with top:
        options = [ALL, *tx.TECHNIQUES]
        technique = st.selectbox(
            "Technique", options, key="find_technique", width=420,
            format_func=lambda t: "All techniques" if t == ALL else tx.label(t),
        )  # fmt: skip
        query = st.text_input("Keywords", key="find_query", placeholder="e.g. schtasks create", width=260)
        exclude = st.toggle(
            "Hide this technique's rules",
            key="find_exclude",
            disabled=technique == ALL,
            help="Shows what the agent sees when it writes a new rule: other techniques' rules only.",
        )
        st.space("stretch")
        import_button()
    words = query.lower().split()
    if exclude and technique != ALL:
        rules = [r for r in index.rules if not _matches(r, technique, []) and _matches(r, ALL, words)]
    else:
        rules = [r for r in index.rules if _matches(r, technique, words)]
    rules.sort(key=lambda r: (not r.usable, r.techniques[0] if r.techniques else "~", r.title))
    if technique != ALL and not exclude and not any(r.usable for r in rules):
        st.warning(
            "No usable community rule for this technique: check it in **Threats** to have one written."
        )
    rules_table(rules, index)


def rules_table(rules: list[ReferenceRule], index: ReferenceIndex) -> None:
    if not rules:
        st.caption("No rule matches.")
        return
    size = st.session_state.get("rules_page_size", PAGE_SIZES[0])
    pages = max(1, -(-len(rules) // size))
    page = min(st.session_state.get("rules_page", 1), pages)
    recorded = recorded_results()
    head = st.columns([1.3, 4.2, 0.9, 0.7, 1.1], vertical_alignment="center")
    for col, name in zip(head, ["Technique", "Rule", "Level", "Usable", ""], strict=True):
        col.markdown(f"<span style='color:#6B635B;font-size:.8rem'>{name}</span>", unsafe_allow_html=True)
    for r in rules[(page - 1) * size : page * size]:
        with st.container(key=f"row_{r.id}"):
            c = st.columns([1.3, 4.2, 0.9, 0.7, 1.1], vertical_alignment="center")
            c[0].caption(", ".join(r.techniques[:2]) or "-")
            c[1].button(
                md(r.title), key=f"pick_{r.id}", type="tertiary", help="Test this rule",
                on_click=open_rule, args=(r.rule_yaml, f"SigmaHQ: {r.title}", r.techniques),
            )  # fmt: skip
            level = r.level if r.level in LEVEL_COLOUR else "medium"
            c[2].markdown(f":{LEVEL_COLOUR[level]}-badge[{level}]")
            c[3].markdown("✓" if r.usable else "")
            with c[4].container(horizontal=True, gap="small"):
                st.button(
                    "", icon=":material/play_arrow:", key=f"go_{r.id}", type="tertiary", help="Test it",
                    on_click=open_rule, args=(r.rule_yaml, f"SigmaHQ: {r.title}", r.techniques),
                )  # fmt: skip
                if st.button("", icon=":material/info:", key=f"info_{r.id}", type="tertiary", help="Details"):
                    details_dialog(r)
                has = r.id in recorded
                if st.button(
                    "", icon=":material/insights:", key=f"res_{r.id}", type="tertiary", disabled=not has,
                    help="Recorded results" if has else "No results recorded yet: test the rule first",
                ):  # fmt: skip
                    results_dialog(r.id, r.title)
    with st.container(horizontal=True, gap="small", vertical_alignment="center"):
        st.caption(f"{len(rules)} rules · page {page} of {pages}")
        st.button("", icon=":material/chevron_left:", key="rules_prev", disabled=page <= 1, type="tertiary",
                  on_click=st.session_state.update, kwargs={"rules_page": page - 1})  # fmt: skip
        st.button("", icon=":material/chevron_right:", key="rules_next", disabled=page >= pages, type="tertiary",
                  on_click=st.session_state.update, kwargs={"rules_page": page + 1})  # fmt: skip
        st.selectbox("Rows", PAGE_SIZES, key="rules_page_size", label_visibility="collapsed", width=90)


@st.dialog("Rule details", width="large")
def details_dialog(rule: ReferenceRule) -> None:
    level = rule.level if rule.level in LEVEL_COLOUR else "medium"
    st.markdown(
        f"**{md(rule.title)}**  \n:{LEVEL_COLOUR[level]}-badge[{level}] :gray-badge[{md(rule.status)}] "
        + " ".join(f":blue-badge[{md(t)}]" for t in rule.techniques)
    )
    st.markdown(md(rule.description))
    if rule.falsepositives:
        st.caption("Known false positives: " + md("; ".join(rule.falsepositives)))
    if not rule.usable:
        st.warning("Can't fire on process-creation logs: it needs " + md(", ".join(rule.unmapped_fields)))
    st.code(rule.rule_yaml, language="yaml")
    st.caption(f"SigmaHQ · {md(rule.path)}")


def import_button() -> None:
    """One icon for bringing a rule in: upload Sigma files, or try a built-in sample."""
    with st.popover(
        "Import", icon=":material/upload_file:", help="Import your own Sigma rules or try a sample"
    ):
        how = st.segmented_control("Import", ["Upload", "Sample rule"], default="Upload", key="import_how",
                                   label_visibility="collapsed")  # fmt: skip
        if how == "Sample rule":
            fixtures = sorted((get_settings().data_dir / "fixtures" / "rules").glob("*.yml"))
            path = st.selectbox("Sample", fixtures, format_func=lambda p: p.stem.replace("_", " "))
            if path:
                text = Path(path).read_text(encoding="utf-8")
                tags = (yaml.safe_load(text) or {}).get("tags", [])
                st.button("Use fixture", type="primary", on_click=open_rule,
                          args=(text, f"sample: {path.name}", techniques_from_tags(tags)))  # fmt: skip
            return
        uploads = st.file_uploader(
            "Sigma rule files", type=["yml", "yaml"], accept_multiple_files=True,
            help="Export your SIEM's rules as Sigma (most vendors and sigma-cli can). SPL/KQL aren't read.",
        )  # fmt: skip
        for i, upload in enumerate(uploads or []):
            text = upload.getvalue().decode("utf-8", errors="replace")
            check = validate_rule(text)
            try:
                tags = (yaml.safe_load(text) or {}).get("tags", []) or []
            except yaml.YAMLError:
                tags = []
            st.button(
                f"Test {md(upload.name)}" if check.valid else f"{md(upload.name)}: not valid",
                key=f"import_{i}_{upload.name}", disabled=not check.valid,
                help=None if check.valid else md("; ".join(check.errors)[:300]),
                on_click=open_rule, args=(text, f"imported: {upload.name}", techniques_from_tags(tags)),
            )  # fmt: skip


# ---- recorded results ---------------------------------------------------------------------------


def _rule_id(rule_yaml: str) -> str | None:
    try:
        return str((yaml.safe_load(rule_yaml) or {}).get("id") or "") or None
    except yaml.YAMLError:
        return None


def recorded_results() -> dict[str, list[dict]]:
    """Results recorded per rule id: our evaluation's, plus every test run in this session."""
    out: dict[str, list[dict]] = {}
    for rid, items in st.session_state.get("rule_results", {}).items():
        out.setdefault(rid, []).extend(items)
    for rid, item in _evaluation_results().items():
        out.setdefault(rid, []).insert(0, item)
    return out


@st.cache_data(show_spinner=False)
def _evaluation_results() -> dict[str, dict]:
    from detectforge.ui.coverage_page import coverage_rows

    eval_dir = get_settings().data_dir / "eval"
    try:
        rows = coverage_rows(
            eval_dir / "selection.yml", eval_dir / "results" / "arm1_community.json", workspace.runs_dir(), {}
        )
    except (OSError, ValueError):
        return {}
    out = {}
    for r in rows:
        if r.community is None:
            continue
        fix = next((c for c in (r.hardened, r.written) if c), None)
        out[r.rule_id] = {
            "when": "Evaluation",
            "what": "as published",
            "caught": pct(r.community),
            "beaten by": ", ".join(r.evaded_by) or "nothing",
            "fix": f"{fix.decision}: {pct(fix.heldout_before)} → {pct(fix.heldout_after)} unseen"
            if fix
            else "-",
        }
    return out


def _record(rule_yaml: str, what: str, card: Scorecard) -> None:
    rid = _rule_id(rule_yaml)
    if not rid or not card.valid:
        return
    evaded = [t for t, b in card.per_transform.items() if t != "none" and b.misses]
    item = {
        "when": "This session",
        "what": what,
        "caught": pct(evasion_resistance(card)),
        "beaten by": ", ".join(evaded) or "nothing",
        "fix": f"{card.false_alarms} false alarm(s)",
    }
    store = st.session_state.setdefault("rule_results", {}).setdefault(rid, [])
    if item not in store:
        store.append(item)


@st.dialog("Recorded results", width="large")
def results_dialog(rule_id: str, title: str) -> None:
    st.markdown(f"**{md(title)}**")
    items = recorded_results().get(rule_id)
    if not items:
        st.info("No results recorded yet. Test the rule to record its first result.")
        return
    table(items)
    st.caption("Caught = share of disguised versions the rule still detects.")


# ---- 2 test ----------------------------------------------------------------------------------


def test_step(events: list[Event]) -> None:
    rule_yaml = st.session_state["before_yaml"]
    events = _own_attacks(rule_yaml, events)
    if not any(e.label == "attack" for e in events):
        st.info(
            "No attacks for this rule's technique in the test data yet, so there is nothing to replay. "
            "Pick a rule for one of the tested techniques, or check the technique in Threats."
        )
        st.button("Pick another rule", on_click=st.session_state.update, kwargs={"rules_step": "pick"})
        return
    card = run(rule_yaml, events)
    _record(rule_yaml, "tested", card)
    bar = st.container(horizontal=True, gap="small", vertical_alignment="center")
    with bar:
        st.markdown(f"**{md(st.session_state.get('rule_label', 'Rule'))}**")
        st.space("stretch")
        yaml_button(rule_yaml, "rule")
        export_button(rule_yaml, "rule")
        can_harden = bool(card.valid and card.misses)
        st.button("Harden it", key="harden_top", type="primary", disabled=not can_harden, on_click=_to_harden)
    validation_view(rule_yaml)
    scorecard_view(card, events, rule_yaml)
    if card.valid and card.misses:
        st.button("Harden it →", type="primary", width="stretch", on_click=_to_harden)


def _own_attacks(rule_yaml: str, events: list[Event]) -> list[Event]:
    """Only the rule's own technique's attacks (and every legitimate command): a rule for credential
    dumping must not be scored on PowerShell attacks."""
    try:
        tags = (yaml.safe_load(rule_yaml) or {}).get("tags", []) or []
    except yaml.YAMLError:
        tags = []
    techs = techniques_from_tags(tags)
    return [
        e
        for e in events
        if e.label == "benign" or any(e.technique == t or e.technique.startswith(t + ".") for t in techs)
    ]


def _to_harden() -> None:
    st.session_state.update(rules_step="harden", rules_reached="harden")


def summary_line(card: Scorecard) -> str:
    """The test result in one sentence, before any table."""
    attacks = card.hits + card.misses
    if not attacks:
        return "No attacks in the test data for this rule, so nothing to measure yet."
    evaded = [t for t, b in card.per_transform.items() if t != "none" and b.misses]
    parts = [f"**Catches {card.hits} of {attacks} attacks and disguised versions.**"]
    parts.append(f"Beaten by {', '.join(evaded)}." if evaded else "No disguise slips past.")
    if card.false_alarms:
        parts.append(f"{card.false_alarms} false alarm(s) on legitimate commands.")
    return " ".join(parts)


def scorecard_view(card: Scorecard, events: list[Event], rule_yaml: str = "") -> None:
    if not card.valid:
        st.error(f"Rule could not be evaluated: {md(card.error)}")
        return
    attacks = card.hits + card.misses
    clean = not card.misses and not card.false_alarms
    (st.success if clean else st.warning)(summary_line(card))
    benign = sum(b.benign for b in card.per_transform.values())
    c1, c2, c3 = st.columns(3)
    c1.metric(
        "Attacks caught", f"{card.hits} of {attacks}", help="The attacks and all their disguised versions."
    )
    c2.metric(
        "Disguised versions caught",
        pct(evasion_resistance(card)),
        help="The share of disguised versions (not the originals) the rule still catches.",
    )
    c3.metric(
        "False alarms", f"{card.false_alarms} of {benign}", help="Legitimate look-alike commands it fires on."
    )
    matched = set(card.matched_event_ids)
    problems = [e for e in events if (e.event_id in matched) == (e.label == "benign")]
    missed = sum(e.label == "attack" for e in problems)
    left, right = st.columns([1, 2.4], gap="large")
    with left:
        table(
            [
                {"disguise": "original" if t == "none" else t, "caught": f"{b.hits} of {b.attacks}"}
                for t, b in card.per_transform.items()
                if b.attacks
            ],
        )
    with right:
        st.markdown(
            f"**What slipped past: {missed} missed, {len(problems) - missed} false alarm(s)**",
            help="Highlighted: the text the rule looks for. A disguise slips past when it breaks exactly that "
            "text (an inserted character, a swapped flag, a shortened name).",
        )
        if problems:
            st.html(grid(problems, {"this rule": (rule_yaml, matched)}))
        else:
            st.success("Nothing missed and no false alarms.")


def validation_view(rule_yaml: str) -> None:
    result = validate_rule(rule_yaml)
    for error in result.errors:
        st.error(md(error))
    for warning in result.warnings:
        st.warning(md(warning))


# ---- 3 harden ---------------------------------------------------------------------------------


def _existing_proposals(rule_yaml: str) -> None:
    """Say so when the agent already worked on this exact rule, instead of spending calls again."""
    runs_dir = workspace.runs_dir()
    target = " ".join(rule_yaml.split())
    found = [
        s
        for s in list_runs(runs_dir)
        if s.mode == "harden"
        and " ".join(load_run(runs_dir, s.trace_id).run.original_rule_yaml.split()) == target
    ]
    if not found:
        return
    approved = sum(s.decision is not None and s.decision.decision == "approved" for s in found)
    waiting = sum(s.decision is None for s in found)
    with st.container(horizontal=True, gap="small", vertical_alignment="center"):
        st.info(f"Already hardened {len(found)} time(s): {approved} approved, {waiting} waiting for review.")
        st.button("Open Review", key="existing_review", on_click=go, args=("review",))


def harden_step(events: list[Event], all_events: list[Event], index: ReferenceIndex | None) -> None:
    before = st.session_state["before_yaml"]
    with st.container(horizontal=True, gap="small", vertical_alignment="center"):
        st.markdown(f"**{md(st.session_state.get('rule_label', 'Rule'))}**")
        st.space("stretch")
        export_button(st.session_state.get("after_editor") or before, "candidate")
    _existing_proposals(before)
    with st.container(border=True):
        agent_panel(before, all_events, index)
    manual = st.session_state.get("manual_edit", False)
    if not manual:
        st.button("Edit it yourself instead", icon=":material/edit:", type="tertiary",
                  on_click=st.session_state.update, kwargs={"manual_edit": True})  # fmt: skip
        return
    st.subheader("Edit it yourself", anchor="edit-it-yourself")
    left, right = st.columns(2)
    left.caption("Before (as-is)")
    left.code(before, language="yaml")
    right.caption("After (your candidate)")
    after = right.text_area("after", key="after_editor", height=420, label_visibility="collapsed")
    with right.container(horizontal=True, gap="small"):
        st.button(
            "Reset to before", type="tertiary", on_click=lambda: st.session_state.update(after_editor=before)
        )
        if st.button("Test candidate", type="primary", key="test_candidate"):
            _test_candidate(before, after, events)
    validation_view(after)


def _test_candidate(before: str, after: str, events: list[Event]) -> None:
    """Score the candidate and record it with the rule's results, without a page of tables here."""
    report = compare(before, after, events)
    if not report.valid:
        st.error(md(report.after.error or report.before.error))
        return
    _record(before, "your candidate", report.after)
    delta = report.evasion_resistance_delta
    st.toast(
        f"Candidate tested: {pct(report.evasion_resistance_after)} of disguises caught"
        + (f" ({delta:+.0%})" if delta is not None else "")
        + f", {report.false_alarms_after} false alarm(s). Saved to the rule's results."
    )
