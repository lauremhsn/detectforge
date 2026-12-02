"""Coverage (home): "are we covered, and can we prove it?" for every evaluated rule, on one screen.

For a SOC lead or manager: how well each community rule holds up as-is (Arm 1), what evades it, what
the agent's hardening and writing achieved on held-out mutations, and what a reviewer approved, plus a
report to share. Everything is read from committed results and saved runs; nothing here calls the
model or recomputes a score.
"""

import re
from datetime import UTC, datetime
from pathlib import Path

import streamlit as st
import yaml
from pydantic import BaseModel, ValidationError

from detectforge.eval.arms import ArmResult
from detectforge.review import list_runs, load_run
from detectforge.ui import techniques as tx
from detectforge.ui.components import md, pct, table
from detectforge.ui.navigation import go, go_button, header, open_rule
from detectforge.ui.results import beyond_dataset

_TACTIC = re.compile(r"^attack\.([a-z][a-z_-]+)$")  # attack.persistence, not attack.t1053 / attack.g0016


class RunCell(BaseModel):
    status: str
    heldout_before: float | None
    heldout_after: float | None
    heldout_mutations: int = 0  # 0: no held-out mutation types for this rule, so held-out is n/a
    decision: str


class CoverageRow(BaseModel):
    rule_id: str
    title: str
    technique: str
    tactics: list[str] = []
    split: str
    community: float | None
    evaded_by: list[str]
    hardened: RunCell | None
    written: RunCell | None


def _in_use(cells: list[RunCell]) -> RunCell:
    """The run that stands for a rule on the posture view (cells are newest first).

    The approved version is what a team would deploy, so it wins. Without one, the newest proposal
    still waiting for a reviewer. Only if every proposal was rejected, the newest rejected one, which
    the card then labels as rejected (the community rule stays in use).
    """
    for wanted in ("approved", "pending review"):
        if found := next((c for c in cells if c.decision == wanted), None):
            return found
    return cells[0]


def _normalized(text: str) -> str:
    return text.replace("\r\n", "\n").strip()


def tactics_of(rule_yaml: str | None) -> list[str]:
    try:
        tags = (yaml.safe_load(rule_yaml or "") or {}).get("tags") or []
    except yaml.YAMLError:
        return []
    return sorted({m.group(1).replace("_", "-") for t in tags if (m := _TACTIC.match(str(t)))})


def coverage_rows(
    selection_path: Path, arm1_path: Path, runs_dir: Path, rule_texts: dict[str, str]
) -> list[CoverageRow]:
    """One row per selected rule. rule_texts maps rule id -> community YAML (to find its hardening runs)."""
    selection = yaml.safe_load(selection_path.read_text(encoding="utf-8")) if selection_path.exists() else {}
    arm1 = {}
    if arm1_path.exists():
        try:
            arm1 = {r.rule_id: r for r in ArmResult.model_validate_json(arm1_path.read_text("utf-8")).rules}
        except ValidationError:
            arm1 = {}

    # Every run of each rule, then the one that represents it today (see _in_use): the approved version
    # if there is one, never simply the newest run, which may be a rejected attempt.
    hardened_runs: dict[str, list[RunCell]] = {}  # by normalized original rule text
    written_runs: dict[str, list[RunCell]] = {}  # by technique
    for summary in list_runs(runs_dir):  # newest first
        cell = RunCell(
            status=summary.status,
            heldout_before=summary.heldout_before,
            heldout_after=summary.heldout_after,
            heldout_mutations=summary.heldout_mutations,
            decision=summary.decision.decision if summary.decision else "pending review",
        )
        if summary.mode == "write":
            written_runs.setdefault(summary.technique, []).append(cell)
        else:
            original = _normalized(load_run(runs_dir, summary.trace_id).run.original_rule_yaml)
            hardened_runs.setdefault(original, []).append(cell)
    hardened = {k: _in_use(v) for k, v in hardened_runs.items()}
    written = {k: _in_use(v) for k, v in written_runs.items()}

    rows = []
    for rule in (selection or {}).get("rules", []):
        result = arm1.get(rule["id"])
        text = rule_texts.get(rule["id"])
        rows.append(
            CoverageRow(
                rule_id=rule["id"],
                title=rule["title"],
                technique=rule["technique"],
                tactics=tactics_of(text),
                split=rule.get("split", ""),
                community=result.evasion_resistance if result else None,
                evaded_by=result.evaded_by if result else [],
                hardened=hardened.get(_normalized(text)) if text else None,
                written=written.get(rule["technique"]),
            )
        )
    return rows


def badge(score: float | None) -> str:
    if score is None:
        return "⬜ not measured"
    if score >= 1:
        return f"🟩 {pct(score)}"
    return f"🟧 {pct(score)}" if score >= 0.5 else f"🟥 {pct(score)}"


def _heldout_text(cell: RunCell) -> str:
    """Before → after on held-out mutations; n/a when the rule has none (not 0%, not 100%)."""
    if cell.heldout_mutations == 0:
        return "n/a (no held-out mutations)"
    after = "not evaluable" if cell.heldout_after is None else pct(cell.heldout_after)
    return f"{pct(cell.heldout_before)} → {after}"


def _run_text(cell: RunCell | None) -> str:
    if cell is None:
        return "—"
    result = "passed gate" if cell.status == "passed" else "needs review"
    return f"{_heldout_text(cell)} · {result} · {cell.decision}"


def scored_hardened(rows: list[CoverageRow]) -> list[RunCell]:
    """Hardening runs that have a held-out score: the rule has held-out mutations."""
    return [r.hardened for r in rows if r.hardened and r.hardened.heldout_mutations > 0]


def best_hardened(rows: list[CoverageRow]) -> RunCell | None:
    return max(scored_hardened(rows), key=lambda c: c.heldout_after or 0.0, default=None)


class HeldoutMean(BaseModel):
    """Mean held-out resistance before → after hardening, over rules with held-out mutations only.

    Same rule as the batch output (agent/batch.heldout_summary): a rule with no held-out mutation is
    n/a and left out; a hardened rule that can't be evaluated counts as 0, never dropped.
    """

    hardened: int
    with_heldout: int
    before: float | None
    after: float | None


def heldout_mean(rows: list[CoverageRow]) -> HeldoutMean:
    cells = scored_hardened(rows)

    def mean(values: list[float | None]) -> float | None:
        return sum(v or 0.0 for v in values) / len(values) if values else None

    return HeldoutMean(
        hardened=sum(1 for r in rows if r.hardened),
        with_heldout=len(cells),
        before=mean([c.heldout_before for c in cells]),
        after=mean([c.heldout_after for c in cells]),
    )


def coverage_page(data_dir: Path, runs_dir: Path, rule_texts: dict[str, str], pending: int) -> None:
    header(
        "coverage",
        "Where each detection rule stands against disguised attacks, and what the agent and your "
        "reviewers changed.",
    )
    eval_dir = data_dir / "eval"
    rows = coverage_rows(
        eval_dir / "selection.yml", eval_dir / "results" / "arm1_community.json", runs_dir, rule_texts
    )
    if not rows:
        _actions(pending)
        st.info(
            "No evaluated rules yet. Build the rule set with `detectforge dataset select`, then score the "
            "community rules with `detectforge eval community`."
        )
        return

    by_technique: dict[str, list[CoverageRow]] = {}
    for r in rows:
        by_technique.setdefault(r.technique, []).append(r)
    summary = posture_summary(rows)

    # What the platform achieved comes first; the open gaps follow further down, in full.
    st.html(posture_hero(summary) + trust_strip(beyond_dataset(data_dir) is not None))
    _actions(pending)

    st.markdown("### Coverage by attacker goal")
    st.html(goal_map(by_technique))

    st.markdown("### How hardening changed coverage")
    published = {t: _worst_or_none(rs) for t, rs in by_technique.items()}
    today = {t: effective(rs) for t, rs in by_technique.items()}
    st.html(coverage_bars(published, today))
    st.caption(
        "Techniques by how many disguised attacks their rules catch. The study's before/after comparison, on disguises the agent never saw, is in the Lab."
    )

    st.markdown("### Open gaps")
    st.caption("Where disguised attacks still get past, ranked by risk. Start at the top.")
    _priority_queue(rows, rule_texts, top=3)
    untested = sorted(tx.technique(t).name for t, rs in by_technique.items() if effective(rs) is None)
    if untested:
        st.caption(f"No disguised versions to test yet: {', '.join(untested)}.")

    st.markdown("### All rules")
    _rules_table(rows, rule_texts)


class PostureSummary(BaseModel):
    """The headline numbers, as published versus today (approved fixes counted at what they catch)."""

    techniques: int
    full_before: int
    full_today: int
    rules_scored: int
    slip_before: int
    slip_today: int
    caught_before: float | None
    caught_today: float | None
    approved: int


def posture_summary(rows: list[CoverageRow]) -> PostureSummary:
    by_technique: dict[str, list[CoverageRow]] = {}
    for r in rows:
        by_technique.setdefault(r.technique, []).append(r)
    scored = [r for r in rows if r.community is not None]
    today = {id(r): effective([r]) or 0.0 for r in scored}
    # The catch rate is over the rules that needed work: rules already at 100% can't move, and
    # averaging them in would hide what hardening changed.
    weak = [r for r in scored if (r.community or 0) < 1]

    def full(score: float | None) -> bool:
        return score is not None and score >= 1

    def mean(values: list[float]) -> float | None:
        return sum(values) / len(values) if values else None

    return PostureSummary(
        techniques=len(by_technique),
        full_before=sum(full(_worst_or_none(rs)) for rs in by_technique.values()),
        full_today=sum(full(effective(rs)) for rs in by_technique.values()),
        rules_scored=len(scored),
        slip_before=sum(1 for r in scored if (r.community or 0) < 1),
        slip_today=sum(1 for r in scored if today[id(r)] < 1),
        caught_before=mean([r.community or 0.0 for r in weak]),
        caught_today=mean([today[id(r)] for r in weak]),
        approved=sum(
            1 for r in rows for c in (r.hardened, r.written) if c is not None and c.decision == "approved"
        ),
    )


def posture_hero(s: PostureSummary) -> str:
    """The results band at the top of Posture. Only our own numbers go into the HTML."""

    def change(now: int | float, was: int | float, good_when_up: bool, unit: str = "") -> str:
        if now == was:
            return "<span class='flat'>unchanged</span>"
        up = now > was
        arrow = "▲" if up else "▼"
        cls = "good" if up == good_when_up else "bad"
        return f"<span class='{cls}'>{arrow} {abs(now - was):g}{unit}</span>"

    def tile(label: str, value: str, note: str) -> str:
        return f"<div class='pt'><div class='k'>{label}</div><div class='v'>{value}</div><div class='n'>{note}</div></div>"

    before = round((s.caught_before or 0) * 100)
    after = round((s.caught_today or 0) * 100)
    fixed = s.slip_before - s.slip_today
    tiles = [
        tile(
            "On the rules that needed work",
            f"{before}% → {after}%",
            f"of disguised attacks caught · {change(after, before, True, ' pts')}",
        ),
        tile(
            "Techniques fully covered",
            f"{s.full_today} <small>of {s.techniques}</small>",
            f"{change(s.full_today, s.full_before, True)} from {s.full_before} as published",
        ),
        tile("Fixes approved", str(s.approved), "each one signed by a reviewer"),
        tile("Deployed without approval", "0", "the agent can only propose"),
    ]
    return (
        "<style>.ph{display:grid;grid-template-columns:minmax(0,1.05fr) minmax(0,2fr);gap:1rem;"
        "margin:.2rem 0 .2rem}.ph-m{background:#1F2A33;color:#F4F1EC;border-radius:.9rem;padding:1.3rem "
        "1.4rem;display:flex;flex-direction:column;justify-content:center}.ph-m .k{font-size:.78rem;"
        "letter-spacing:.06em;text-transform:uppercase;color:#AFC3D1}.ph-m .v{font-size:3.1rem;font-weight:"
        "800;line-height:1.05;margin:.35rem 0}.ph-m .n{font-size:.9rem;color:#D7DEE3}.ph-m .good{color:"
        "#7FD1A0;font-weight:700}.ph-g{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:1rem}"
        ".pt{background:#FBFAF7;border:1px solid #E4DED4;border-radius:.9rem;padding:1rem 1.15rem}.pt .k{"
        "font-size:.78rem;letter-spacing:.05em;text-transform:uppercase;color:#6B635B}.pt .v{font-size:"
        "1.9rem;font-weight:800;color:#2A2622;margin:.2rem 0}.pt .v small{font-size:1rem;font-weight:600;"
        "color:#8A8178}.pt .n{font-size:.85rem;color:#6B635B}.good{color:#2F7D4F;font-weight:700}.bad{"
        "color:#B42318;font-weight:700}.flat{color:#8A8178}@media(max-width:800px){.ph{grid-template-"
        "columns:1fr}}</style>"
        "<div class='ph'><div class='ph-m'><div class='k'>Weak rules fixed</div>"
        f"<div class='v'>{fixed} <span style='font-size:1.4rem;font-weight:600;color:#AFC3D1'>of "
        f"{s.slip_before}</span></div><div class='n'>Rules attackers could slip past: "
        f"<b>{s.slip_before}</b> as published, <span class='good'>{s.slip_today} today</span>, with the "
        f"fixes your reviewers approved.</div></div><div class='ph-g'>{''.join(tiles)}</div></div>"
    )


LEVEL_WEIGHT = {"critical": 4, "high": 3, "medium": 2, "low": 1, "informational": 0.5}


def _level(rule_yaml: str | None) -> str:
    try:
        return str((yaml.safe_load(rule_yaml or "") or {}).get("level") or "medium")
    except yaml.YAMLError:
        return "medium"


def effective(rows: list[CoverageRow]) -> float | None:
    """A technique's coverage today: its weakest rule, counting an approved fix's unseen score."""
    scores = []
    for r in rows:
        if r.community is None:
            continue
        fixed = next(
            (c for c in (r.hardened, r.written) if c and c.decision == "approved" and c.heldout_mutations),
            None,
        )
        scores.append(max(r.community, fixed.heldout_after or 0.0) if fixed else r.community)
    return min(scores) if scores else None


def _tile_color(score: float | None) -> str:
    if score is None:
        return "#8A8178"
    if score >= 1:
        return "#2F7D4F"
    return "#B45309" if score >= 0.5 else "#B42318"


def _worst_or_none(rows: list[CoverageRow]) -> float | None:
    """A technique's coverage as published: its weakest measured community rule."""
    return min((r.community for r in rows if r.community is not None), default=None)


TIERS = [
    ("full", "every disguise caught", "#2F7D4F"),
    ("some", "some slip past", "#B45309"),
    ("most", "most slip past", "#B42318"),
    ("none", "not tested yet", "#8A8178"),
]


def tier(score: float | None) -> str:
    if score is None:
        return "none"
    if score >= 1:
        return "full"
    return "some" if score >= 0.5 else "most"


def coverage_bars(published: dict[str, float | None], today: dict[str, float | None]) -> str:
    """Two stacked bars (as published, today with approved fixes) counting techniques per tier.

    Built only from our own counts and labels, so no untrusted text reaches the HTML.
    """

    def bar(label: str, scores: dict[str, float | None]) -> str:
        total = len(scores) or 1
        parts = []
        for key, name, colour in TIERS:
            n = sum(1 for s in scores.values() if tier(s) == key)
            if n:
                parts.append(f"<div title='{n} {name}' style='flex:{n} 0 0;background:{colour}'>{n}</div>")
        return (
            f"<div class='cb-l'>{label}</div><div class='cb-b' aria-label='{label}: "
            + ", ".join(
                f"{sum(1 for s in scores.values() if tier(s) == k)} of {total} {n}" for k, n, _ in TIERS
            )
            + f"'>{''.join(parts)}</div>"
        )

    legend = " ".join(f"<span><i style='background:{colour}'></i>{name}</span>" for _, name, colour in TIERS)
    return (
        "<style>.cb{display:grid;grid-template-columns:auto 1fr;gap:.45rem .9rem;align-items:center;"
        "max-width:900px}.cb-l{font-size:.85rem;color:#6B635B}.cb-b{display:flex;height:30px;"
        "border-radius:.45rem;overflow:hidden}.cb-b div{display:flex;align-items:center;justify-content:"
        "center;color:#fff;font-weight:600;font-size:.85rem}.cb-k{display:flex;flex-wrap:wrap;gap:1rem;"
        "font-size:.8rem;color:#6B635B;margin-top:.5rem}.cb-k i{display:inline-block;width:.7rem;height:"
        ".7rem;border-radius:.15rem;margin-right:.35rem;vertical-align:-1px}</style>"
        f"<div class='cb'>{bar('As published', published)}{bar('Today, with approved fixes', today)}</div>"
        f"<div class='cb-k'>{legend}</div>"
    )


def trust_strip(real_logs: bool) -> str:
    """Why these numbers can be trusted, in three short marks (all fixed text, no data)."""
    marks = [
        "Measured by replaying real attacks, not judged by the AI",
        "Nothing is deployed without a person's approval",
    ]
    if real_logs:
        marks.append("Checked on real Windows logs in a VM")
    chips = "".join(f"<span>✓ {m}</span>" for m in marks)
    return (
        "<style>.ts{display:flex;flex-wrap:wrap;gap:.5rem;margin-top:.7rem}.ts span{background:#E9F2EC;"
        "color:#1F5B38;border-radius:999px;padding:.2rem .7rem;font-size:.8rem}</style>"
        f"<div class='ts'>{chips}</div>"
    )


def goal_map(by_technique: dict[str, list[CoverageRow]]) -> str:
    """Tiles per attacker goal. Built only from our own technique names and numbers (no rule text)."""
    groups: dict[str, list[str]] = {}
    for tid in by_technique:
        groups.setdefault(tx.goal(tid).label, []).append(tid)
    parts = [
        "<style>.gm{display:flex;flex-direction:column;gap:.55rem}.gr{display:flex;gap:.5rem;align-items:"
        "stretch;flex-wrap:wrap}.gl{flex:0 0 190px;color:#2A2622;font-weight:600;font-size:.9rem;padding-top"
        ":.45rem}.tl{flex:0 1 170px;border-radius:.55rem;padding:.45rem .6rem;color:#fff;font-size:.8rem;"
        "line-height:1.25}.tl b{display:block;font-size:.95rem}.tl small{opacity:.8}</style><div class='gm'>"
    ]
    for label, tids in sorted(groups.items()):
        tiles = []
        for tid in sorted(tids, key=lambda t: effective(by_technique[t]) or 2):
            score = effective(by_technique[tid])
            shown = "not tested" if score is None else f"{score:.0%} caught"
            tiles.append(
                f"<div class='tl' title='{tid}' style='background:{_tile_color(score)}'><b>{shown}</b>"
                f"{tx.technique(tid).name}</div>"
            )
        parts.append(f"<div class='gr'><div class='gl'>{label}</div>{''.join(tiles)}</div>")
    return "".join(parts) + "</div>"


def _priority_queue(rows: list[CoverageRow], rule_texts: dict[str, str], top: int = 5) -> None:
    ranked = []
    for r in rows:
        if r.community is None or r.community >= 1:
            continue
        level = _level(rule_texts.get(r.rule_id))
        fix = next((c for c in (r.hardened, r.written) if c and c.decision == "approved"), None)
        waiting = any(c and c.decision == "pending review" for c in (r.hardened, r.written))
        today = effective([r]) or 0.0  # with an approved fix counted at what it really catches
        if today >= 1:
            continue
        risk = (1 - today) * LEVEL_WEIGHT.get(level, 2)
        ranked.append((risk, r, level, fix, waiting))
    if not ranked:
        st.success("Every measured rule catches every disguise we have. Nothing to do.")
        return
    for _risk, r, level, fix, waiting in sorted(ranked, key=lambda x: -x[0])[:top]:
        with st.container(border=True):
            left, right = st.columns([5, 1], vertical_alignment="center")
            colour = "red" if level in ("critical", "high") else "orange"
            left.markdown(
                f":{colour}-badge[{level}] **{tx.technique(r.technique).name}**",
                help=f"{r.technique} · rule: {md(r.title)} · beaten by {', '.join(r.evaded_by)}",
            )
            approved = fix is not None
            slips = _slips(effective([r]) or 0.0)
            if fix and fix.heldout_mutations and (fix.heldout_after or 0) <= (fix.heldout_before or 0):
                why = "The approved fix didn't help: harden it again or write a new rule."
            elif fix:
                why = "An approved fix exists: deploy it."
            elif waiting:
                why = "A fix is waiting for a reviewer."
            else:
                why = "No fix yet: test it and let the agent harden it."
            left.caption(f"{slips} {why}")
            if waiting and not approved:
                right.button("Review it →", key=f"pq_review_{r.rule_id}", on_click=go, args=("review",))
            elif r.rule_id in rule_texts:
                right.button(
                    "Open rule →",
                    key=f"pq_{r.rule_id}",
                    on_click=open_rule,
                    args=(rule_texts[r.rule_id], f"SigmaHQ: {r.title}", [r.technique]),
                )


def _slips(caught: float) -> str:
    """How often a disguised attack gets past, in words a non-specialist reads at a glance."""
    missed = 1 - caught
    if missed >= 0.99:
        return "Disguised attacks get past it every time."
    if missed >= 0.6:
        return "Most disguised attacks get past it."
    if missed >= 0.4:
        return "About half of the disguised attacks get past it."
    if missed >= 0.25:
        return "About 1 in 3 disguised attacks gets past it."
    return "A few disguised attacks get past it."


def _rules_table(rows: list[CoverageRow], rule_texts: dict[str, str]) -> None:
    st.caption(
        "Agent columns show disguise types the agent never saw: before → after, the quality checks' "
        "verdict, and the reviewer's decision."
    )
    c1, c2 = st.columns([2, 1])
    split = c1.radio("Rules", ["all", "dev", "test"], horizontal=True, key="overview_split")
    only_evaded = c2.toggle("Only rules evaded as published", key="overview_evaded")
    shown = sorted(
        [r for r in rows if (split == "all" or r.split == split) and (not only_evaded or r.evaded_by)],
        key=lambda r: (r.community if r.community is not None else 2, r.technique),
    )
    table(
        [
            {
                "technique": r.technique,
                "rule": r.title,
                "split": r.split,
                "as published": badge(r.community),
                "evaded by": ", ".join(r.evaded_by) or ("none" if r.community is not None else "—"),
                "hardened (unseen)": _run_text(r.hardened),
                "written (unseen)": _run_text(r.written),
            }
            for r in shown
        ]
    )
    openable = [r for r in shown if r.rule_id in rule_texts]
    if openable:
        c1, c2 = st.columns([3, 1], vertical_alignment="bottom")
        pick = c1.selectbox(
            "Open a rule to test or harden it", openable, format_func=lambda r: f"{r.technique} · {r.title}"
        )
        c2.button(
            "Open in Rules →",
            on_click=open_rule,
            args=(rule_texts[pick.rule_id], f"SigmaHQ: {pick.title}", [pick.technique]),
        )
    st.download_button(
        "Download coverage report (Markdown)",
        coverage_report(rows),
        file_name="detectforge-coverage-report.md",
        help="A shareable summary: per-rule evasion resistance, agent results and review decisions.",
    )


def _actions(pending: int) -> None:
    """The three jobs people come here for, one click each."""
    c1, c2, c3, _ = st.columns([1.2, 1, 1.8, 1.5], vertical_alignment="center")
    with c1:
        go_button("request", "Check a new threat →", primary=True)
    with c2:
        go_button("rules", "Test a rule →")
    with c3:
        go_button("review", f"Open the review queue ({pending} waiting) →")


def coverage_report(rows: list[CoverageRow]) -> str:
    """Markdown report for sharing (e.g. with management or an auditor). Rule titles are SigmaHQ text."""
    scored = [r for r in rows if r.community is not None]
    evaded = [r for r in scored if r.evaded_by]
    mean = heldout_mean(rows)
    lines = [
        "# DetectForge coverage report",
        "",
        f"Generated {datetime.now(UTC):%Y-%m-%d %H:%M} UTC.",
        "",
        "Evasion resistance = share of behavior-preserving disguised attacks (insertion, substitution, "
        "omission, reordering, recoding) that a rule still detects. Agent results are measured on held-out "
        "disguise types the agent never saw. Every change was proposed by the agent and decided by a human.",
        "",
        f"- Rules evaluated: {len(scored)} of {len(rows)}, "
        f"covering {len({r.technique for r in rows})} techniques",
        f"- Evaded by at least one disguise as published: {len(evaded)}",
        f"- Hardened by the agent: {sum(1 for r in rows if r.hardened)}",
        f"- Held-out evasion resistance, mean over the {mean.with_heldout} hardened rules with held-out "
        f"mutations: {pct(mean.before)} → {pct(mean.after)} (rules without held-out mutations are n/a)",
        "",
        "| Technique | Rule | As published | Evaded by | Hardened (held-out) | Written (held-out) |",
        "|---|---|---|---|---|---|",
    ]
    for r in sorted(rows, key=lambda r: (r.technique, r.title)):
        cells = [
            r.technique,
            md(r.title),
            pct(r.community),
            ", ".join(r.evaded_by) or "none",
            _run_text(r.hardened),
            _run_text(r.written),
        ]
        lines.append("| " + " | ".join(c.replace("|", "\\|") for c in cells) + " |")
    return "\n".join(lines) + "\n"


def _worst(rows: list[CoverageRow]) -> float:
    """Sort key: weakest technique first, techniques with no measurement last."""
    return min((r.community for r in rows if r.community is not None), default=2.0)


BEFORE = "Before hardening"
AFTER = "After hardening"


def resistance_chart(by_technique: dict[str, list[CoverageRow]]) -> dict | None:
    """Grouped bars per technique: held-out evasion resistance before vs after hardening.

    Both bars are the same rule (the technique's best hardening run) on the same held-out events, so
    the gap is the hardening's effect and nothing else. Techniques with no hardening run that has
    held-out mutations aren't shown (n/a). A Vega-Lite spec with its data inline; technique ids are
    validated ATT&CK ids, so nothing untrusted reaches the chart.
    """
    values = []
    for technique, rs in by_technique.items():
        if (best := best_hardened(rs)) is None:
            continue
        name = tx.technique(technique).name  # our own plain-language name, not rule text
        values.append({"technique": name, "series": BEFORE, "resistance": best.heldout_before or 0.0})
        values.append({"technique": name, "series": AFTER, "resistance": best.heldout_after or 0.0})
    if not values:
        return None
    names = {tx.technique(t).name: t for t in by_technique}
    gain = {v["technique"]: 0.0 for v in values}
    for v in values:  # after minus before, per technique: the biggest improvement first
        gain[v["technique"]] += v["resistance"] if v["series"] == AFTER else -v["resistance"]
    order = sorted(gain, key=lambda n: (-gain[n], _worst(by_technique[names[n]])))
    return {
        "data": {"values": values},
        "height": {"step": 13},
        "mark": {"type": "bar", "cornerRadiusEnd": 3},
        "encoding": {
            "y": {
                "field": "technique",
                "type": "nominal",
                "sort": order,
                "title": None,
                "axis": {"labelLimit": 320},
            },
            "yOffset": {"field": "series", "sort": [BEFORE, AFTER]},
            "x": {
                "field": "resistance",
                "type": "quantitative",
                "title": "Share of new disguises caught",
                "scale": {"domain": [0, 1]},
                "axis": {"format": "%"},
            },
            "color": {
                "field": "series",
                "type": "nominal",
                "title": None,
                "scale": {"domain": [BEFORE, AFTER], "range": ["#E0A458", "#3D5A73"]},
                "legend": {"orient": "top"},
            },
            "tooltip": [
                {"field": "technique"},
                {"field": "series", "title": "measured"},
                {"field": "resistance", "format": ".0%"},
            ],
        },
    }
