"""Reports: a summary to send, built for its reader (a manager, or an engineer) from chosen sections.

Every number comes from the same functions as the Posture page and the Lab, so the report never says
something the app doesn't. Rule titles are SigmaHQ or model text, escaped like everywhere else.
"""

import re
from collections import defaultdict
from datetime import UTC, datetime
from pathlib import Path

import streamlit as st
from fpdf import FPDF
from fpdf.fonts import FontFace

from detectforge.ui.components import md, pct
from detectforge.ui.coverage_page import CoverageRow, coverage_rows
from detectforge.ui.navigation import header
from detectforge.ui.results import headline
from detectforge.ui.techniques import goal, technique

AUDIENCES = {
    "manager": "Manager or auditor: one page, plain words, what it means for risk",
    "engineer": "Detection engineer: per technique and per rule, with evidence",
}
SECTIONS = {
    "summary": "Summary and key numbers",
    "goals": "Coverage by attacker goal",
    "weakest": "Where to act first",
    "changes": "Approved and waiting changes",
    "rules": "Every rule",
    "method": "Method and limits",
}
DEFAULTS = {"manager": ["summary", "goals", "weakest", "changes"], "engineer": list(SECTIONS)}


def _status(r: CoverageRow) -> str:
    if r.community is None:
        return "not measured"
    if r.community >= 1:
        return "fully covered"
    return "evadable" if r.community >= 0.5 else "mostly evadable"


def build_report(
    rows: list[CoverageRow], data_dir: Path, runs_dir: Path, audience: str, sections: list[str]
) -> str:
    h = headline(data_dir, runs_dir)
    scored = [r for r in rows if r.community is not None]
    evaded = [r for r in scored if r.evaded_by]
    approved = [c for r in rows for c in (r.hardened, r.written) if c and c.decision == "approved"]
    waiting = [c for r in rows for c in (r.hardened, r.written) if c and c.decision == "pending review"]
    out = [
        "# Detection coverage report",
        "",
        f"Generated {datetime.now(UTC):%Y-%m-%d %H:%M} UTC by DetectForge · for: {AUDIENCES[audience].split(':')[0]}",
        "",
    ]
    if "summary" in sections:
        out += [
            "## Summary",
            "",
            f"- **{len(evaded)} of {len(scored)}** measured detection rules let at least one disguised version "
            "of the attack through, as published.",
            f"- On the test techniques, community rules as published caught **{pct(h.community_unseen)}** "
            "of the disguised attacks.",
            f"- Where the agent hardened a rule, unseen disguises caught went from **{pct(h.hardened.before)} "
            f"to {pct(h.hardened.after)}**, with {h.hardened.new_false_alarm_runs} new false alarms.",
            f"- **{len(approved)}** rules have an agent-improved version a person approved, ready to deploy; "
            f"**{len(waiting)}** have one waiting for a decision. Nothing is deployed without a person's approval.",
            "",
        ]
    if "goals" in sections:
        by_goal: dict[str, list[CoverageRow]] = defaultdict(list)
        for r in rows:
            by_goal[goal(r.technique).label].append(r)
        out += ["## Coverage by attacker goal", "", "| Attacker goal | Rules | Fully covered | Evadable | Not measured |",
                "|---|---|---|---|---|"]  # fmt: skip
        for label, rs in sorted(by_goal.items()):
            counts = defaultdict(int)
            for r in rs:
                counts[_status(r)] += 1
            out.append(
                f"| {label} | {len(rs)} | {counts['fully covered']} | "
                f"{counts['evadable'] + counts['mostly evadable']} | {counts['not measured']} |"
            )
        out.append("")
    if "weakest" in sections:
        weak = sorted(evaded, key=lambda r: r.community or 0)[:5]
        out += ["## Where to act first", ""]
        for r in weak:
            t = technique(r.technique)
            fix = "approved fix ready" if any(c and c.decision == "approved" for c in (r.hardened, r.written)) \
                else "no approved fix yet"  # fmt: skip
            out.append(
                f"- **{t.name}** ({r.technique}): the rule catches {pct(r.community)} of disguised attacks; "
                f"evaded by {', '.join(r.evaded_by)}; {fix}."
            )
        out.append("")
    if "changes" in sections:
        out += ["## Changes", "", f"- Approved: {len(approved)} · waiting: {len(waiting)}", ""]
    if "rules" in sections:
        out += ["## Every rule", "", "| Technique | Rule | As published | Evaded by | Agent version (unseen) | Decision |",
                "|---|---|---|---|---|---|"]  # fmt: skip
        for r in sorted(rows, key=lambda r: (r.technique, r.title)):
            cell = r.hardened or r.written
            agent = (
                f"{pct(cell.heldout_before)} → {pct(cell.heldout_after)}"
                if cell and cell.heldout_mutations
                else "—"
            )
            cells = [r.technique, md(r.title), pct(r.community), ", ".join(r.evaded_by) or "none", agent,
                     cell.decision if cell else "—"]  # fmt: skip
            out.append("| " + " | ".join(c.replace("|", "\\|") for c in cells) + " |")
        out.append("")
    if "method" in sections:
        out += [
            "## How it was measured",
            "",
            "Each rule is replayed against attack commands from Atomic Red Team and versions of them disguised "
            "with five published evasion tricks (inserted characters, swapped flags, shortened names, "
            "reordering, re-encoding), plus legitimate commands that look similar. The agent improves rules "
            "using only some trick types; it is judged on the others, which it never sees.",
            "",
            "Limits: Windows process-creation rules only; generated disguised attacks, not a real breach; not "
            "run in a local Elastic SIEM, not a production one; no rule is evasion-proof.",
            "",
        ]
    return "\n".join(out)


_PLAIN = {
    "→": "->",
    "·": "-",
    "—": "-",
    "\u2013": "-",
    "✓": "v",
    "✗": "x",
    "…": "...",
    "\u2019": "'",
    "“": '"',
    "”": '"',
}


def _latin(text: str) -> str:
    """The PDF's built-in fonts are Latin-1: swap the few symbols the report uses, drop the rest."""
    for a, b in _PLAIN.items():
        text = text.replace(a, b)
    return text.encode("latin-1", "replace").decode("latin-1")


def report_pdf(report: str) -> bytes:
    """The Markdown report as a PDF: headings, bullets, paragraphs and tables, in the app's colours."""
    pdf = FPDF(format="A4")
    pdf.set_display_mode("fullwidth")
    pdf.set_margins(18, 16, 18)
    pdf.set_auto_page_break(True, 16)
    pdf.add_page()
    lines = report.splitlines()
    i = 0
    while i < len(lines):
        line = _latin(lines[i])
        if line.startswith("|"):
            rows = []
            while i < len(lines) and lines[i].startswith("|"):
                parts = re.split(r"(?<!\\)\|", _latin(lines[i]))[1:-1]  # a cell's own "|" is escaped
                cells = [c.strip().replace("\\|", "|") for c in parts]
                if not all(set(c) <= {"-", ":"} for c in cells):
                    rows.append([c.replace("**", "") for c in cells])
                i += 1
            pdf.set_font("Helvetica", size=8)
            with pdf.table(headings_style=FontFace(emphasis="BOLD", fill_color=(244, 239, 231)),
                           line_height=4.5, padding=1.2) as table:  # fmt: skip
                for row in rows:
                    table.row(row)
            pdf.ln(3)
            continue
        if line.startswith("# "):
            pdf.set_font("Helvetica", "B", 18)
            pdf.set_text_color(194, 85, 31)
            pdf.multi_cell(0, 9, line[2:], new_x="LMARGIN", new_y="NEXT")
            pdf.set_text_color(0, 0, 0)
        elif line.startswith("## "):
            pdf.ln(2)
            pdf.set_font("Helvetica", "B", 13)
            pdf.multi_cell(0, 7, line[3:], new_x="LMARGIN", new_y="NEXT")
        elif line.startswith("- "):
            pdf.set_font("Helvetica", size=10)
            pdf.multi_cell(
                0, 5.2, "-  " + line[2:], markdown=True, padding=(0, 0, 0, 4), new_x="LMARGIN", new_y="NEXT"
            )
        elif line.strip():
            pdf.set_font("Helvetica", size=10)
            pdf.multi_cell(0, 5.2, line, markdown=True, new_x="LMARGIN", new_y="NEXT")
        else:
            pdf.ln(2)
        i += 1
    return bytes(pdf.output())


@st.dialog("Report", width="large")
def _view(report: str) -> None:
    with st.container(key="report_paper"):
        st.markdown(report)


def reports_page(data_dir: Path, runs_dir: Path, rule_texts: dict[str, str]) -> None:
    header("reports", "Build a report for its reader, choose what goes in, preview it, and download it.")
    eval_dir = data_dir / "eval"
    rows = coverage_rows(
        eval_dir / "selection.yml", eval_dir / "results" / "arm1_community.json", runs_dir, rule_texts
    )
    if not rows:
        st.info("No evaluated rules yet, so there is nothing to report.")
        return
    left, right = st.columns([1, 2.2], gap="large")
    with left:
        choice = st.segmented_control(
            "Who is it for?",
            list(AUDIENCES),
            format_func=lambda a: a.capitalize(),
            default="manager",
            key="report_audience",
            help=" · ".join(AUDIENCES.values()),
        )
        audience = choice or "manager"
        if st.session_state.get("report_for") != audience:  # a new reader: their default sections
            for key in SECTIONS:
                st.session_state[f"section_{key}"] = key in DEFAULTS[audience]
            st.session_state["report_for"] = audience
        st.markdown("**What goes in**")
        sections = [key for key, title in SECTIONS.items() if st.checkbox(title, key=f"section_{key}")]
    report = build_report(rows, data_dir, runs_dir, audience, sections)
    with right:
        with st.container(horizontal=True, vertical_alignment="center"):
            st.markdown("**Preview**")
            st.space("stretch")
            if st.button("View", icon=":material/visibility:", help="Open the full report"):
                _view(report)
            st.download_button(
                "PDF", report_pdf(report), file_name=f"detectforge-report-{audience}.pdf", type="primary",
                icon=":material/picture_as_pdf:", mime="application/pdf",
            )  # fmt: skip
            st.download_button(
                "", report, file_name=f"detectforge-report-{audience}.md", type="tertiary",
                icon=":material/download:", help="Download as Markdown",
            )  # fmt: skip
        with st.container(border=True, height=600, key="report_paper"):
            st.markdown(report)
