"""Which saved runs the UI shows: this machine's runs, or the committed snapshot.

Agent runs live in data/runs/, which is not in git (it grows with every run). A deployed copy of the
app (Streamlit Community Cloud) therefore has none, and would show empty review queues and "n/a"
results. data/snapshot/runs/ is a committed copy of the evaluation's runs and decisions (refreshed
with scripts/snapshot_runs.py); the UI reads it only when this machine has no runs of its own, and
says so on every page. New agent runs are always saved to data/runs/, never into the snapshot.

A hosted copy where people run the agent and decide (e.g. for grading) sets
DETECTFORGE_UI_START_FROM_SNAPSHOT=true: with no runs of its own, it first copies the snapshot into
data/runs/, so new runs and decisions are added to the evaluation's instead of replacing them in view.
"""

import shutil
from pathlib import Path

from detectforge.config import get_settings


def _has_runs(path: Path) -> bool:
    return path.is_dir() and any(path.glob("*.json"))


def snapshot_dir() -> Path:
    return get_settings().data_dir / "snapshot" / "runs"


def runs_dir() -> Path:
    settings = get_settings()
    own = settings.runs_dir
    if settings.ui_start_from_snapshot and not _has_runs(own) and _has_runs(snapshot_dir()):
        shutil.copytree(snapshot_dir(), own, dirs_exist_ok=True)  # the snapshot itself stays untouched
    if _has_runs(own) or not _has_runs(snapshot_dir()):
        return own
    return snapshot_dir()


def using_snapshot() -> bool:
    return runs_dir() == snapshot_dir()


def snapshot_date() -> str:
    stamp = snapshot_dir().parent / "SNAPSHOT.txt"
    try:
        return stamp.read_text(encoding="utf-8").strip().splitlines()[0]
    except (OSError, IndexError):
        return "an earlier date"
