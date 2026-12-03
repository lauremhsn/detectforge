"""Workspace settings an admin changes from the Settings page, saved next to the data (not in git).

The server's environment (.env / secrets) gives the defaults; this file holds what an admin changed in
the app: approvers added or removed, agent runs on or off, the model, budgets and the quality-check
thresholds. Editing needs the admin key (DETECTFORGE_UI_ADMIN_KEY); without one the page is read-only,
so a public copy of the app can't be reconfigured by its visitors.

Approver keys added here are stored only as SHA-256 hashes: the key is shown once, to the admin.
"""

import hashlib
import json
import secrets
from datetime import UTC, datetime
from pathlib import Path

from pydantic import BaseModel, Field

from detectforge.config import get_settings
from detectforge.review import parse_reviewer_keys

HASHED = "sha256:"


class Editable(BaseModel):
    """The settings an admin may change from the page, with the same limits as the server config."""

    ui_allow_agent_runs: bool
    model: str = Field(min_length=1, max_length=200)
    fallback_model: str | None = Field(default=None, max_length=200)
    daily_request_limit: int = Field(ge=1, le=10_000)
    max_iterations: int = Field(ge=1, le=20)
    max_model_calls: int = Field(ge=1, le=50)
    write_max_model_calls: int = Field(ge=1, le=50)
    max_tokens_per_rule: int = Field(ge=1_000, le=5_000_000)
    gate_min_evasion_resistance: float = Field(ge=0, le=1)
    gate_max_false_alarms: int = Field(ge=0, le=100)


def path() -> Path:
    return get_settings().data_dir / "workspace.json"


def load() -> dict:
    try:
        return json.loads(path().read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}


def _save(data: dict) -> None:
    path().parent.mkdir(parents=True, exist_ok=True)
    path().write_text(json.dumps(data, indent=2), encoding="utf-8")


def hash_key(key: str) -> str:
    return HASHED + hashlib.sha256(key.strip().encode()).hexdigest()


def approver_keys() -> dict[str, str]:
    """{key or sha256:hash: name}: the server's approvers (minus removed ones) plus the ones added here."""
    data = load()
    removed = set(data.get("removed_approvers", []))
    keys = {k: n for k, n in parse_reviewer_keys(get_settings().reviewer_keys).items() if n not in removed}
    keys.update({a["key_hash"]: a["name"] for a in data.get("approvers", [])})
    return keys


def approvers() -> list[tuple[str, str]]:
    """(name, where it comes from) for every active approver."""
    data = load()
    added = {a["name"] for a in data.get("approvers", [])}
    names = sorted(set(approver_keys().values()))
    return [(n, "added here" if n in added else "server config") for n in names]


def add_approver(name: str) -> str:
    """Create an approver; returns their key, which is not stored (only its hash)."""
    name = name.strip()
    if not name or len(name) > 80 or ":" in name or "," in name:
        raise ValueError("a name of 1 to 80 characters, without ':' or ','")
    if name in set(approver_keys().values()):
        raise ValueError(f"{name} is already an approver")
    key = secrets.token_urlsafe(18)
    data = load()
    data.setdefault("approvers", []).append(
        {"name": name, "key_hash": hash_key(key), "added": datetime.now(UTC).isoformat()}
    )
    data["removed_approvers"] = [n for n in data.get("removed_approvers", []) if n != name]
    _save(data)
    return key


def remove_approver(name: str) -> None:
    data = load()
    data["approvers"] = [a for a in data.get("approvers", []) if a["name"] != name]
    if name in parse_reviewer_keys(get_settings().reviewer_keys).values():
        data.setdefault("removed_approvers", []).append(name)
    _save(data)


def admin_keys() -> dict[str, str]:
    key = get_settings().ui_admin_key
    return {key.get_secret_value().strip(): "admin"} if key and key.get_secret_value().strip() else {}


def current() -> Editable:
    s = get_settings()
    return Editable.model_validate({name: getattr(s, name) for name in Editable.model_fields})


def save_settings(values: Editable) -> None:
    data = load()
    data["settings"] = values.model_dump()
    _save(data)
    apply()


def apply() -> None:
    """Put the saved overrides on the running settings (UI process only; the CLI reads .env)."""
    saved = load().get("settings")
    if not saved:
        return
    try:
        values = Editable.model_validate({**current().model_dump(), **saved})
    except ValueError:
        return  # a hand-edited file that doesn't validate is ignored, never half-applied
    settings = get_settings()
    for name, value in values.model_dump().items():
        object.__setattr__(settings, name, value)
