"""Open a pull request with the export pack in a team's detection-rules repository on GitHub.

The end-to-end path: a reviewer approves rules in DetectForge, exports them for their SIEM, and the
files land as a pull request in the repository the team deploys from (detection-as-code). Merging it
is still a person's decision, in that repository's own review process; DetectForge never pushes to
the base branch.

Configured by an admin (secrets): DETECTFORGE_EXPORT_GITHUB_REPO ("owner/name") and
DETECTFORGE_EXPORT_GITHUB_TOKEN, a fine-grained token for that one repository with Contents and Pull
requests read/write only. Errors name the step and the HTTP status, never the token or the response.
"""

import json
import re
import urllib.error
import urllib.request
from collections.abc import Callable
from datetime import UTC, datetime

API = "https://api.github.com"
REPO = re.compile(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+")
FOLDER = re.compile(r"[A-Za-z0-9_./-]*")

# (method, url, headers, body) -> (status, parsed JSON). Injected in tests; urllib by default.
Transport = Callable[[str, str, dict[str, str], dict | None], tuple[int, dict]]


class ExportPRError(Exception):
    """The pull request could not be opened; the message is safe to show (no token, no response)."""


def _urllib(method: str, url: str, headers: dict[str, str], body: dict | None) -> tuple[int, dict]:
    data = json.dumps(body).encode() if body is not None else None
    request = urllib.request.Request(url, data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(request, timeout=30) as response:
            return response.status, json.loads(response.read() or b"{}")
    except urllib.error.HTTPError as e:
        return e.code, {}
    except (urllib.error.URLError, TimeoutError, OSError):
        return 0, {}


def open_pull_request(
    files: dict[str, bytes],
    repo: str,
    token: str,
    *,
    base: str = "main",
    folder: str = "detectforge",
    title: str = "DetectForge: approved detection rules",
    body: str = "",
    transport: Transport | None = None,
    now: datetime | None = None,
) -> str:
    """Commit files under folder/ on a new branch off base and open a pull request; returns its URL."""
    if not REPO.fullmatch(repo):
        raise ExportPRError("the export repository must look like owner/name")
    if not FOLDER.fullmatch(folder) or ".." in folder.split("/"):
        raise ExportPRError("the export folder may only contain letters, digits, '_', '-', '.' and '/'")
    if not token.strip():
        raise ExportPRError("no GitHub token is set for exports")
    try:
        texts = {path: data.decode("utf-8") for path, data in files.items()}
    except UnicodeDecodeError:
        raise ExportPRError("the export contains a file that is not text") from None
    send = transport or _urllib
    headers = {
        "Authorization": f"Bearer {token.strip()}",
        "Accept": "application/vnd.github+json",
        "X-GitHub-Api-Version": "2022-11-28",
        "User-Agent": "DetectForge",
    }

    def call(step: str, method: str, path: str, payload: dict | None = None, ok: int = 200) -> dict:
        status, data = send(method, f"{API}/repos/{repo}{path}", headers, payload)
        if status != ok:
            hint = {
                0: "GitHub could not be reached",
                401: "the token is invalid or expired",
                403: "the token lacks permission (Contents and Pull requests: read and write)",
                404: f"repository {repo} or branch {base} not found, or the token can't see it",
                422: "GitHub refused the request",
            }.get(status, "unexpected answer")
            raise ExportPRError(f"{step} failed (HTTP {status}): {hint}")
        return data

    head = call("reading the base branch", "GET", f"/git/ref/heads/{base}")["object"]["sha"]
    base_tree = call("reading the base commit", "GET", f"/git/commits/{head}")["tree"]["sha"]
    prefix = folder.strip("/") + "/" if folder.strip("/") else ""
    tree = [
        {"path": prefix + path, "mode": "100644", "type": "blob", "content": text}
        for path, text in sorted(texts.items())
    ]
    new_tree = call("writing the files", "POST", "/git/trees", {"base_tree": base_tree, "tree": tree}, 201)
    stamp = (now or datetime.now(UTC)).strftime("%Y%m%d-%H%M%S")
    commit = call(
        "creating the commit",
        "POST",
        "/git/commits",
        {"message": title, "tree": new_tree["sha"], "parents": [head]},
        201,
    )
    branch = f"detectforge/export-{stamp}"
    call(
        "creating the branch", "POST", "/git/refs", {"ref": f"refs/heads/{branch}", "sha": commit["sha"]}, 201
    )
    pull = call(
        "opening the pull request",
        "POST",
        "/pulls",
        {"title": title, "head": branch, "base": base, "body": body},
        201,
    )
    return str(pull["html_url"])
