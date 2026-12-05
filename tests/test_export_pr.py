"""Export as a pull request: files land on a new branch of the team's repo, never on its base branch."""

from datetime import UTC, datetime

import pytest

from detectforge.rules.export_pr import ExportPRError, open_pull_request

TOKEN = "github_pat_not-a-real-token-0123456789"


class FakeGitHub:
    def __init__(self, fail_on: str | None = None, status: int = 403):
        self.calls: list[tuple[str, str, dict | None]] = []
        self.fail_on, self.status = fail_on, status

    def __call__(self, method, url, headers, body):
        assert headers["Authorization"] == f"Bearer {TOKEN}"
        self.calls.append((method, url, body))
        if self.fail_on and url.endswith(self.fail_on):
            return self.status, {"message": f"secret detail {TOKEN}"}
        if url.endswith("/git/ref/heads/main"):
            return 200, {"object": {"sha": "base-sha"}}
        if url.endswith("/git/commits/base-sha"):
            return 200, {"tree": {"sha": "base-tree"}}
        if url.endswith("/git/trees"):
            return 201, {"sha": "new-tree"}
        if url.endswith("/git/commits"):
            return 201, {"sha": "new-commit"}
        if url.endswith("/git/refs"):
            return 201, {}
        if url.endswith("/pulls"):
            return 201, {"html_url": "https://github.com/acme/detections/pull/7"}
        return 404, {}


FILES = {"README.md": b"# pack\n", "splunk_savedsearches.conf": b"[DetectForge - x]\n"}
NOW = datetime(2026, 12, 5, 15, 0, 0, tzinfo=UTC)


def test_the_pack_is_committed_on_a_new_branch_and_opened_as_a_pull_request():
    gh = FakeGitHub()
    url = open_pull_request(
        FILES, "acme/detections", TOKEN, folder="rules/detectforge", transport=gh, now=NOW
    )
    assert url == "https://github.com/acme/detections/pull/7"
    by_path = {url.split("/repos/acme/detections")[1]: body for _, url, body in gh.calls}
    tree = by_path["/git/trees"]
    assert tree["base_tree"] == "base-tree"
    assert {e["path"] for e in tree["tree"]} == {
        "rules/detectforge/README.md",
        "rules/detectforge/splunk_savedsearches.conf",
    }
    assert by_path["/git/commits"]["parents"] == ["base-sha"]
    branch = "detectforge/export-20261205-150000"
    assert by_path["/git/refs"] == {"ref": f"refs/heads/{branch}", "sha": "new-commit"}
    assert by_path["/pulls"]["head"] == branch and by_path["/pulls"]["base"] == "main"
    # Nothing ever updates the base branch: the only ref written is the new one.
    assert [u for m, u, _ in gh.calls if m in ("PATCH", "PUT")] == []


def test_a_failure_names_the_step_and_status_but_never_the_token_or_the_response():
    with pytest.raises(ExportPRError) as e:
        open_pull_request(FILES, "acme/detections", TOKEN, transport=FakeGitHub(fail_on="/pulls"), now=NOW)
    message = str(e.value)
    assert "opening the pull request" in message and "403" in message and "permission" in message
    assert TOKEN not in message and "secret detail" not in message


@pytest.mark.parametrize(
    ("repo", "folder", "token", "error"),
    [
        ("not a repo", "x", TOKEN, "owner/name"),
        ("acme/detections", "../outside", TOKEN, "export folder"),
        ("acme/detections", "x", "  ", "no GitHub token"),
    ],
)
def test_bad_settings_are_refused_before_calling_github(repo, folder, token, error):
    gh = FakeGitHub()
    with pytest.raises(ExportPRError, match=error):
        open_pull_request(FILES, repo, token, folder=folder, transport=gh)
    assert gh.calls == []
