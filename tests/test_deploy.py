"""Contract tests for V2 additive deployment export."""

import json

from detectforge.deploy import export_additive

RULE = (
    "title: Orig\n"
    "logsource:\n    category: process_creation\n    product: windows\n"
    "detection:\n    sel:\n        CommandLine|contains: whoami\n    condition: sel\n"
)


def _write_run(runs_dir, tid, decision=None):
    run = {
        "run": {
            "trace_id": tid,
            "mode": "harden",
            "technique": "T1059.001",
            "original_rule_yaml": RULE,
            "final_rule_yaml": RULE.replace("whoami", "whoami.exe"),
            "status": "passed",
            "final_source": "accepted",
            "gate": {"passed": True},
        },
        "heldout_evaluation": {
            "evasion_resistance_before": 0.5,
            "evasion_resistance_after": 1.0,
            "before": {"hits": 1},
            "newly_detected_event_ids": [],
            "mutated_attacks": 2,
            "per_transform": {},
        },
        "provenance": {"events_sha": "abc123", "git_commit": "deadbee", "model": "m"},
    }
    (runs_dir / f"{tid}.json").write_text(json.dumps(run), encoding="utf-8")
    if decision:
        (runs_dir / f"{tid}.review.json").write_text(
            json.dumps(
                [
                    {
                        "decision": decision,
                        "reviewer": "laure",
                        "comment": "",
                        "decided_at": "2026-12-04T00:00:00+00:00",
                    }
                ]
            ),
            encoding="utf-8",
        )


def test_approved_run_exports_original_and_hardened(tmp_path):
    runs = tmp_path / "runs"
    runs.mkdir()
    tid = "a" * 32
    _write_run(runs, tid, "approved")
    export_additive(runs, tmp_path / "out")
    pkg = tmp_path / "out" / tid
    assert (pkg / "original.yml").exists()
    assert (pkg / "hardened.yml").exists()  # approved -> hardened IS exported
    manifest = json.loads((pkg / "manifest.json").read_text())
    assert manifest["mode"] == "additive"
    assert set(manifest["queries"]) == {"original", "hardened"}


def test_rejected_run_does_not_export_hardened(tmp_path):
    runs = tmp_path / "runs"
    runs.mkdir()
    tid = "b" * 32
    _write_run(runs, tid, "rejected")
    export_additive(runs, tmp_path / "out")
    pkg = tmp_path / "out" / tid
    assert (pkg / "original.yml").exists()  # original preserved
    assert not (pkg / "hardened.yml").exists()  # rejected -> hardened NOT exported as deployable
    assert json.loads((pkg / "manifest.json").read_text())["mode"] == "original-only"


def test_undecided_run_is_not_exported_as_approved(tmp_path):
    runs = tmp_path / "runs"
    runs.mkdir()
    tid = "c" * 32
    _write_run(runs, tid, decision=None)  # no review at all
    export_additive(runs, tmp_path / "out")
    pkg = tmp_path / "out" / tid
    assert not (pkg / "hardened.yml").exists()
    m = json.loads((pkg / "manifest.json").read_text())
    assert m["mode"] == "original-only"
    assert m["decision"] == "none"


def test_original_preserved_verbatim(tmp_path):
    runs = tmp_path / "runs"
    runs.mkdir()
    tid = "d" * 32
    _write_run(runs, tid, "approved")
    export_additive(runs, tmp_path / "out")
    assert (tmp_path / "out" / tid / "original.yml").read_text(encoding="utf-8") == RULE


def test_source_runs_untouched(tmp_path):
    runs = tmp_path / "runs"
    runs.mkdir()
    tid = "e" * 32
    _write_run(runs, tid, "approved")
    before = (runs / f"{tid}.json").read_text(encoding="utf-8")
    export_additive(runs, tmp_path / "out")
    assert (runs / f"{tid}.json").read_text(encoding="utf-8") == before  # V1 artifacts unchanged


def test_manifest_has_provenance_and_limitations(tmp_path):
    runs = tmp_path / "runs"
    runs.mkdir()
    tid = "f" * 32
    _write_run(runs, tid, "approved")
    export_additive(runs, tmp_path / "out")
    m = json.loads((tmp_path / "out" / tid / "manifest.json").read_text())
    assert m["provenance"]["events_sha"] == "abc123"
    assert "operational-safety" in m["limitations"]


def test_index_lists_every_package(tmp_path):
    runs = tmp_path / "runs"
    runs.mkdir()
    _write_run(runs, "a" * 32, "approved")
    _write_run(runs, "b" * 32, "rejected")
    results = export_additive(runs, tmp_path / "out")
    index = json.loads((tmp_path / "out" / "index.json").read_text())
    assert len(index) == len(results) == 2
