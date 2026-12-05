"""Export pack: approved rules become files Elastic, Splunk and Sentinel import, imported disabled."""

import io
import json
import sys
import zipfile
from pathlib import Path

import yaml

from detectforge.rules.export_pack import SPLUNK_BASE, pack_zip

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))

import export_pack as cli

RULE = """
title: Certutil Download
id: 11111111-2222-3333-4444-555555555555
description: Certutil fetching a file.
tags: [attack.command_and_control, attack.t1105]
level: high
logsource: {category: process_creation, product: windows}
detection:
  img:
    Image|endswith: '\\certutil.exe'
  flag:
    CommandLine|contains: ['urlcache', 'verifyctl']
  condition: img and flag
"""


def _export(tmp_path, monkeypatch) -> Path:
    rules, out = tmp_path / "approved", tmp_path / "pack"
    rules.mkdir()
    (rules / "0123456789abcdef0123456789abcdef.yml").write_text(RULE, encoding="utf-8")
    monkeypatch.setattr(sys, "argv", ["export_pack", "--rules", str(rules), "--out", str(out)])
    assert cli.main() == 0
    return out


def test_every_siem_gets_an_import_file_with_the_rule_disabled(tmp_path, monkeypatch):
    out = _export(tmp_path, monkeypatch)
    elastic = [json.loads(line) for line in (out / "elastic_detection_rules.ndjson").read_text().splitlines()]
    assert len(elastic) == 1 and elastic[0]["enabled"] is False and elastic[0]["type"] == "eql"
    assert elastic[0]["rule_id"] == "detectforge-01234567" and "T1105" in elastic[0]["tags"]

    splunk = (out / "splunk_savedsearches.conf").read_text(encoding="utf-8")
    assert "[DetectForge - Certutil Download]" in splunk and "disabled = 1" in splunk
    assert "alert.severity = 4" in splunk

    (sentinel,) = (out / "sentinel").glob("*.yaml")
    doc = yaml.safe_load(sentinel.read_text(encoding="utf-8"))
    assert doc["enabled"] is False and doc["severity"] == "High"
    assert doc["relevantTechniques"] == ["T1105"] and doc["query"].startswith("DeviceProcessEvents")
    assert "README.md" in {p.name for p in out.iterdir()}


def test_splunk_brackets_the_rule_after_the_sysmon_filter(tmp_path, monkeypatch):
    # Brackets keep the rule's own logic intact, whatever operators it uses, under the Sysmon filter.
    out = _export(tmp_path, monkeypatch)
    search = next(
        line
        for line in (out / "splunk_savedsearches.conf").read_text().splitlines()
        if line.startswith("search")
    )
    assert search.startswith(f"search = {SPLUNK_BASE} (")
    assert search.endswith(")") or "| regex" in search


def test_the_ui_download_is_the_same_pack_as_a_zip(tmp_path):
    rule = tmp_path / "0123456789abcdef0123456789abcdef.yml"
    rule.write_text(RULE, encoding="utf-8")
    names = zipfile.ZipFile(io.BytesIO(pack_zip([rule]))).namelist()
    assert {"README.md", "elastic_detection_rules.ndjson", "splunk_savedsearches.conf"} <= set(names)
    assert any(n.startswith("sentinel/") for n in names) and any(n.endswith("/rule.yml") for n in names)


def test_a_team_exports_only_what_its_siem_imports(tmp_path):
    rule = tmp_path / "0123456789abcdef0123456789abcdef.yml"
    rule.write_text(RULE, encoding="utf-8")
    from detectforge.rules.export_pack import SIEMS, pack_files

    splunk = set(pack_files([rule], "splunk"))
    assert "splunk_savedsearches.conf" in splunk
    assert not any(n.endswith((".ndjson", ".eql", ".kql")) or n.startswith("sentinel/") for n in splunk)
    elastic = set(pack_files([rule], "elastic"))
    assert "elastic_detection_rules.ndjson" in elastic and "splunk_savedsearches.conf" not in elastic
    sentinel = set(pack_files([rule], "sentinel"))
    assert (
        any(n.startswith("sentinel/") for n in sentinel) and "elastic_detection_rules.ndjson" not in sentinel
    )
    sigma = set(pack_files([rule], "sigma"))
    assert sigma == {"README.md", "rules/certutil_download_01234567/rule.yml"}
    assert set(pack_files([rule], "all")) >= splunk | elastic | sentinel  # "all" is the old pack
    assert set(SIEMS) == {"elastic", "splunk", "sentinel", "sigma", "all"}


def test_an_unknown_export_target_is_refused(tmp_path):
    import pytest

    from detectforge.rules.export_pack import write_pack

    with pytest.raises(ValueError, match="unknown export target"):
        write_pack([], tmp_path / "out", "qradar")
