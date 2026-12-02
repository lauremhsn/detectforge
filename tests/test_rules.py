import json
from pathlib import Path

import pytest

from detectforge.cli import main
from detectforge.rules.convert import convert_rule
from detectforge.rules.parse import RuleError
from detectforge.rules.validate import validate_rule

from conftest import FIXTURES, make_rule

FIXTURE_RULES = sorted((FIXTURES / "rules").glob("*.yml"))


@pytest.mark.parametrize("path", FIXTURE_RULES, ids=lambda p: p.name)
def test_fixture_rules_are_valid(path: Path):
    result = validate_rule(path.read_text(encoding="utf-8"))
    assert result.valid, result.errors


def test_validate_reports_parse_errors():
    result = validate_rule(make_rule("  sel:\n    Image: x\n  condition: sel or nothing"))
    assert not result.valid and result.errors


def test_validate_warns_when_missing_field_is_harmless():
    result = validate_rule(make_rule("  sel:\n    - Image: x\n    - User: 'SYSTEM'\n  condition: sel"))
    assert result.valid
    assert any("'User'" in w and "harmless" in w for w in result.warnings)


def test_validate_rejects_rule_that_can_never_fire():
    result = validate_rule(make_rule("  sel:\n    User: 'SYSTEM'\n  condition: sel"))
    assert not result.valid
    assert any("can never fire" in e and "'User'" in e for e in result.errors)


def test_validate_surfaces_pysigma_validator_issues():
    result = validate_rule(make_rule("  sel:\n    Image: x\n  unused:\n    Image: y\n  condition: sel"))
    assert any("unused" in w.lower() or "dangling" in w.lower() for w in result.warnings + result.errors)


def test_convert_to_lucene_uses_ecs_fields(load_rule_text):
    [query] = convert_rule(load_rule_text("certutil_download_literal.yml"), "lucene")
    assert "process.command_line" in query and "process.executable" in query


def test_convert_rejects_unknown_target(load_rule_text):
    with pytest.raises(ValueError, match="unknown target"):
        convert_rule(load_rule_text("certutil_download_literal.yml"), "qradar")


def test_convert_to_splunk_uses_sysmon_fields(load_rule_text):
    [query] = convert_rule(load_rule_text("certutil_download_literal.yml"), "splunk")
    assert 'CommandLine="* -urlcache *"' in query and "Image=" in query


def test_convert_to_kql_queries_device_process_events(load_rule_text):
    [query] = convert_rule(load_rule_text("certutil_download_literal.yml"), "kql")
    assert query.startswith("DeviceProcessEvents") and "ProcessCommandLine contains" in query


def test_convert_regex_rule_to_splunk_and_kql():
    text = make_rule("  sel:\n    CommandLine|re: '(?i)schtasks.+/create'\n  condition: sel")
    assert "regex" in convert_rule(text, "splunk")[0]
    assert "matches regex" in convert_rule(text, "kql")[0]


def test_convert_rejects_invalid_rule():
    with pytest.raises(RuleError):
        convert_rule("title: [", "lucene")


def test_cli_harness_prints_scorecard(capsys):
    code = main(["harness", str(FIXTURE_RULES[0]), str(FIXTURES / "events.jsonl")])
    card = json.loads(capsys.readouterr().out)
    assert code == 0 and card["valid"] and "per_transform" in card


def test_cli_validate_exit_code(tmp_path, capsys):
    bad = tmp_path / "bad.yml"
    bad.write_text("title: [", encoding="utf-8")
    assert main(["validate", str(bad)]) == 1
    assert json.loads(capsys.readouterr().out)["valid"] is False


def test_backslash_quote_in_yaml_gets_a_hint():
    """Regression: a dev run spent its whole budget writing \' inside a single-quoted regex."""
    broken = make_rule("  sel:\n    CommandLine|re: '(^|[\\s\"\\'])add'\n  condition: sel")
    result = validate_rule(broken)
    assert not result.valid and "write a quote as ''" in result.errors[0]
    fixed = make_rule("  sel:\n    CommandLine|re: '(^|[\\s\"''])add'\n  condition: sel")
    assert validate_rule(fixed).valid
    plain = validate_rule("title: [unclosed")  # unrelated YAML errors get no misleading hint
    assert not plain.valid and "hint" not in plain.errors[0]


def test_a_key_repeated_in_one_selection_is_rejected():
    """Regression: plain YAML kept only the second CommandLine|re, silently dropping the 'add' check."""
    repeated = make_rule(
        "  sel:\n    Image|endswith: '\\reg.exe'\n    CommandLine|re: 'add'\n"
        "    CommandLine|re: 'CurrentVersion'\n  condition: sel"
    )
    result = validate_rule(repeated)
    assert not result.valid
    assert "duplicate key 'CommandLine|re'" in result.errors[0] and "separate selections" in result.errors[0]
    split = make_rule(
        "  sel_img:\n    Image|endswith: '\\reg.exe'\n  sel_add:\n    CommandLine|re: 'add'\n"
        "  sel_key:\n    CommandLine|re: 'CurrentVersion'\n  condition: all of sel_*"
    )
    assert validate_rule(split).valid
