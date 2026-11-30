"""EQL export of regex rules: Sigma |re (search anywhere, PCRE-like) -> Elastic's Lucene regex (whole
value). The dialect facts were measured against Elasticsearch 8.15 (scripts/elastic_parity.py: 73 of 77
rules identical on every event); these tests pin the translation without needing Elastic."""

import re

import pytest

from detectforge.events import load_events
from detectforge.gate import check
from detectforge.rules.convert import convert_rule, translate_regex
from detectforge.rules.parse import RuleError


def rule(regex: str) -> str:
    return (
        "title: t\nlogsource:\n  category: process_creation\n  product: windows\n"
        f"detection:\n  sel:\n    CommandLine|re: '{regex}'\n  condition: sel\n"
    )


# Patterns the agent actually wrote (approved runs), translatable ones.
AGENT_PATTERNS = [
    r"(^|[ /-])ru\s",
    r"(?i)[-/]downloadfile\b",
    r"(?i)\bverifyctl\b",
    r"(?i)\bcall\s+create\b",
    r"(?i)(^|\s)[/-]r(\s|$)",
    r"(?i)[/-]i:https?://\S+\.sct",
    r"(?i)( |^)[/-]FORMAT:.*\.xsl",
    r"\\(SAM|SYSTEM|SECURITY)(\s|$)",
    r"""(?i)(^|[\s"'])\W(?:e(?:nc(?:o(?:dedcommand)?)?)?|ec)\b""",
    r"""(?i)cmd\s*<\s*"?[A-Za-z]:\\""",
    r"(?i)(/node|/user|/password)",
]


@pytest.mark.parametrize("pattern", AGENT_PATTERNS)
def test_translation_matches_the_whole_value_exactly_where_the_original_searched(pattern):
    """Python's fullmatch stands in for Lucene's whole-value match (both read the escapes we emit)."""
    translated = translate_regex(pattern)
    lines = {e.command_line for e in load_events("data/eval/mutations.jsonl")}
    lines |= {e.command_line for e in load_events("data/eval/base_events.jsonl")}
    lines |= {"schtasks /create /ru SYSTEM", "x /RU y", 'cmd < "C:\\a.cmd"', "reg save HKLM\\SAM", ""}
    for line in lines:
        assert bool(re.search(pattern, line, re.I)) == bool(re.fullmatch(translated, line, re.I | re.S)), line


def test_known_translations():
    assert translate_regex(r"(?i)\bverifyctl\b") == "(.*[^a-zA-Z0-9_])?(verifyctl)([^a-zA-Z0-9_].*)?"
    assert translate_regex(r"(^|[ /-])ru\s") == r"(.*([- /]))?(ru\s).*"  # dash moved first
    assert translate_regex(r'a"b<c') == r".*(a\"b\<c).*"  # Lucene operators escaped


@pytest.mark.parametrize(
    ("pattern", "reason"),
    [
        (r"[/-]v\b.*[/-]d\b", r"\\b inside the pattern"),
        (r"(?:^|\s)[^\x00-\x7F]{4}", r"\\x inside the pattern"),
        (r"a(?=b)", "lookarounds"),
        (r"a(?i)b", "inline flags"),
        (r"a^b", "anchors"),
    ],
)
def test_what_elastic_would_run_wrongly_is_refused_with_the_reason(pattern, reason):
    with pytest.raises(RuleError, match=reason):
        translate_regex(pattern)


def test_eql_query_quotes_the_regex_correctly():
    """pySigma writes "/" as "\\/" (EQL rejects it) and leaves '"' unescaped (it ends the string)."""
    [query] = convert_rule(rule(r'(?i)call\s+create\s+"[^"]*Program Files'), "eql")
    assert "regex~" in query and r"\/" not in query
    literal = re.search(r'regex~ ("(?:[^"\\]|\\.)*")', query).group(1)
    assert literal.endswith('.*"') and r"\\\"" in literal  # the quote survives as an escaped Lucene literal


def test_non_regex_rules_convert_as_before(load_rule_text):
    text = load_rule_text("certutil_download_literal.yml")
    assert convert_rule(text, "eql") and "regex~" not in convert_rule(text, "eql")[0]


def test_the_gate_flags_a_rule_elastic_would_run_wrongly(load_rule_text):
    tuning = load_events("data/fixtures/events.jsonl")
    result = check(rule(r"(?i)\bschtasks\b.*\bcreate\b"), tuning)
    deployable = next(c for c in result.checks if c.name == "deployable")
    assert not deployable.passed and "eql" in deployable.detail and r"\b" in deployable.detail
