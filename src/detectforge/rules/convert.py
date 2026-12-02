"""convert_rule: translate a Sigma rule into a SIEM query with pySigma backends.

For EQL, regexes are translated, not copied. Sigma's `|re` searches anywhere in the value (PCRE-like);
Elastic's EQL `regex~` uses Lucene's engine, which must match the WHOLE value, treats anchors, `(?...)`
and lookarounds as literal text (so the rule silently never fires), and refuses `\\b`, `\\x..` and a
dash last in a character class. pySigma also writes regexes into EQL strings unescaped (`/` as `\\/`,
which EQL rejects; `"` raw, which ends the string). Measured against Elasticsearch 8.15
(scripts/elastic_parity.py), so each regex is swapped for a placeholder before pySigma converts the
rule, and replaced afterwards by our own translation, quoted correctly:
- wrapped as `.*( ).*` (whole-value match); a leading `(?i)` dropped (`regex~` is case-insensitive);
  `(?:` -> `(`; `[/-]` -> `[-/]`;
- the common start/end idioms translated exactly: `^`, `(^|X)`, `\\b` at the start; `$`, `(X|$)`, `\\b`
  at the end;
- anything else Lucene can't do makes the conversion fail with the reason, so a rule that would never
  fire is never exported.

Splunk (SPL, Windows/Sysmon field names) and Microsoft Defender XDR / Sentinel (KQL on DeviceProcessEvents)
come straight from the official pySigma converters. Unlike EQL, they have not been run in a live Splunk
or Sentinel: their regex engines (PCRE, RE2) search anywhere in the value as Sigma does, so no translation
is applied.
"""

import re

import yaml
from sigma.backends.elasticsearch import EqlBackend, LuceneBackend
from sigma.backends.kusto import KustoBackend
from sigma.backends.splunk import SplunkBackend
from sigma.exceptions import SigmaError
from sigma.pipelines.elasticsearch import ecs_windows
from sigma.pipelines.microsoftxdr import microsoft_xdr_pipeline
from sigma.pipelines.splunk import splunk_windows_pipeline

from detectforge.rules.parse import RuleError, load_rule

TARGETS = {
    "lucene": lambda: LuceneBackend(processing_pipeline=ecs_windows()),
    "eql": lambda: EqlBackend(processing_pipeline=ecs_windows()),
    "splunk": lambda: SplunkBackend(processing_pipeline=splunk_windows_pipeline()),
    "kql": lambda: KustoBackend(processing_pipeline=microsoft_xdr_pipeline()),
}

_PLACEHOLDER = "DFREGEXSLOT{}X"
_UNSUPPORTED_ESCAPE = re.compile(r"\\([bBAZzGxupPk1-9])")
_NON_WORD_BEFORE = "(.*[^a-zA-Z0-9_])?"
_NON_WORD_AFTER = "([^a-zA-Z0-9_].*)?"


def _escaped(s: str, i: int) -> bool:
    """Is s[i] escaped (an odd run of backslashes right before it)?"""
    n = 0
    while i - n - 1 >= 0 and s[i - n - 1] == "\\":
        n += 1
    return n % 2 == 1


def _closing(s: str, start: int) -> int:
    """Index of the ")" matching the "(" at start (escapes and [classes] respected); -1 if none."""
    depth, i, in_class = 0, start, False
    while i < len(s):
        c = s[i]
        if c == "\\":
            i += 2
            continue
        if in_class:
            in_class = c != "]"
        elif c == "[":
            in_class = True
        elif c == "(":
            depth += 1
        elif c == ")":
            depth -= 1
            if depth == 0:
                return i
        i += 1
    return -1


def _alternatives(body: str) -> list[str]:
    """Split a group body on its top-level "|"."""
    out, depth, cur, i, in_class = [], 0, "", 0, False
    while i < len(body):
        c = body[i]
        if c == "\\":
            cur, i = cur + body[i : i + 2], i + 2
            continue
        if in_class:
            in_class = c != "]"
        elif c == "[":
            in_class = True
        elif c == "(":
            depth += 1
        elif c == ")":
            depth -= 1
        elif c == "|" and depth == 0:
            out.append(cur)
            cur, i = "", i + 1
            continue
        cur, i = cur + c, i + 1
    return [*out, cur]


def _fix_classes(p: str) -> str:
    """Move a trailing dash in a character class to the front, where Lucene reads it literally."""

    def one(m: re.Match) -> str:
        neg, body = m.group(1), m.group(2)
        if len(body) > 1 and body.endswith("-") and not _escaped(body, len(body) - 1):
            body = "-" + body[:-1]
        return f"[{neg}{body}]"

    return re.sub(r"\[(\^?)((?:[^\]\\]|\\.)*)\]", one, p)


def _escape_lucene_operators(p: str) -> str:
    """Characters that are literal in a Sigma regex but operators in Lucene's (quoted string, intervals,
    intersection, complement, any-string, empty-language) get a backslash."""
    return "".join("\\" + c if c in '"<>@&~#' and not _escaped(p, i) else c for i, c in enumerate(p))


def eql_regex_problems(pattern: str) -> list[str]:
    """Why a pattern (after the start/end translation) can't run in Elastic EQL as intended."""
    problems = [
        f"\\{m.group(1)} inside the pattern is not supported"
        for m in _UNSUPPORTED_ESCAPE.finditer(pattern)
        if not _escaped(pattern, m.start())
    ]
    if "(?" in pattern:
        problems.append("inline flags and lookarounds ((?...)) are matched as literal text")
    unescaped = re.sub(r"\\.", "", pattern).replace("[^", "[")
    if "^" in unescaped or "$" in unescaped:
        problems.append("anchors (^, $) inside the pattern are matched as literal text")
    return sorted(set(problems))


def translate_regex(pattern: str) -> str:
    """One Sigma |re pattern -> the Lucene pattern Elastic EQL's regex~ needs. RuleError if impossible."""
    p = pattern[4:] if pattern.startswith("(?i)") else pattern
    p = _fix_classes(re.sub(r"(?<!\\)\(\?:", "(", p))
    lead = trail = ".*"
    if p.startswith("^"):
        p, lead = p[1:], ""
    elif p.startswith("\\b"):
        p, lead = p[2:], _NON_WORD_BEFORE
    elif p.startswith("("):
        end = _closing(p, 0)
        alts = _alternatives(p[1:end]) if end > 0 else []
        if "^" in alts:
            others = [a for a in alts if a != "^"]
            p, lead = p[end + 1 :], (f"(.*({'|'.join(others)}))?" if others else "")
    if p.endswith("$") and not _escaped(p, len(p) - 1):
        p, trail = p[:-1], ""
    elif p.endswith("\\b") and not _escaped(p, len(p) - 2):
        p, trail = p[:-2], _NON_WORD_AFTER
    elif p.endswith(")") and not _escaped(p, len(p) - 1):
        last = len(p) - 1
        opens = (i for i in range(len(p)) if p[i] == "(" and not _escaped(p, i))
        start = next((i for i in opens if _closing(p, i) == last), -1)
        alts = _alternatives(p[start + 1 : -1]) if start >= 0 else []
        if "$" in alts:
            others = [a for a in alts if a != "$"]
            p, trail = p[:start], (f"(({'|'.join(others)}).*)?" if others else "")
    problems = eql_regex_problems(p)
    if problems:
        raise RuleError(f"regex {pattern!r} can't run in Elastic EQL: {'; '.join(problems)}")
    return _escape_lucene_operators(f"{lead}({p}){trail}")


def _eql_string(s: str) -> str:
    return '"' + s.replace("\\", "\\\\").replace('"', '\\"') + '"'


def _with_placeholders(rule_yaml: str) -> tuple[str, dict[str, str]]:
    """The rule with every |re value swapped for a plain placeholder, and placeholder -> pattern."""
    doc = yaml.safe_load(rule_yaml)
    slots: dict[str, str] = {}

    def swap(value):
        if isinstance(value, list):
            return [swap(v) for v in value]
        if not isinstance(value, str):
            return value
        key = _PLACEHOLDER.format(len(slots))
        slots[key] = value
        return key

    def walk(sel):
        if isinstance(sel, list):
            return [walk(s) for s in sel]
        if not isinstance(sel, dict):
            return sel
        return {k: (swap(v) if "re" in k.split("|")[1:] else v) for k, v in sel.items()}

    detection = doc.get("detection") or {}
    for name, sel in list(detection.items()):
        if name != "condition":
            detection[name] = walk(sel)
    if not slots:
        return rule_yaml, {}
    return yaml.safe_dump(doc, sort_keys=False, allow_unicode=True), slots


def convert_rule(rule_yaml: str, target: str = "lucene") -> list[str]:
    """Return the backend queries for the rule, in the target SIEM's own field names."""
    if target not in TARGETS:
        raise ValueError(f"unknown target {target!r}; choose from {sorted(TARGETS)}")
    slots: dict[str, str] = {}
    if target == "eql":
        load_rule(rule_yaml)  # the original must be a valid rule; its errors are the ones to report
        rule_yaml, slots = _with_placeholders(rule_yaml)
        translated = {k: _eql_string(translate_regex(v)) for k, v in slots.items()}
    rule = load_rule(rule_yaml)
    backend = TARGETS[target]()
    try:
        queries = backend.convert_rule(rule)
    except SigmaError as e:
        raise RuleError(f"conversion to {target} failed: {e}") from e
    if not slots:
        return queries
    out = []
    for q in queries:
        for key, value in translated.items():
            q = q.replace(f'"{key}"', value)
        if _PLACEHOLDER.format("")[:-1] in q:
            raise RuleError("conversion to eql failed: a regex could not be placed in the query")
        out.append(q)
    return out
