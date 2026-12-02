"""normalize() is reused by plot_arms and beyond_five, so guard what it canonicalizes.

It undoes the cheap obfuscations: insertion (quotes/carets/zero-width) and substitution (dash/slash
option prefixes). It must NOT touch urls or backslash paths.
"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "analysis"))
from normalize_baseline import normalize


def test_strips_quotes_and_carets():
    assert normalize('schtasks -"e" x') == "schtasks -e x"
    assert normalize("sch^tasks /create") == "schtasks -create"  # caret gone + slash option -> dash


def test_canonicalizes_dash_lookalikes():
    assert normalize("reg \u2013e add") == "reg -e add"  # en-dash -> hyphen


def test_slash_option_becomes_dash_but_leaves_urls_and_paths():
    assert normalize("tool /flag") == "tool -flag"
    out = normalize("curl https://example.com/path C:\\Users\\Public\\x.exe")
    assert "https://example.com/path" in out  # url untouched
    assert "C:\\Users\\Public\\x.exe" in out  # backslash path untouched


def test_strips_zero_width_and_collapses_whitespace():
    assert normalize("a\u200bb   c") == "ab c"
