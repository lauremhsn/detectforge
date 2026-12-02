"""The SigmaHQ packager edits the community rule in place: only the detection changes, plus SigmaHQ's
`modified:` date and the submitter in `author:`."""

import sys
from pathlib import Path

import yaml

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))

from sigmahq_contribution import AUTHOR_PLACEHOLDER, packaged_rule

ORIGINAL = """title: Schtasks Creation
id: 92626ddd-662c-49e3-ac59-f6535f12d189
status: test
description: Detects scheduled task creation # a comment SigmaHQ wants kept
author: Someone (Org)
date: 2019-10-25
modified: 2024-01-01
tags:
    - attack.t1053.005
logsource:
    category: process_creation
    product: windows
detection:
    selection:
        Image|endswith: '\\schtasks.exe'
        CommandLine|contains: ' /create '
    condition: selection
falsepositives:
    - Administrators
level: low
"""

HARDENED = """title: whatever the model wrote
id: 00000000-0000-4000-8000-000000000000
logsource:
  category: process_creation
  product: windows
detection:
  selection_img:
    - Image|endswith: '\\schtasks.exe'
    - OriginalFileName: schtasks.exe
  selection_cli:
    CommandLine|contains|windash: '/create'
  condition: all of selection_*
level: high
"""


def test_only_detection_author_and_modified_change():
    text = packaged_rule(ORIGINAL, HARDENED, "2026-12-02")
    rule, original = yaml.safe_load(text), yaml.safe_load(ORIGINAL)
    assert rule["detection"] == yaml.safe_load(HARDENED)["detection"]
    assert rule["modified"].isoformat() == "2026-12-02"
    assert rule["author"] == f"Someone (Org), {AUTHOR_PLACEHOLDER}"
    for key in ("title", "id", "status", "date", "tags", "logsource", "falsepositives", "level"):
        assert rule[key] == original[key], key
    assert "# a comment SigmaHQ wants kept" in text


def test_sigmahq_formatting():
    text = packaged_rule(ORIGINAL, HARDENED, "2026-12-02")
    assert "        - Image|endswith: '\\schtasks.exe'" in text
    assert "    condition: all of selection_*" in text
    assert "logsource:\n    category: process_creation" in text


def test_modified_added_after_date_when_missing():
    text = packaged_rule(ORIGINAL.replace("modified: 2024-01-01\n", ""), HARDENED, "2026-12-02")
    assert "date: 2019-10-25\nmodified: 2026-12-02\n" in text
