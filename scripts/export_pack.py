"""Export every approved rule to Elastic, Splunk and Sentinel import files (detectforge.rules.export_pack).

df scripts/export_pack.py                      # data/runs/approved (or the snapshot) -> exports/approved
df scripts/export_pack.py --siem splunk        # only what Splunk imports
"""

import argparse
import sys
from pathlib import Path

from detectforge.rules.export_pack import SIEMS, write_pack

NAMES = {"eql": "Elastic EQL", "lucene": "Elastic Lucene", "splunk": "Splunk", "kql": "Sentinel KQL"}


def main() -> int:
    p = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    p.add_argument("--rules", type=Path, help="folder of approved .yml rules (default: runs, else snapshot)")
    p.add_argument("--out", type=Path, default=Path("exports/approved"))
    p.add_argument("--siem", choices=list(SIEMS), default="all", help="only the files this SIEM imports")
    args = p.parse_args()
    sys.stdout.reconfigure(encoding="utf-8")
    source = args.rules or next(
        (
            d
            for d in (Path("data/runs/approved"), Path("data/snapshot/runs/approved"))
            if any(d.glob("*.yml"))
        ),
        Path("data/runs/approved"),
    )
    rules = sorted(source.glob("*.yml"))
    if not rules:
        raise SystemExit(f"No approved rules in {source}")

    counts = write_pack(rules, args.out, args.siem)
    summary = " · ".join(f"{NAMES[t]} {counts[t]}/{len(rules)}" for t in counts) or "Sigma only"
    print(f"{len(rules)} approved rules from {source} -> {args.out}: {summary}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
