"""Did the fixes work? Gate refusals per prompt version, from the saved transcripts (no model calls).

Every failure found on dev runs (docs/failure-matrix.md) led to a prompt change, a gate check, or both.
This counts, for each prompt version, how often the agent's submissions were refused and for which
check, so a fix shows up as that check's refusals dropping in later versions. A refusal is not a
failure of the system (the gate did its job); it is the agent's mistake the gate caught, and it costs
model calls.

    df scripts/refusal_trend.py                       # committed runs
    df scripts/refusal_trend.py --runs data/runs
"""

import argparse
import json
from collections import Counter, defaultdict
from pathlib import Path


def refusals(run: dict) -> list[list[str]]:
    """For each refused submission in the transcript: the blocking checks it failed."""
    out = []
    for m in run.get("transcript") or []:
        if m.get("role") != "tool":
            continue
        try:
            payload = json.loads(m.get("content") or "")
        except ValueError:
            continue
        result = payload.get("output") if isinstance(payload, dict) else None
        if isinstance(result, dict) and "checks" in result and result.get("passed") is False:
            out.append([c["name"] for c in result["checks"] if c.get("blocking", True) and not c["passed"]])
    return out


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--runs", type=Path, default=Path("data/snapshot/runs"))
    args = ap.parse_args()

    per_version: dict[str, dict] = defaultdict(
        lambda: {"runs": 0, "refused_runs": 0, "refusals": 0, "checks": Counter()}
    )
    for p in sorted(args.runs.glob("*.json")):
        if p.name.endswith(".review.json"):
            continue
        run = json.loads(p.read_text(encoding="utf-8"))["run"]
        if not run.get("model_calls"):
            continue
        v = per_version[run["prompt_version"]]
        found = refusals(run)
        v["runs"] += 1
        v["refused_runs"] += bool(found)
        v["refusals"] += len(found)
        for checks in found:
            v["checks"].update(checks)

    def order(version: str) -> tuple[str, int]:
        kind, _, n = version.rpartition("-v")
        return kind, int(n) if n.isdigit() else 0

    print(f"{'prompt':11} {'runs':>5} {'runs refused':>13} {'refusals/run':>13}  most refused checks")
    for version in sorted(per_version, key=order):
        v = per_version[version]
        top = ", ".join(f"{name} {n}" for name, n in v["checks"].most_common(4)) or "-"
        print(
            f"{version:11} {v['runs']:>5} {v['refused_runs']:>6} ({v['refused_runs'] / v['runs']:4.0%}) "
            f"{v['refusals'] / v['runs']:>12.2f}  {top}"
        )


if __name__ == "__main__":
    main()
