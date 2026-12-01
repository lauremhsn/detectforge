"""Failure analysis: which transforms actually evade rules, per arm.

Reads a comparison json (default data/eval/results/comparison.json; pass comparison_test.json for
the test split) and writes analysis/failures_by_transform.png. Counts come from committed results.
A rule counts as evaded by a transform if it's in that rule's evaded_by. Denominator is the rules
that even have that transform (so recoding, with n=1, is flagged as thin, not a broad weakness).
"""

import json
import sys
from pathlib import Path

import matplotlib.pyplot as plt

ARMS = {"community": "#95a5a6", "adapted": "#2e86de", "written": "#e67e22"}
LABELS = {
    "insertion": "Insertion",
    "substitution": "Substitution",
    "omission": "Omission",
    "reordering": "Reordering",
    "recoding": "Recoding",
}


def failure_rates(arm_rules: list) -> tuple[dict, dict]:
    """per transform: fraction of applicable rules evaded, and how many were applicable"""
    evaded = dict.fromkeys(LABELS, 0)
    applicable = dict.fromkeys(LABELS, 0)
    for r in arm_rules:
        hit = set(r.get("evaded_by") or [])
        for t, v in r["resistance_by_transform"].items():
            if v is None:  # transform doesn't apply to this rule
                continue
            applicable[t] += 1
            if t in hit:
                evaded[t] += 1
    rate = {t: (evaded[t] / applicable[t] if applicable[t] else None) for t in LABELS}
    return rate, applicable


def main() -> int:
    src = Path(sys.argv[1]) if len(sys.argv) > 1 else Path("data/eval/results/comparison.json")
    if not src.exists():
        print(f"missing {src}; run `detectforge eval compare` first", file=sys.stderr)
        return 1
    data = json.loads(src.read_text(encoding="utf-8"))

    transforms = list(LABELS)
    x = list(range(len(transforms)))
    w = 0.26
    # n applicable is the same across arms (same rule set), grab it from community for the axis labels
    _, napp = failure_rates(data["community"]["rules"])

    fig, ax = plt.subplots(figsize=(9, 4.5))
    for i, (arm, color) in enumerate(ARMS.items()):
        rate, _ = failure_rates(data[arm]["rules"])
        pos = [(x[j] + (i - 1) * w, rate[t]) for j, t in enumerate(transforms) if rate[t] is not None]
        bars = ax.bar([o for o, _ in pos], [v for _, v in pos], w, label=arm, color=color)
        for bar, (_, v) in zip(bars, pos, strict=True):
            if v > 0:
                ax.text(bar.get_x() + bar.get_width() / 2, v + 0.01, f"{v:.0%}", ha="center", fontsize=7)

    ax.set_xticks(x)
    ax.set_xticklabels([f"{LABELS[t]}\n(n={napp[t]})" for t in transforms])
    ax.set_ylim(0, 1.08)
    ax.set_ylabel("Rules evaded by this transform (fraction applicable)")
    ax.set_title("Where rules get evaded: failure rate by transform")
    ax.legend(loc="upper left")
    fig.tight_layout()
    out = Path("analysis/failures_by_transform.png")
    fig.savefig(out, dpi=150)
    print(f"wrote {out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
