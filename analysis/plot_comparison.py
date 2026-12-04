"""Plot the 3-arm comparison: community vs hardened vs written.

Reads a comparison json (default data/eval/results/comparison.json; pass a path for the test-split
comparison_test.json) and writes three figures into analysis/. Everything comes from committed
results, never by hand.
"""

import json
import sys
from pathlib import Path

import matplotlib.pyplot as plt

ARMS = {"community": "#95a5a6", "adapted": "#2e86de", "written": "#e67e22"}
# "adapted" is the key in the committed results; the figure says "hardened", like the rest of the docs.
LABEL = {"adapted": "hardened"}
LABELS = {
    "insertion": "Insertion",
    "substitution": "Substitution",
    "omission": "Omission",
    "reordering": "Reordering",
    "recoding": "Recoding",
}


def fig_by_transform(data: dict) -> None:
    """grouped bars, evasion resistance per transform per arm"""
    transforms = list(LABELS)
    x = list(range(len(transforms)))
    w = 0.26
    fig, ax = plt.subplots(figsize=(9, 4.5))
    for i, (arm, color) in enumerate(ARMS.items()):
        by_t = data[arm]["resistance_by_transform"]
        # drop None (no mutation of that type) instead of plotting a fake 0
        pos = [(x[j] + (i - 1) * w, by_t.get(t)) for j, t in enumerate(transforms) if by_t.get(t) is not None]
        bars = ax.bar([o for o, _ in pos], [v for _, v in pos], w, label=LABEL.get(arm, arm), color=color)
        for bar, (_, v) in zip(bars, pos, strict=True):
            ax.text(bar.get_x() + bar.get_width() / 2, v + 0.01, f"{v:.0%}", ha="center", fontsize=7)
    ax.set_xticks(x)
    ax.set_xticklabels([LABELS[t] for t in transforms])
    ax.set_ylim(0, 1.08)
    ax.set_ylabel("Evasion resistance (mutations still detected)")
    ax.set_title("Evasion resistance by transform: community vs hardened vs written")
    ax.legend(loc="lower right")
    fig.tight_layout()
    out = Path("analysis/comparison_by_transform.png")
    fig.savefig(out, dpi=150)
    print(f"wrote {out}")


def fig_overall(data: dict) -> None:
    """one bar per arm, overall ER, with 3-run spread as error bars"""
    fig, ax = plt.subplots(figsize=(6, 4.5))
    for i, (arm, color) in enumerate(ARMS.items()):
        a = data[arm]
        v = a["overall_evasion_resistance"]
        spread = a.get("spread")
        # spread is [min, max] over the repeated runs; community has none -> no bar
        yerr = [[v - spread[0]], [spread[1] - v]] if spread else None
        ax.bar(i, v, 0.6, color=color, yerr=yerr, capsize=6, ecolor="#333333")
        tag = f"{v:.0%}" + (f"\n[{spread[0]:.0%}-{spread[1]:.0%}]" if spread else "")
        ax.text(i, v + (spread[1] - v if spread else 0) + 0.02, tag, ha="center", fontsize=8)
    ax.set_xticks(range(len(ARMS)))
    ax.set_xticklabels([LABEL.get(a, a) for a in ARMS])
    ax.set_ylim(0, 1.1)
    ax.set_ylabel("Overall evasion resistance (test split)")
    ax.set_title("Overall evasion resistance (3-run mean, min-max spread)")
    fig.tight_layout()
    out = Path("analysis/comparison_overall.png")
    fig.savefig(out, dpi=150)
    print(f"wrote {out}")


def fig_adapted_effect(data: dict) -> None:
    """before/after on just the rules the agent actually hardened"""
    eff = data.get("adapted_effect")
    if not eff:
        print("no adapted_effect in this comparison; skipping adapted-effect figure", file=sys.stderr)
        return
    groups = [
        ("Held-out mutations", eff["community_heldout"], eff["adapted_heldout"]),
        ("All mutations", eff["community_resistance"], eff["adapted_resistance"]),
    ]
    x = list(range(len(groups)))
    w = 0.34
    fig, ax = plt.subplots(figsize=(6.5, 4.5))
    before = ax.bar(
        [i - w / 2 for i in x], [g[1] for g in groups], w, label="community (before)", color=ARMS["community"]
    )
    after = ax.bar(
        [i + w / 2 for i in x], [g[2] for g in groups], w, label="hardened (after)", color=ARMS["adapted"]
    )
    for bars in (before, after):
        for bar in bars:
            ax.text(
                bar.get_x() + bar.get_width() / 2,
                bar.get_height() + 0.01,
                f"{bar.get_height():.0%}",
                ha="center",
                fontsize=8,
            )
    ax.set_xticks(x)
    ax.set_xticklabels([g[0] for g in groups])
    ax.set_ylim(0, 1.08)
    ax.set_ylabel("Evasion resistance")
    ax.set_title(f"Hardening effect on the {eff['touched_rules']} rules it changed")
    ax.legend(loc="upper left")
    fig.tight_layout()
    out = Path("analysis/adapted_effect.png")
    fig.savefig(out, dpi=150)
    print(f"wrote {out}")


def main() -> int:
    src = Path(sys.argv[1]) if len(sys.argv) > 1 else Path("data/eval/results/comparison.json")
    if not src.exists():
        print(f"missing {src}; run `detectforge eval compare` first", file=sys.stderr)
        return 1
    data = json.loads(src.read_text(encoding="utf-8"))
    fig_by_transform(data)
    fig_overall(data)
    fig_adapted_effect(data)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
