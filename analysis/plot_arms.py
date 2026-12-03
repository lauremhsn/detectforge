"""4-arm figure: community / normalized / hardened / written, overall + key transforms. Poster-ready.

Pulls the three committed arms from comparison_<split>.json and computes the normalized arm live
(reuses normalize_baseline so the normalizer has one source of truth). Writes analysis/four_arms.png.
"""

import json
import sys
from pathlib import Path

import matplotlib.pyplot as plt

sys.path.insert(0, str(Path(__file__).parent))
from normalize_baseline import _load, normalize

from detectforge.eval import arms

# "adapted" is the key in the committed results; the figure says "hardened", like the rest of the docs.
LABEL = {"adapted": "hardened"}
ARMS = {"community": "#95a5a6", "normalized": "#16a085", "adapted": "#2e86de", "written": "#e67e22"}
CATS = ["overall", "insertion", "substitution", "held-out"]


def main() -> int:
    split = sys.argv[1] if len(sys.argv) > 1 else "test"
    sel, idx, ev = _load(split)
    norm = [e.model_copy(update={"command_line": normalize(e.command_line)}) for e in ev]
    n = arms.run_community_arm(sel, idx, norm)
    committed = json.loads(Path(f"data/eval/results/comparison_{split}.json").read_text(encoding="utf-8"))

    def pull(arm: str) -> dict:
        if arm == "normalized":
            bt, sp = n.resistance_by_transform, n.resistance_by_mutation_split
            overall = n.overall_evasion_resistance
        else:
            a = committed[arm]
            bt, sp = a["resistance_by_transform"], a["resistance_by_mutation_split"]
            overall = a["overall_evasion_resistance"]
        return {
            "overall": overall,
            "insertion": bt.get("insertion"),
            "substitution": bt.get("substitution"),
            "held-out": sp.get("heldout"),
        }

    x = range(len(CATS))
    w = 0.2
    fig, ax = plt.subplots(figsize=(9, 4.8))
    for i, (arm, color) in enumerate(ARMS.items()):
        vals = pull(arm)
        xs = [j + (i - 1.5) * w for j in x]
        bars = ax.bar(xs, [vals[c] or 0 for c in CATS], w, label=LABEL.get(arm, arm), color=color)
        for bar, c in zip(bars, CATS, strict=True):
            if vals[c] is not None:
                ax.text(bar.get_x() + w / 2, vals[c] + 0.01, f"{vals[c]:.0%}", ha="center", fontsize=6.5)

    ax.set_xticks(list(x))
    ax.set_xticklabels([c.capitalize() for c in CATS])
    ax.set_ylim(0, 1.1)
    ax.set_ylabel("Evasion resistance")
    ax.set_title("Four arms: community vs normalized vs hardened vs written")
    ax.legend(loc="lower right", ncol=4, fontsize=8)
    fig.tight_layout()
    out = Path("analysis/four_arms.png")
    fig.savefig(out, dpi=150)
    print(f"wrote {out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
