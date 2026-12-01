"""Bootstrap CIs on the arm gaps and the overfit gap, so the headline isn't just eyeballed.

Rules are the independent unit here (mutations of one base command are correlated), so we bootstrap
over rules, paired across arms. n is small (18 rules, ~11 with both splits), so these are wide on
purpose. Reads comparison_test.json; prints only, commits nothing.
"""

import json
import sys
from pathlib import Path

import numpy as np

ARMS = ("community", "adapted", "written")
N = 20000
rng = np.random.default_rng(0)


def _load(src: Path) -> dict:
    d = json.loads(src.read_text(encoding="utf-8"))
    rules: dict[str, dict] = {}
    for arm in ARMS:
        for r in d[arm]["rules"]:
            sp = r["resistance_by_mutation_split"]
            rules.setdefault(r["rule_id"], {})[arm] = {
                "overall": r["evasion_resistance"],
                "tune": sp.get("tune"),
                "heldout": sp.get("heldout"),
            }
    return rules


def _boot(diffs: np.ndarray) -> tuple[float, float, float, float]:
    """mean diff, 95% CI, and one-sided p (how often a resampled mean is <= 0)"""
    idx = rng.integers(0, len(diffs), size=(N, len(diffs)))
    means = diffs[idx].mean(axis=1)
    lo, hi = np.percentile(means, [2.5, 97.5])
    p = float((means <= 0).mean())
    return float(diffs.mean()), float(lo), float(hi), p


def _paired(rules: dict, a: str, b: str, key: str) -> np.ndarray:
    """per-rule a-b where both arms have that number"""
    out = []
    for rec in rules.values():
        va, vb = rec.get(a, {}).get(key), rec.get(b, {}).get(key)
        if va is not None and vb is not None:
            out.append(va - vb)
    return np.array(out)


def main() -> int:
    src = Path(sys.argv[1]) if len(sys.argv) > 1 else Path("data/eval/results/comparison_test.json")
    if not src.exists():
        print(f"missing {src}; run `detectforge eval compare` first", file=sys.stderr)
        return 1
    rules = _load(src)

    print("arm gaps (paired over rules, mean a-b [95% CI], one-sided p that a<=b)")
    for key in ("overall", "heldout"):
        print(f"\n  {key} evasion resistance:")
        for a, b in (("adapted", "written"), ("adapted", "community"), ("written", "community")):
            d = _paired(rules, a, b, key)
            m, lo, hi, p = _boot(d)
            star = " *" if lo > 0 else ""
            print(f"    {a:9} - {b:9}  n={len(d):2}  {m:+.1%} [{lo:+.1%}, {hi:+.1%}]  p={p:.3f}{star}")

    print("\noverfit gap (tune - heldout, per arm, mean [95% CI]; CI above 0 = real overfit)")
    for arm in ARMS:
        d = np.array(
            [
                rec[arm]["tune"] - rec[arm]["heldout"]
                for rec in rules.values()
                if rec.get(arm, {}).get("tune") is not None and rec[arm]["heldout"] is not None
            ]
        )
        m, lo, hi, _ = _boot(d)
        star = " *" if lo > 0 else ""
        print(f"  {arm:9}  n={len(d):2}  {m:+.1%} [{lo:+.1%}, {hi:+.1%}]{star}")

    # is adapted's overfit different from written's?
    pair = [
        (rec["adapted"]["tune"] - rec["adapted"]["heldout"])
        - (rec["written"]["tune"] - rec["written"]["heldout"])
        for rec in rules.values()
        if all(
            rec.get(arm, {}).get(k) is not None for arm in ("adapted", "written") for k in ("tune", "heldout")
        )
    ]
    m, lo, hi, p = _boot(np.array(pair))
    print(
        f"\n  adapted overfit - written overfit  n={len(pair):2}  "
        f"{m:+.1%} [{lo:+.1%}, {hi:+.1%}]  p(<=0)={p:.3f}"
    )
    print(
        "\n* = 95% CI excludes 0. n is small; read these as direction + uncertainty, not p-hacked thresholds."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
