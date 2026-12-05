"""Additive deployment export (V2): package the original rule alongside an approved hardened rule.

Motivated by the finding that *replacing* a rule can regress its coverage on unseen disguises. Deploying
the hardened rule *alongside* the original never loses the original's coverage. Only a human-approved run
exports a hardened rule; a rejected or undecided run exports the original alone. Evaluated evasion
resistance is measured in-sample on the frozen corpus and is NOT an operational-safety guarantee.
"""

import json
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path

from detectforge.review import decisions
from detectforge.rules.convert import TARGETS, convert_rule
from detectforge.rules.parse import RuleError

LIMITATIONS = (
    "Evaluated evasion resistance is in-sample on the frozen corpus, not an operational-safety "
    "guarantee. Additive deployment increases rule count and alert-evaluation surface."
)


@dataclass
class PackageResult:
    trace_id: str
    technique: str
    mode: str  # "additive" (approved) or "original-only" (rejected/undecided)
    decision: str


def _convert_safe(rule_yaml: str, targets: list[str]) -> dict:
    out: dict = {}
    for t in targets:
        try:
            out[t] = convert_rule(rule_yaml, t)
        except RuleError as e:
            out[t] = {"error": str(e)}  # a rule that can't translate is recorded, not silently dropped
    return out


def export_additive(runs_dir: Path, out_dir: Path, targets: list[str] | None = None) -> list[PackageResult]:
    """Write one package per harden run. Approved -> original + hardened; otherwise original only.

    Never touches the source runs or rules; only writes under out_dir.
    """
    targets = targets or list(TARGETS)
    out_dir.mkdir(parents=True, exist_ok=True)
    results: list[PackageResult] = []
    for f in sorted(Path(runs_dir).glob("*.json")):
        if f.name.endswith(".review.json"):
            continue
        d = json.loads(f.read_text(encoding="utf-8-sig"))
        if not isinstance(d, dict):
            continue  # skip non-run json (plan/results lists)
        run = d.get("run")
        if not run or run.get("mode") != "harden":
            continue
        tid = run["trace_id"]
        original = run.get("original_rule_yaml") or ""
        hardened = run.get("final_rule_yaml") or ""
        hist = decisions(Path(runs_dir), tid)
        decision = hist[-1].decision if hist else "none"
        he = d.get("heldout_evaluation") or {}

        pkg = out_dir / tid
        pkg.mkdir(parents=True, exist_ok=True)
        (pkg / "original.yml").write_text(original, encoding="utf-8")  # original always preserved verbatim
        manifest = {
            "trace_id": tid,
            "technique": run.get("technique"),
            "decision": decision,
            "heldout_before": he.get("evasion_resistance_before"),
            "heldout_after": he.get("evasion_resistance_after"),
            "provenance": d.get("provenance"),
            "exported_at": datetime.now(UTC).isoformat(),
            "limitations": LIMITATIONS,
        }
        if decision == "approved" and hardened.strip():
            (pkg / "hardened.yml").write_text(hardened, encoding="utf-8")
            manifest["mode"] = "additive"
            manifest["deploy"] = "deploy BOTH original.yml and hardened.yml; alert if either matches"
            manifest["queries"] = {
                "original": _convert_safe(original, targets),
                "hardened": _convert_safe(hardened, targets),
            }
            mode = "additive"
        else:
            # not approved: the hardened rule is never written as deployable
            manifest["mode"] = "original-only"
            manifest["deploy"] = f"proposal not approved (decision={decision}); deploy original.yml only"
            manifest["queries"] = {"original": _convert_safe(original, targets)}
            mode = "original-only"
        (pkg / "manifest.json").write_text(json.dumps(manifest, indent=2), encoding="utf-8")
        results.append(PackageResult(tid, run.get("technique", ""), mode, decision))

    (out_dir / "index.json").write_text(json.dumps([r.__dict__ for r in results], indent=2), encoding="utf-8")
    return results
