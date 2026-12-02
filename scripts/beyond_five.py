"""#135: disguise tricks beyond the five. Do hardened rules survive families the agent never tuned on?

The 5 transforms only touch command-line args. These three touch the binary or its path, so the agent
never saw them (caret/escape are already insertion, so they're left out):
- renamed_binary: the exe is renamed on disk (OriginalFileName stays) -> breaks rules that key on Image only;
- alt_path: same exe run from another directory;
- env_var: a Windows path written with an environment variable (%SystemRoot%).

Deterministic, reuses saved agent runs (no model calls), post-hoc: these events are NOT in the frozen
dataset. Scores community, normalized (input-fix), simple-hardener (rule-fix), adapted and written.

    df scripts/beyond_five.py --runs data/snapshot/runs
"""

import argparse
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "analysis"))

import yaml
from normalize_baseline import normalize
from simple_hardener import harden
from vm_rescore import agent_arm, mean

from detectforge.config import get_settings
from detectforge.eval import arms
from detectforge.events import load_events
from detectforge.reference.index import ReferenceIndex

GENERIC = "updater.exe"  # renamed-binary target


def _rename_binary(e):
    old = e.image.split("\\")[-1]
    new_img = e.image.rsplit("\\", 1)[0] + "\\" + GENERIC
    cmd = e.command_line.replace(old, GENERIC)
    bare = old.removesuffix(".exe")
    if cmd.lower().startswith(bare.lower() + " "):
        cmd = GENERIC + cmd[len(bare) :]
    return e.model_copy(update={"image": new_img, "command_line": cmd})  # OriginalFileName kept


def _alt_path(e):
    old = e.image.split("\\")[-1]
    new_img = "C:\\Users\\Public\\" + old
    return e.model_copy(update={"image": new_img, "command_line": e.command_line.replace(e.image, new_img)})


def _env_var(e):
    sub = lambda s: s.replace("C:\\Windows\\System32", "%SystemRoot%\\System32").replace(  # noqa: E731
        "C:\\Windows", "%SystemRoot%"
    )
    return e.model_copy(update={"image": sub(e.image), "command_line": sub(e.command_line)})


FAMILIES = {"renamed_binary": _rename_binary, "alt_path": _alt_path, "env_var": _env_var}


def _variants(attacks, fn, fam):
    # transform is a placeholder (not one of the 5); the family is tracked here, split is heldout (unseen)
    return [
        fn(b).model_copy(
            update={
                "event_id": f"{b.event_id}-{fam[:4]}",
                "base_id": b.event_id,
                "transform": "recoding",
                "split": "heldout",
            }
        )
        for b in attacks
    ]


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--runs", type=Path, default=Path("data/snapshot/runs"))
    ap.add_argument("--out", type=Path, default=Path("data/eval/results/beyond_five.json"))
    args = ap.parse_args()

    s = get_settings()
    data = s.data_dir
    selection = yaml.safe_load((data / "eval" / "selection.yml").read_text(encoding="utf-8"))
    selection = {**selection, "rules": [r for r in selection["rules"] if r["split"] == "test"]}
    index = ReferenceIndex.load(data / "sigmahq")
    base = load_events(data / "eval" / "base_events.jsonl")
    original = (
        base
        + load_events(data / "eval" / "mutations.jsonl")
        + load_events(data / "eval" / "benign_events.jsonl")
    )
    benign = [e for e in original if e.label == "benign"]
    wanted = {b for r in selection["rules"] for b in r["base_attacks"]}
    attacks = [b for b in base if b.event_id in wanted and b.label == "attack"]

    simple_index = ReferenceIndex(
        [
            r.model_copy(update={"rule_yaml": harden(r.rule_yaml)[0]})
            for r in index.rules
            if r.id in {x["id"] for x in selection["rules"]}
        ],
        index.release,
    )

    def caught(results):
        results = results if isinstance(results, list) else [results]
        return mean([r.overall_evasion_resistance for r in results])

    table: dict[str, dict] = {}
    for fam, fn in FAMILIES.items():
        fam_events = _variants(attacks, fn, fam)
        evset = fam_events + benign
        norm = [e.model_copy(update={"command_line": normalize(e.command_line)}) for e in fam_events] + benign
        adapted, _ = agent_arm(selection, index, original, evset, args.runs, s.model, "harden")
        written, _ = agent_arm(selection, index, original, evset, args.runs, s.model, "write")
        table[fam] = {
            "n": len(fam_events),
            "community": caught(arms.run_community_arm(selection, index, evset)),
            "normalized": caught(arms.run_community_arm(selection, index, norm)),
            "simple-hardener": caught(arms.run_community_arm(selection, simple_index, evset)),
            "adapted": caught(adapted),
            "written": caught(written),
        }

    cols = ["community", "normalized", "simple-hardener", "adapted", "written"]
    print(
        f"caught, by family (all {len(selection['rules'])} test rules), hardened rules never tuned on these\n"
    )
    print(f"{'family':16} {'n':>4}  " + "  ".join(f"{c:>15}" for c in cols))
    for fam, row in table.items():
        cells = "  ".join(f"{row[c]:>15.0%}" if row[c] is not None else f"{'n/a':>15}" for c in cols)
        print(f"{fam:16} {row['n']:>4}  {cells}")

    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(table, indent=2), encoding="utf-8")
    print(f"\nwrote {args.out}")


if __name__ == "__main__":
    main()
