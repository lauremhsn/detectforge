"""Post-hoc: deploy the hardened rule ALONGSIDE the original (alert if either fires). No model calls.

Union on unseen disguises = what the hardened rule catches + what it lost that the original caught.
False alarms of the pair = the hardened rule's + the ones it removed (the original still raises them).
"""
import glob, json, re, sys
from statistics import mean

MUT = re.compile(r"-(ins|sub|omi|reo|rec)\d+$")

def score(files):
    rows = []
    for f in files:
        d = json.load(open(f, encoding="utf-8")); r, h = d["run"], d.get("heldout_evaluation")
        if not h or not h["mutated_attacks"]:
            continue
        n = h["mutated_attacks"]
        lost = [i for i in h["lost_event_ids"] if MUT.search(i)]
        title = re.search(r"^title:\s*(.+)$", r["original_rule_yaml"], re.M)
        rows.append(dict(
            title=(title.group(1) if title else r["technique"])[:48], technique=r["technique"], n=n,
            before=h["evasion_resistance_before"], after=h["evasion_resistance_after"],
            union=h["evasion_resistance_after"] + len(lost) / n,
            fa_before=h["false_alarms_before"], fa_after=h["false_alarms_after"],
            fa_union=h["false_alarms_after"] + len(h["removed_false_alarm_event_ids"]),
        ))
    return rows

def report(name, rows):
    p = lambda x: f"{x:.0%}"
    print(f"\n== {name}: {len(rows)} runs")
    for x in rows:
        print(f"  {x['technique']:10} unseen {p(x['before'])} -> replace {p(x['after'])} | alongside {p(x['union'])}"
              f"  (n={x['n']}, FA {x['fa_before']}->{x['fa_after']} / alongside {x['fa_union']})  {x['title']}")
    if rows:
        tot = sum(x["n"] for x in rows)
        w = lambda k: sum(x[k] * x["n"] for x in rows) / tot
        print(f"  MEAN per run   : before {p(mean(x['before'] for x in rows))} | replace {p(mean(x['after'] for x in rows))} | alongside {p(mean(x['union'] for x in rows))}")
        print(f"  PER ATTACK     : before {p(w('before'))} | replace {p(w('after'))} | alongside {p(w('union'))}  ({tot} unseen disguise checks)")
        print(f"  runs worse than original: replace {sum(x['after'] < x['before'] for x in rows)} | alongside {sum(x['union'] < x['before'] for x in rows)}")
        print(f"  runs better than original: replace {sum(x['after'] > x['before'] for x in rows)} | alongside {sum(x['union'] > x['before'] for x in rows)}")

main = []
for f in glob.glob("data/snapshot/runs/*.json"):
    if not re.search(r"[0-9a-f]{32}\.json$", f): continue
    r = json.load(open(f, encoding="utf-8"))["run"]
    if r.get("mode", "harden") == "harden" and r["prompt_version"] == "harden-v7" and r["technique"] in ("T1003.002", "T1059.001", "T1047"):
        main.append(f)
report("MAIN test experiment (frozen, 3 rules x 3 runs)", score(sorted(main)))
sw = [f for f in glob.glob("data/runs/swapped_split/*.json") if re.search(r"[0-9a-f]{32}\.json$", f)]
report("SWAPPED split experiment", score(sorted(sw)))
