# In a real SIEM: approved vs rejected rules in Kibana (Elastic Security)

DetectForge exports each rule as Elastic EQL. Here the rules run inside a real SIEM, not our matcher:
every approved and every rejected agent rule becomes a **Kibana detection rule** that runs on Kibana's
own schedule, and the alerts come from Elastic's detection engine, the way a SOC would see them.

```
docker compose -f docker-compose.siem.yml up -d      # Elasticsearch + Kibana 8.15.3, this machine only
df scripts/siem_demo.py --json data/eval/results/siem_demo.json
# then http://localhost:5601 → Security → Alerts (user elastic)
```

Every event carries what it really is in `event.dataset`, so the split can be filtered in Kibana's alert
search bar:

| Filter (KQL) | Shows |
|---|---|
| `event.dataset : "detectforge.normal_activity"` | false alarms on real normal activity |
| `event.dataset : "detectforge.attack"` | attacks caught |
| `event.dataset : "detectforge.lookalike"` | alerts on synthetic look-alikes |
| add `and kibana.alert.rule.tags : "approved"` (or `"rejected"`) | one rule set only |

**Data loaded** (2,624 process starts): the attack library and its disguises (1,078 attack events,
including the VM's own runs of those attacks), 58 synthetic look-alikes, and **1,488 real normal process
starts** recorded by Sysmon on the evaluation VM, including an admin session. In the VM records, a
command line that is one of our attacks counts as an attack (the same rule as `scripts/reviewer_check.py`);
everything else is real normal activity. Alerts are counted once per rule and event.

| Reviewer decision | Rules in Kibana | Rules alerting on real normal activity | Alerts on real normal activity |
|---|---|---|---|
| **Approved** | 46 of 50 | **1** | **1** |
| **Rejected** | 71 of 75 | **19** | **102** |

Source: `data/eval/results/siem_demo.json` (per rule: attacks, look-alikes, real normal activity).

In Kibana, filtered to real normal activity (`event.dataset : "detectforge.normal_activity"`):

| Approved rules | Rejected rules |
|---|---|
| ![1 alert](figures/siem_false_alarms_approved.webp) | ![102 alerts](figures/siem_false_alarms_rejected.webp) |

One rejected rule (*Inhibit System Recovery via bcdedit - Debug 2*) accounts for 62 of the 102; the other
18 rejected rules that fire on real activity account for 40.

**Honest reading.**
- The reviewer's decisions hold in a real SIEM: rules a person rejected raise 102 false alarms on everyday
  activity, while the approved ones raise 1. That one comes from *Registry Save or Export of Sensitive System Hives*,
  on a single command in the admin session (`reg.exe query HKLM\SYSTEM\...\EventLog\Security /v MaxSize`:
  a read-only query that the rule takes for a hive export).
- Every pushed rule also fired on attacks: no approved rule is silent in the SIEM.
- **8 rules could not be pushed** (4 approved, 4 rejected): their regexes use features Elastic's EQL can't
  run (`\b`, `\x`, `\u`, inline flags), and one rejected rule has a duplicated condition that YAML would
  silently drop. The 4 approved ones passed the deployability check when they were reviewed, before that
  check covered EQL; it does now and would send them back. They need rewriting before they go to Elastic.
- Alert counts on attacks (1,143 vs 3,125) are rule × event pairs and are not comparable across the two sets,
  because the sets differ in size and technique mix. The comparison that matters is the false alarms.
- Local, single-node Elastic with time-shifted replayed events: this shows the rules run and behave in the
  SIEM, not a production deployment.
