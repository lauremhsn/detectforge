# The hard-negative dataset

Hard negatives are benign commands that look like an attack — a legitimate use of the same binary the
attack abuses. They exist to measure a rule's **precision**: a good rule catches the attack and its
disguises without firing on these. This doc covers what they are, where they come from, how they're
labeled and split, and how to rebuild them. Design rationale and open gaps are in `limitations.md`
(L1–L3) and `decisions.md`; this doc is sources, provenance and labeling.

## Two classes

| Class | Definition | How it's scored |
|---|---|---|
| **A — over-breadth near-miss** | A legit use of the same binary with a *different action or target*, visible on the command line (reading a key vs dumping a hive, a local file vs a URL). A precise rule should **not** fire. | This is the false-alarm metric. A rule that fires on a class-A event is too broad. |
| **B — inherent ambiguity** | A benign command that *can't* be told apart from the attack by command line alone (a real `curl` file download, an admin clearing an event log). | Reported **separately** and never counted as a rule being too broad — no command-line rule could avoid it. |

Both classes are benign events; the split is about what a false alarm on them *means*.

## Tune / held-out split

Each entry is `split: heldout` (default) or `split: tune`.

- **held-out** — used to measure precision. The agent and gate never see these while hardening.
- **tune** — a disjoint class-A near-miss per technique the agent *does* see during hardening, so it
  learns "benign exists" and the gate can check tuning false alarms. Tune and held-out never share a
  command.

All `tune` entries are class A; all class B are held out. This split is the fix recorded as L1 — before
it, every hard negative was held out, so the gate's "0 false alarms" went untested during tuning.

## Counts

19 techniques (ATT&CK IDs). 18 have class-A negatives; T1003.001 has only a class-B (a PID-based dump
that command line can't disambiguate).

| | Count |
|---|---|
| Class A (over-breadth) | 52 — 18 `tune`, 34 held-out |
| Class B (ambiguous) | 6 — all held-out |
| **Total** | **58**, ~3 per technique |

Few per technique by design (L3): a per-rule false-alarm rate rests on 1–3 events, so it's reported as
noisy, and the everyday look-alikes below add a broader post-hoc check.

## Sources and provenance

- **All commands are invented** legitimate uses of the binary each rule watches — a real admin or app
  action that shares the executable but differs from the attack. Nothing is copied from a live system.
- **Placeholders only.** The user is always `analyst` (matching the base events); every path, hostname,
  product code and registry value is fabricated. No real personal or machine data appears anywhere in the
  set.
- **Class B and the extras lean on SigmaHQ's own notes.** Where a rule's SigmaHQ `falsepositives:` field
  names a real benign case ("backup software", "software installers", "legitimate administration"), that
  case is turned into one concrete command — e.g. `vssadmin delete shadows /all /quiet` (backup
  maintenance), `reg add …\Run …OneDrive` (installer autorun), `wevtutil cl Application` (admin log
  maintenance). The provenance for each is in the `note:` on the entry.
- **Labeling is checked, not asserted.** `scripts/label_agreement.py` re-labels every command blind (class
  A vs B, without the YAML's own labels or notes) and reports inter-rater agreement against the dataset,
  so the A/B calls aren't just the author's.

## Files

| File | What it is |
|---|---|
| `data/eval/hard_negatives.yml` | **Source of truth.** Per-technique entries: `cmd`, `class` (A/B), `note` (provenance/reason), `split` (tune/heldout). A header comment on each technique names the rule and the attack it mirrors. |
| `src/detectforge/dataset/hard_negatives.py` | Loads the YAML and builds `Event`s. Derives `image`/`parent_image` from the command's leading token; sets `label=benign`, `transform=none`, the `technique`, the `split`, and an event id `<technique>-n{a,b}{n}`. |
| `data/eval/benign_events.jsonl` | **Class A, materialized** (52 events). Loaded by the harness and nearly every post-hoc script as the false-alarm set. |
| `data/eval/benign_ambiguous.jsonl` | **Class B, materialized** (6 events). Kept apart so ambiguous benigns never count against a rule. |
| `data/eval/extra_lookalikes.yml` | 29 everyday legit commands **outside** the frozen corpus (see below). |

The two `.jsonl` are generated, not hand-edited. Rebuild them from the YAML with:

```
detectforge dataset negatives
```

which writes `benign_events.jsonl` (class A) and `benign_ambiguous.jsonl` (class B) and prints the counts.

## The extra look-alikes (out-of-corpus)

`data/eval/extra_lookalikes.yml` holds 29 everyday commands (reading a SYSTEM value, removing an old
service key, a `systemstatebackup`) found while reviewing agent rules. They're kept **out** of the event
files on purpose: those files' hash is part of every run's setup key, so adding to them would change the
frozen results. Instead they serve as two checks reported apart from the evaluation:

- the Review page's extra false-alarm check (`src/detectforge/ui/lookalikes.py`),
- a post-hoc stress check (`scripts/stress_check.py`) that re-scores every saved rule.

Each entry records the `technique` it resembles, the `binary`, and a `why` (why it's benign). They are all
clear class A — a different action or target than the attack; ambiguous look-alikes are deliberately left
out. Results are in `report/results.md` (community rules fire on none; approved agent rules on none).

## How the set is used

- **Precision / false-alarm rate** (`eval/metrics.py`): the share of class-A events a rule fires on,
  reported per rule and as the held-out false-alarm rate in the results (e.g. 0.0016 for community and
  adapted arms).
- **The gate** checks tuning false alarms on the `tune` negatives during hardening.
- **Post-hoc scripts** load `benign_events.jsonl` as the normal-activity set when re-scoring saved runs —
  the audit, memorization probe, VM rescore, real-logs eval, simple-hardener and normalize baselines,
  stacked and beyond-five disguises.

## Known limits

See `limitations.md`: L1 (tune/held-out split, fixed), L2 (hard negatives don't trip community rules — the
extras partly address this), L3 (few per technique, so per-rule rates are noisy).
