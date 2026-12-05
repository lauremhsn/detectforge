# Report section: Results

Draft text for the final report. Every number comes from the test split, run once after the
hardening prompt (harden-v7) and the writing prompt (write-v2) were frozen; nothing was changed
in response to these results. Sources: `data/eval/results/arm1_community.json`, the saved runs (`detectforge export`),
`docs/limitations.md`.

---

## Setup in one paragraph

18 test rules (14 techniques) from SigmaHQ, replayed against attack command lines and their
mutations (the five Uetz transforms) plus legitimate look-alike commands. Mutations are split by
type: the agent tunes on **substitution and reordering** and is scored on the types it never saw,
**omission, insertion and recoding** ("unseen variations" below). Each configuration ran 3 times
on one free model (Nemotron Ultra via OpenRouter, Gemma as the fallback). A rule whose attacks
have no unseen mutation type has no unseen score: it is reported as n/a, never as 0% or 100%, and
left out of means.

## Arm 1: community rules as published

| | Value |
|---|---|
| Test rules with unseen variations | 15 of 18 |
| Unseen variations caught, mean per rule | **82%** |
| All variations caught, mean (dev + test, 27 rules) | 82% |
| By type (27 rules) | omission 100%, reordering 100%, substitution 77%, insertion 73%, recoding 0% |
| Rules evaded by at least one type (27 rules) | 10 |

Community rules are strong against omission and reordering, and weak against insertion,
substitution and recoding, which is the pattern Uetz et al. report.

## Arm 2: the same rules after agent hardening (the headline)

The agent hardens a rule only when it misses some tuning variation. **3 of the 18 test rules**
qualified; the other 15 already catch every tuning variation or have none to learn from, so DetectForge
keeps them unchanged. Arm 2 is therefore reported two ways:

| View | What it measures | Rules | Unseen variations caught |
|---|---|---|---|
| **System view** (vs Arm 1) | What a team gets from DetectForge: the hardened version where the agent worked (mean of its 3 runs), the community rule unchanged elsewhere | 15 test rules with unseen variations | **82% → 86%** |
| **Agent effect** | What the agent's work did, on the rules it worked on | 3 rules, 9 runs | **50% → 72%** |

The system view is diluted on purpose: 12 of the 15 rules weren't touched, because there was nothing
the agent could see to improve. Scoring those as "no rule" would punish the system for correctly
leaving them alone; scoring only the 3 would hide that most rules didn't need it. A rule that should
have a run but has none (an outage, a crash) is reported as missing, never filled in.

**Confirmed by the three-arm runner** (`detectforge eval compare`, test rules only; it counts each
disguised attack once instead of averaging per rule, and scores all 3 runs of each rule):

| | This report (mean per rule) | Runner (per attack) |
|---|---|---|
| Community rules, unseen variations | 82% | 83% |
| System view (Arm 2), unseen | 86% | 88% (all variations: 94%, runs 91–95%) |
| Agent effect on the 3 rules it hardened, unseen | 50% → 72% | 36% → 73% |
| Written rules (Arm 3), unseen | 78% | 76% (all variations: 83%, runs 70–95%) |

Both ways of counting tell the same story. The agent effect must be read on unseen variations: on the
tuning variations it was fitted to, the same 3 rules went 15% → 100%, which is why a lift computed over
all variations (25% → 88%) overstates it.

| Rule | Runs | Unseen, before → after (per run) | Mean after | New false alarms |
|---|---|---|---|---|
| Dumping of Sensitive Hives Via Reg.EXE (T1003.002) | 3 | 0→100, 0→100, 0→0 | 67% (spread 47) | 0 |
| Suspicious Execution of PowerShell with Base64 (T1059.001) | 3 | 50→50 (×3) | 50% (spread 0) | 0 |
| Process Creation Attempt via Wmic.EXE (T1047) | 3 | 100→100 (×3) | 100% (spread 0) | 0 |
| **Mean over the 3 rules** | 9 | **50% → 72%** | | **0 of 9 runs** |

- All 9 runs passed the quality checks, and none added a false alarm on unseen legitimate commands.
- By type: insertion went from 0% to 57%. Omission was already 100% and stayed there.
- **Honest reading:**
  - One rule gained everything in 2 of 3 runs and nothing in the third, which shows the run-to-run spread of a free model.
  - One rule gained on the tuning types but not on the unseen ones: the agent fixed what it saw.
  - One rule was already fully robust on unseen types.
- The 72% rests on 3 rules. Present it as evidence that hardening can work, not as a general rate.
- **The gain came with over-breadth that the data didn't show.** The two T1003.002 runs that reached 100% did it by matching any `reg` verb on `HKLM\SAM|SYSTEM|SECURITY`.
  - Checked by hand on four everyday administrator commands (`reg query HKLM\SYSTEM\…`, `reg query HKLM\SECURITY\Policy`, `reg add HKLM\SYSTEM\…\Lsa …`, `reg delete HKLM\SYSTEM\…\Services\…`), both fire on all four. The community rule fires on none, and neither does the third run, which gained nothing on unseen variations.
  - The data has no such look-alike, so neither the gate nor the "0 new false alarms" figure could see it. The same happens with one written rule (Arm 3).
  - This is the trade-off Uetz et al. describe: a rule made harder to evade tends to fire on more. It's why a human approves every change.

### A gap that tuning variations don't show

Three test rules were skipped because they catch every tuning variation, or have none to learn from. On the unseen types they still miss a lot:

| Rule | Tuning | Unseen |
|---|---|---|
| Suspicious Download Via Certutil.EXE | 100% | 50% |
| PowerShell Download Pattern | 100% | 67% |
| File Download Via Bitsadmin | n/a | 62% |

A team that tested only with the variations it already knows would call these rules covered. This supports the project's premise (a rule existing is not coverage) and is a limitation of selecting rules by tuning score (L18).

## Arm 3: rules written by the agent, the technique's community rules hidden

54 runs (18 rules × 3), one more redone after a model outage. Reported as two subsets (L4b),
because 6 test rules have no tuning variation, so their rule is written from the base attacks alone.

| Subset | Runs | Passed the checks | Runs scored on unseen | Unseen caught, mean | Runs with new false alarms (unseen legit) | Model calls / run | Time / run |
|---|---|---|---|---|---|---|---|
| With tuning variations | 36 | 28 (78%) | 33 | **72%** | 0 | 12.0 | 2.4 min |
| Zero-shot | 18 | 17 (94%) | 12 | **95%** | **4** | 9.0 | 1.3 min |
| All written | 54 | 45 (83%) | 45 | **0% → 78%** | 4 | 11.0 | 2.0 min |

- **Zero-shot is not better at writing.** Its unseen variations are mostly omission (45 of 60), the easiest type. On insertion the two subsets are close: 67% zero-shot, 61% with variations.
- **Zero-shot rules raise false alarms the gate couldn't catch.** All three zero-shot rundll32 rules fire on the same legitimate command, which they never saw, and one zero-shot sc.exe rule fires on another. With no tuning look-alikes, the gate has nothing to test them on. With variations: 0 of 36 runs raise one.
- **The weakest technique is log tampering (T1685.001, auditpol and wevtutil).** 4 of its 6 written rules passed the checks yet catch 0% of unseen variations.
- **Recoding:** 3 unseen recoded attacks, none caught by any arm. Too few to report as their own bar (L4).

### Why written rules fail (54 runs; a run can have several causes)

| Cause | Runs |
|---|---|
| Catch less than 80% of unseen variations | 16 |
| Ran out of model calls (15 per run) | 7 |
| False alarms on tuning look-alikes (blocked by the gate) | 4 |
| Fire on unseen legitimate commands | 4 |
| Case-sensitive regexes on case-insensitive Windows fields (blocked) | 3 |
| Copied look-alike Unicode dashes from the attacks (blocked) | 2 |
| Miss some of the unmutated attacks (blocked) | 2 |
| An exclusion an attacker can add for free (blocked) | 1 |

The main failure is **generalizing to unseen evasion types** (16), not gate-level mistakes. Every
mistake the gate can see (case, copied characters, bypassable exclusions, false alarms on tuning
look-alikes) was blocked before reaching a reviewer. The dev ablation below tests the budget limit (7): more
calls turn those runs into passes but don't raise the unseen score.

### Did the fixes remove the mistakes? (remaining frequency on the final prompts)

Each failure found on dev runs led to a prompt change, a gate check, or both. Counting the gate's
refusals in every saved transcript (`scripts/refusal_trend.py`, no model calls):

| Final prompt (dev and test runs) | Runs | Runs with a refused submission | Most refused checks |
|---|---|---|---|
| harden-v7 | 17 | 8 (47%) | case-sensitive regex 4, copied look-alike characters 3 |
| write-v2 | 108 | 54 (50%) | case-sensitive regex 36, false alarms 17, copied characters 9 |

**The prompt fixes didn't make these mistakes go away; the code checks are what stopped them.** The
agent still writes case-sensitive regexes and copies look-alike characters about as often as before the
prompt told it not to. Every such submission was refused with the reason, and the agent then fixed it
(on the test split, 29 of the 34 runs with a refusal ended with an accepted rule), so the cost is extra model calls, not a bad rule. Earlier prompt
versions can't be compared directly: each had a handful of runs, and the gate gained checks over time.
That's why we moved every check we could from the prompt into code (docs/decisions.md #4).

## Arm 2 vs Arm 3

| | Hardened | Written |
|---|---|---|
| Starting point on unseen variations | 50% (the community rule) | 0% (no rule) |
| After | 72% | 78% |
| Passed the checks | 9 / 9 | 45 / 54 |
| Approved by the reviewer | 7 / 9 | 27 / 54 |
| New false alarms on unseen legitimate commands | 0 / 9 runs | 4 / 54 runs |
| Model calls / run | 8.0 | 11.0 |
| Time / run | 5.4 min | 2.0 min |

The two "after" numbers are not on the same rules, so don't compare them as a ranking. The
fair comparison is the one each arm was built for:
- **Hardening:** raises an existing rule without adding measured false alarms, though a reviewer still rejected 2 of 9 for over-breadth.
- **Writing:** covers a technique from nothing, but more of its rules need rejecting: 27 of 54 after review against the stated policy.

## Statistical significance (is the gap real?)

The arm gaps and the overfit gap were point estimates. We bootstrap over **rules** (the independent unit
— mutations of one base command are correlated, so resampling events would overstate significance),
paired across arms, 20,000 resamples. Source: `analysis/significance.py` on `comparison_test.json`.

| Comparison (unseen, paired over rules) | n | Mean diff [95% CI] | one-sided p |
|---|---|---|---|
| hardened − community | 15 | +6.7% [0.0, 20.0] | 0.35 |
| hardened − community (all variations) | 16 | **+11.5% [0.0, 27.1]** | **0.035** |
| written − community (all variations) | 16 | +4.8% [−11.6, 23.5] | 0.30 |
| hardened − written (all variations) | 16 | +6.6% [−0.9, 16.7] | 0.054 |

Overfit gap (tune − held-out, per arm):

| Arm | n | Mean gap [95% CI] |
|---|---|---|
| community | 11 | +0.0% [−15.2, 15.2] — clean control |
| hardened | 11 | +12.1% [0.0, 25.8] — borderline |
| **written** | 11 | **+25.3% [4.1, 50.0]** — significant overfit |

**Honest reading.** The defensible claims are: over **all** disguises, adapting improves community rules
(p = 0.035, CI excludes 0), but that includes the disguise types it tuned on: on **unseen** disguises alone the gain is a trend (p = 0.35), and after human review no approved test rule gained (REPORT.md §2); writing from scratch **does not** reliably beat the community baseline
(p = 0.30); and writing **significantly overfits** the tuning variations while the community baseline
does not. Hardened trends above written but at n ≈ 15 rules we **cannot** call it significant (p = 0.054)
— report it as a trend, not a win. n is small throughout; the CIs are wide on purpose.

## Could a simple script do it? (a simpler design on the same cases)

An agent is only worth its cost if a fixed recipe can't do the job. The recipe we compared against applies
the two fixes SigmaHQ maintainers themselves use against command-line tricks, to every rule, with no
model: `windash` on command-line options (`/x` also matches `-x` and dash look-alikes), and program names
in the command line without `.exe`. It is scored with the same harness on the same frozen test rules
(`scripts/simple_hardener.py`, post-hoc, no model calls; counted per attack, like the three-arm runner).

| Test split, 18 rules | Unseen | Tuning | Insertion | Omission |
|---|---|---|---|---|
| Community, as published | 83% | 82% | 70% | 100% |
| Simple script (changed 6 rules) | 83% | 89% | 70% | 100% |
| Agent (Arm 2) | 88% | 100% | 81% | 100% |
| **The 3 rules the agent hardened:** community | 36% | 15% | 0% | 100% |
| simple script | 36% | 46% | 0% | 100% |
| agent | 73% | 100% | 57% | 100% |

- **The script fixes what it was designed for and nothing else.** It catches more option swaps (tuning
  15% → 46% on the hard rules), but gains nothing on unseen disguises: inserted characters
  (`schtasks /"create"`) stay at 0%. There is no fixed list of characters to allow; the agent got there by
  rewriting the rule around what every variant keeps.
- **Neither adds false alarms** on the 29 everyday look-alike commands outside the dataset.
- **What it means for the design:** the cheap fixes should be applied anyway, and could run before the
  agent to save model calls; the agent earns its cost only on the rules a recipe can't fix. Recoding has
  a single mutation in the test split, so the table leaves it out.

## A second cheap baseline: normalize the input (no model)

`simple_hardener.py` rewrites the *rule*. The other cheap defense is to rewrite the *input*:
canonicalize the command line (strip quotes/carets/zero-width, map dash look-alikes and `/x`→`-x`),
then match the unchanged community rule. Source: `analysis/normalize_baseline.py`, `analysis/plot_arms.py`
(figure `four_arms.png`). Counted per attack, like the three-arm runner.

| Arm | Overall | Insertion | Substitution | Held-out | False-alarm rate |
|---|---|---|---|---|---|
| community | 82% | 70% | 80% | 83% | 0.0016 |
| **normalized** | **87%** | 86% | 85% | 87% | 0.0016 |
| hardened | 94% | 81% | 100% | 88% | 0.0016 |
| written | 83% | 62% | 89% | 76% | 0.0022 |

**Honest reading.** Normalization recovers a lot for free — insertion 70% → 86% — at **no added
false-alarm cost**. Adapting still wins overall (94% vs 87%), so the agent learns more than a canonicalizer
does. But **writing from scratch (83%) loses to the 20-line normalizer (87%)** — concrete evidence that
hardening an existing rule beats writing a new one. Normalization is not free of risk: on alternate-path
and env-var families (below) it dips *below* community (94% vs 100%), because canonicalizing an input can
turn it into a form the literal rule no longer matches. The two cheap baselines are complementary —
normalize (input) handles insertion, simple-hardener (rule) handles substitution and the dropped `.exe`.

## Human review

The reviewer's policy (stated in the decisions file, the same for every run):
- **Hardened:** approve if the rule passed the checks and adds no false alarm.
- **Written:** approve if the rule passed the checks, raises no false alarm on unseen legitimate commands, and catches at least 80% of unseen variations, or has none to measure and is tightly scoped on reading.

A third rule, for both arms: reject a rule that fires on everyday legitimate commands checked by hand, even when they aren't in the benign set.

Result: **34 of 63 approved** (7 of 9 hardened, 27 of 54 written) and 29 rejected, plus 1 outage
run rejected as unusable.

Review also caught two things the gate couldn't:
- **A written rule that requires both `Image` and `OriginalFileName`:** it would stay silent on logs without the second field, so it was rejected.
- **Three rules that fire on everyday `reg query`, `reg add` and `reg delete` commands:** two hardened, one written, all found by testing four hand-written administrator commands. All three were rejected, so 2 of the 3 hardened runs that gained on unseen variations were not approved.

The second shows the limit of a fixed set of look-alike commands. It is suggested as an
addition to the held-out benign set, re-scored on the saved rules without re-running the agent.

## Cost and time

- **Cost: $0.** Free models only (L16). The binding constraint is the provider's daily request limit, 1,000 calls.
- **Model calls per run:** 8.0 hardened, 11.0 written.
- **Time per run, dominated by free-tier response time:** about 5 minutes hardened, 2 minutes written.
- **Tokens (measured, test split):**

  | | Input / run | Output / run | Approved rules | Tokens per approved rule (in + out) |
  |---|---|---|---|---|
  | Hardened | 53.6k | 13.7k | 7 of 9 | 69k + 18k |
  | Written | 63.7k | 5.7k | 27 of 54 | 127k + 11k |

- **What it would cost on a paid model (L16).** These are illustrative tiers, not vendor quotes: a small model at $0.25 / $1.25 per million input / output tokens, and a large one at $3 / $15. Replace them with a provider's current prices.

  | | Small model | Large model |
  |---|---|---|
  | One hardening run | $0.03 | $0.37 |
  | One approved hardened rule (all runs ÷ approved) | $0.04 | $0.47 |
  | One written run | $0.02 | $0.28 |
  | One approved written rule | $0.05 | $0.55 |

  Even on a large model, an approved rule costs well under a dollar. Against an engineer's time to write and test dozens of variations by hand, model cost isn't the constraint; reviewer time is.

- **Where the constraint changes the recommendation.**
  - *Free tier (what we ran):* the daily request limit (about 1,000 calls, roughly 100 hardening runs)
    is what bounds us. So: run the free mechanical fixes first, harden only rules that miss something,
    and stop at 3 runs per rule.
  - *Paid model:* cost stops mattering, and reliability becomes the limit. One rule scored 100%, 100%
    and 0% across its three runs, so we'd spend the money on more runs per rule and give the reviewer
    the best of them, not on a bigger model first.
  - *Latency* (about 5 minutes per hardening run) only matters for a live demo. In a team's workflow
    the run happens before a person reviews it, and review takes longer than the run.

## Dev ablation: model-call budget for writing

Run on the dev split only (9 rules, 2 runs each, so 18 runs per budget), after the test split was done. The question:
does a larger budget turn the "ran out of calls" failures into passes, and does it help on unseen
variations?

| Budget | Passed the checks | Failures from the budget | Unseen caught, mean (16 runs) | Runs with new unseen false alarms | Model calls in total |
|---|---|---|---|---|---|
| 15 (frozen) | 10 / 18 | 8 | 77% | 4 | 212 |
| 25 | **17 / 18** | 0 | 71% | 2 | 216 |

- **More calls buy passes, not generalization.** At 15 calls, every failure was the budget running out. At 25, 17 of 18 passed, at about the same total cost, because runs that pass stop early.
- **The unseen score did not rise:** 71% vs 77%, within the run-to-run spread on 16 runs. The extra calls let the agent satisfy the checks on what it can see, which says nothing about what it can't (L11).
- **The test split stays at 15 calls.** Choosing a budget because it scores better on test would tune on test data. This ablation is reported next to the main result, never in its place.

## Do the disguised attacks still work? (Windows VM check)

The whole evaluation assumes each disguise does what the original command does. We checked that on
Windows 11 Enterprise in an offline VM (`scripts/vm/behavior_check.ps1`). Every one of the 176 attack
disguises was run next to its original, with the exact logged command line (no shell in between). Where
the attack leaves a trace, the script checked for it: a scheduled task created, a registry hive saved, a
Run key written, a service created, audit policy or boot settings changed, a process started.

| Result | Disguises |
|---|---|
| **Attack effect confirmed** for both original and disguise | **69 of 69** with an effect check |
| Same outcome as the original (exit code only, weaker evidence) | 69 |
| **Doesn't work:** curl given `/k` or a Unicode dash (`‐k`, `‒k`, `―k`) instead of `-k` | **16** |
| Inconclusive: the original itself did nothing offline (missing payload, needs a network) | 22 |

- **Every disguise we could check for its effect keeps the attack**, across insertion, substitution,
  omission and reordering, on 7 techniques.
- **16 curl disguises don't.** The disguise engine gave curl Windows-style option prefixes, but curl only
  accepts `-`; it reads `/k` as a web address and exits with "bad URL". Those 16 commands download nothing,
  so they aren't attacks.
- **They don't touch the headline.** All 16 are substitutions, which are tuning disguises. Re-scored
  without them (`scripts/vm_rescore.py`), every unseen number is unchanged: community 83%, system view
  88%, written 76%, and 36% → 73% on the rules the agent hardened. Only tuning scores move (community 82%
  → 76%, written 90% → 96%), so the agent was asked to catch a few "attacks" that weren't real.
- **Reproduced:** a second run on a fresh snapshot (with Sysmon recording) gave the same answer: every
  disguise with an effect check that could run kept the attack (64 of 64; `wmic` wasn't installed that
  time, so its 9 were inconclusive), and the same 16 curl disguises failed. Stacked disguises: 81 of 81
  kept the attack where checkable; 8 broke a base64 payload (see Stacked disguises).
- **What we'd change:** the disguise engine should only give an option prefix to programs that accept it.
  The data stays frozen for this evaluation; the finding is reported, not patched in.

## VM verification recorded per event (#24)

The VM behavior-check verdicts (`vm_results.jsonl`) are recorded as a per-event flag in a side artifact
(`verified.json`), leaving the frozen events byte-identical so the committed runs still match. Source:
`scripts/record_verified.py`.

| | Count |
|---|---|
| Events (66 base + 176 mutations) | 242 |
| Verification recorded | 235 |
| Verified — disguise keeps the attack | 178 |
| **Not verified — disguise broke the attack** | **20** |
| Inconclusive | 37 |

**Honest reading.** 20 mutations do not actually carry out the attack: a "disguise" that breaks the
attack is not an evasion. They are flagged, but **every score in this document still includes them**
(the events and runs are frozen). They can move a score either way: a broken disguise a rule misses lowers
its evasion resistance, one it catches raises it. Re-scoring with them excluded is future work.

## Stacked disguises (several tricks at once)

Every disguise in the dataset uses one trick; real attackers combine them. `scripts/combined_disguises.py`
runs the same disguise engine again on an already-disguised test command, stacking two or three different
tricks (262 commands: 141 with two, 121 with three; curl's option-prefix substitution left out, per the VM
check). A stack counts as unseen if it contains any trick the agent never tuned on. The saved runs are
scored as they are, with no new model calls; post hoc, and not part of the frozen dataset.

| Unseen stacked disguises caught | All 18 test rules | The 3 rules the agent hardened |
|---|---|---|
| Community rules as published | 66% | 14% |
| The no-agent script | 68% | 29% |
| **Agent-hardened** | **72%** | **64%** |
| Written from scratch | 58% | |

- **The hardening carries over to combinations it never saw:** on the rules it changed, 14% → 64%, a
  lift close to the single-trick one (36% → 73%), and more than twice the script's.
- **Stacking hurts everyone:** each arm catches less than on single tricks; a rule has to survive every
  trick in the stack.
- **No extra false alarms:** held-out false-alarm rate 0.16% for community and agent rules alike (0.22%
  for written rules).
- **Limit:** these are stacks of the same five tricks, not new kinds of trick.
- **The VM check (below) found 8 stacks that don't work:** inserting characters inside a PowerShell
  `-EncodedCommand` payload breaks the base64, so PowerShell refuses it. The other 81 stacks with an effect
  check kept the attack. The table above still counts the 8; the real-logs scoring leaves them out.

## Generalisation beyond the five tricks (#135)

Do the hardened rules survive disguise families the agent never tuned on? Three families that touch the
binary or its path, none of them a Uetz transform (caret/escape already count as insertion): a renamed
binary (OriginalFileName kept), the same binary from an alternate path, and a path written with an
environment variable. Source: `scripts/beyond_five.py` → `beyond_five.json`. Caught, all 18 test rules:

| Family | community | normalized | simple-hardener | hardened | written |
|---|---|---|---|---|---|
| renamed_binary | 82% | 76% | 82% | **84%** | 79% |
| alt_path | 100% | 94% | 100% | 100% | 97% |
| env_var | 100% | 94% | 100% | 100% | 97% |

**Honest reading.** Adapting generalises best-or-tied on every new family — hardening carries beyond the
five tricks it was tuned on. Only **renamed_binary** stresses the rules at all: `OriginalFileName` is the
lifeline (the agent was told to key on it), so only rules leaning on `Image` alone break. alt_path and
env_var are near-fully caught by everyone, because process-creation rules key on `Image|endswith`, which
survives a new directory or `%SystemRoot%`.

## On real Windows logs (Sysmon in the VM)

So far every score came from events we wrote down as JSON. Here the events come from Windows itself. In
the offline Windows 11 VM, with Sysmon installed, we ran the behavior check on the single disguises and
on the stacked ones, then used the VM for a while (Explorer, Notepad, Settings, Edge, and admin commands
such as `systeminfo`, `schtasks /query`, `reg query`, `bcdedit /enum`). `scripts/vm/export_sysmon.ps1`
exported every process start (2,269 records), and `scripts/real_logs_eval.py` scored the saved rules on
them: an attack is a record whose command line exactly matches one of ours; everything else is normal
activity. Disguises the VM showed don't do the attack (16 curl, 8 broken base64, 1 that timed out) are
left out. No model calls; post hoc.

**Our events match what Windows logs.** Every disguised command that started (287 of 287) appears in
Sysmon with exactly the command line our data assumes, quotes, carets and look-alike letters included.
The 16 that never started are `wmic` (not installed in that VM snapshot) and `MpCmdRun` (not on the path).

| Unseen disguises caught, on real Sysmon records | Single tricks | Stacked tricks | Single, the 3 rules the agent changed | Stacked, those 3 rules |
|---|---|---|---|---|
| Community rules as published | 81% | 68% | 12% | 0% |
| The no-agent script | 81% | 70% | 12% | 18% |
| **Agent-hardened** | **88%** | **73%** | **62%** | **55%** |
| Written from scratch | 74% | 59% | | |

- **The headline holds on real logs:** 81% → 88% across the test rules (83% → 88% on our events), and on
  the rules the agent changed, 12% → 62% for single tricks and 0% → 55% for stacked ones. Fewer of the
  changed rules' attacks ran here (no `wmic`), so those percentages rest on fewer commands than the main
  result.
- **Normal activity: no rule fired on Windows or on any application** (676 records). Every alert on the
  757 commands started from PowerShell or cmd came from one community rule, *Suspicious Eventlog Clearing
  or Configuration Change*, on 13 `wevtutil cl` / `wevtutil sl` commands that really do clear or change an
  event log (12 were the check's own clean-up); flagging those is what the rule is for. The agent's
  hardened and written rules added no alert of their own.
- **All 50 approved agent rules** (dev and test) fire on nothing in the 1,433 normal records.
- **Limit:** one VM and about an hour of activity, not a production network: it shows the rules don't
  misfire on ordinary Windows, not what alert volume a real team would see.

## Were the reviewer's decisions right? (real logs)

The reviewer rejected rules that passed every automatic check, judged against a few hand-written admin
commands. `scripts/reviewer_check.py` checks those decisions on Windows's own records: every rule that
reached a reviewer (its final version) is scored on the 1,433 normal process starts Sysmon logged in the
VM (attacks left out), grouped by the reviewer's latest decision. No model calls; post hoc.

| Reviewer's decision | Rules | Fire on normal activity | Alerts |
|---|---|---|---|
| Approved | 50 | **0** | 0 |
| Rejected | 54 | 5 | 5 |
| Not reviewed (dev leftovers) | 7 | 1 | 1 |

- **No approved rule fires on real normal activity.** Two rejected rules (and one never reviewed) fire on
  `reg query HKLM\Software\Microsoft\Windows\CurrentVersion\Run`, an everyday read of the Run key.
- **The other 3 rejected rules fire on `wevtutil cl`,** which really clears an event log (the VM check's
  own clean-up). That alert is correct; those rules were rejected for other reasons (missed disguises).
- **Limit:** that VM session didn't include the `reg query HKLM\SYSTEM\…` / `HKLM\SECURITY\…` commands
  behind the over-breadth rejections, so this table can't confirm those. The admin session below does.

### Admin session in the VM

`scripts/vm/admin_session.ps1` ran 34 routine admin commands in the VM (reading and maintaining the
`HKLM\SYSTEM`, `SECURITY` and `SAM` hives and the Run keys, a scratch service key and scheduled task
created and removed, listing services, event logs, audit policy, boot settings and shadow copies, and
everyday LOLBin use), with a fresh Sysmon log. Every reviewed rule was scored on the 55 process starts it
logged (`data/eval/results/reviewer_check_admin.json`):

| Reviewer's decision | Rules | Fire on admin work | Alerts |
|---|---|---|---|
| Approved | 50 | **2** | 2 |
| Rejected | 54 | **13** | 30 |
| Not reviewed (dev leftovers) | 7 | 3 | 5 |

- **The rejections hold up:** 13 rejected rules fire 30 times on routine work: adding and reading a
  service key under `HKLM\SYSTEM` (the two loudest SAM-dump rules, 8 and 7 alerts), exporting the Run
  key, creating a routine scheduled task, opening Display settings via `rundll32 … desk.cpl`.
- **Review is not perfect:** 2 approved SAM-dump rules (one written, one hardened) fire once each, on
  `reg query …\EventLog\Security` and `reg export` of the Run key. Approval cut false alarms on this
  session from 30 to 2, not to zero, which is why we recommend running an approved rule silently
  (shadow deployment) before it raises alerts.
- **Limit:** the commands were chosen knowing which rules had been rejected, so this tests the reviewer's
  specific judgment, not alert volume on a typical day; 55 records is one short session.

## Learning from a reported false alarm (#134)

The real-logs run found the community rule *Suspicious Eventlog Clearing or Configuration Change Activity*
firing on two benign admin commands. We feed each back as a normal-activity test event, propose an
exclusion keyed on a command-line token present in the false alarm but in no attack, then run the gate's
evasion-aware ratchet. Source: `scripts/fp_feedback.py` → `fp_feedback.json`.

| False alarm | Proposed exclusion | Fixes FP | Attacks kept | Gate verdict |
|---|---|---|---|---|
| `wevtutil cl …Sysmon/Operational` | the log name | yes | 2/2 | **refused — free, bypassable** |
| `wevtutil sl …/e:true` | `/e:true` | yes | 2/2 | **refused — free, bypassable** |

**Honest reading.** Both exclusions fix the false alarm and lose no attack (naive no-regression passes),
but the gate **refuses both**: a command-line exclusion is attacker-controlled, so it is bypassable. The
`/e:true` case is the clean example — the benign command *enables* logging (`/e:true`), the attack
*disables* it (`/e:false`), so excluding `/e:true` looks safe, but an attacker simply appends `/e:true` to
their disabling command to evade. The loop escalates to rule redesign instead of silently weakening the
rule — the Exclusion-Ratchet, demonstrated on a real found false alarm.

## Memorization probe

Does the model reproduce each technique's SigmaHQ rule from memory, or does it generalise? Two controls:
the generalisation gap (tune − held-out; a large gap = fitting the seen mutations) and source-rule leakage
(how much of the canonical rule's idiosyncratic conditions the agent reproduces, discounting tokens any
correct rule would contain). Source: `scripts/memorization_probe.py` on `comparison_test.json`.

| Arm | Generalisation gap (tune − held-out) | Source-rule leakage |
|---|---|---|
| community | −1% (clean control) | — |
| hardened | +12% | **0%** |
| written | +14% | **0%** |

**Honest reading.** Leakage is **0% across all 13 rules** — the agent writes regex-style conditions and
does not reproduce SigmaHQ's literal strings, so what overfitting there is comes from fitting the *seen
mutations*, not from regurgitating the rule. Both agent arms overfit the tuning variations a little and by
similar amounts (+12 vs +14; see the significance section for which gaps are real). The contamination
answer is clean: neither arm memorises the source rules.

## Validity checks

- **Dev vs test agreement:** dev 77% and test 78% on written rules are consistent, so the dev results predicted the test results.

## Auditing a real rule set (#133)

Pointed at the full pinned SigmaHQ Windows process-creation set, DetectForge baseline-scores every rule
it has an attack for — the "where are you exposed" view. Source: `scripts/audit_rules.py` → `rule_audit.json`.

| | Count |
|---|---|
| SigmaHQ rules audited | 1,297 |
| Testable (we have an attack for the technique) | 410 |
| Coverage gap (no attack, can't test) | 887 |
| Fire on our attack (applicable) | 45 |
| **Exposed (< 80% evasion resistance)** | **27** |

**Honest reading.** Of the 45 real, published rules that fire on our attacks, **27 (60%) are exposed** to
disguises — e.g. *Dumping of Sensitive Hives Via Reg.EXE* and *All Backups Deleted Via Wbadmin.EXE* at
**0%**, bitsadmin/certutil download rules at 10–12%. The reach is bounded by attack coverage (only 32% of
rules testable, 45 fire on our specific attack variant), which is itself the argument for expanding the
attack set.

## Do the numbers hold in a real SIEM?

Yes, with the right export. In a real Elasticsearch 8.15 (`scripts/elastic_parity.py`), every one of the
27 community rules exported as **EQL fires on exactly the same events** as DetectForge's matcher. The
**Lucene** export is case-sensitive on command lines and loses 251 event matches; the UI exports EQL by
default.

Agent rules that use regular expressions were the weak spot, and we fixed it. Sigma's regexes search
anywhere in a command line; Elastic's must match the whole line, and treat `^`, `(?:…)` and lookarounds
as literal text. pySigma also leaves quotes and slashes in a form EQL rejects. So the first export left
21 of 26 approved regex rules refused, and some that did load silently matched nothing. The export now
translates each regex for Elastic (measured construct by construct against Elasticsearch), and refuses
the few it can't translate with the reason. **Result: 73 of 77 rules (all 27 community, 46 of 50
approved agent rules) fire on exactly the same events in Elastic; the other 4 are refused rather than
exported broken.** The gate's `deployable` check now uses this export, so a rule Elastic would run wrongly
goes to "needs human review" with the reason. Applied to the frozen runs (post-hoc, outcomes unchanged),
it flags 5 of the 102 rules that had passed. See evaluation.md, SIEM parity.
