# Evidence Appendix — DetectForge

Every headline figure in `REPORT.md`, with its **cohort**, **aggregation method**, **artifact path**,
**exact command**, and **verified output**. All commands run offline against committed artifacts (no model
calls); swap commands read the extracted swap runs dir (`$SWAP`, below). Outputs below were regenerated and
pasted verbatim (trimmed) on 2026-12-04.

```
SWAP=data/swap/runs   # swap runs staged in-tree, outside data/eval/ so the frozen dataset is untouched
```

---

## E1 — Audit: 60% of firing rules are evadable

- **Cohort:** full SigmaHQ process-creation corpus (1,297 rules).
- **Aggregation:** count-based. "Exposed" = evasion resistance < 0.8 among rules that fire on ≥1 base attack.
- **Artifact:** `data/eval/results/rule_audit.json`
- **Command:** `uv run python scripts/audit_rules.py`
- **Verified output:**
```
"summary": { "total_rules": 1297, "testable": 410, "coverage_gap": 887,
             "fire_on_our_attack": 45, "exposed": 27, "exposed_below": 0.8 }
```
- **Reading:** 27/45 = 60% of the rules that detect our base attacks are evadable. Denominator is the 45
  firing rules, **not** 410 or 1,297.

## E2 — Frozen test headline (authoritative, after-review)

- **Cohort:** the 3 hardenable test rules × 3 runs = 9 executions; the exact runs `eval compare --split test`
  consumes (matched per-rule via `_match_key`).
- **Aggregation:** macro — per-rule held-out coverage, then mean over rules/runs.
- **Artifact:** `data/snapshot/runs/` (273 files = 144 run `.json` + 128 `.review.json` histories + the
  `approved/` dir; across all prompt versions, not only this cohort)
- **Command:** `uv run python scripts/diagnose_authoritative.py`
- **Verified output:**
```
[stage coverage, mean over runs]
  before (community):   50%
  after proposal:       72%
  after gate:           72%
  after human review:   50%
[behaviour taxonomy]  4 overfit | 3 already robust | 2 held-out gain
[held-out gains cross-tab]  2 gain + rejected   (2 of 9 runs)
[gate] 9/9 passed; of those, 2 improved held-out
[scored false alarms after] total = 0 across runs
```
- **Reading:** 0 approved held-out gains. Both held-out gains (SAM rule) were rejected as over-broad.

## E3 — Frozen test micro-average (full 18-rule cohort) + cost

- **Cohort:** all 18 test rules (15 already robust).
- **Aggregation:** micro — event-weighted across the cohort.
- **Artifact:** `data/eval/results/comparison_test.json`
- **Command:** `uv run detectforge eval compare --runs data/snapshot/runs --split test`
- **Verified output:**
```
arm         evasion   tune   held-out   FP   calls/rule
community     82%      82%      83%      0%     n/a
adapted       94%     100%      88%      0%     8.0
written       83%      90%      76%      0%    13.2
agent's own lift (3 rules it changed), held-out: 36% community -> 73% adapted
```
- **Reading:** this is the optimistic cohort view (dominated by robust rules). `calls/rule` = 8.0 (adapted)
  / 13.2 (written). The agent's own lift (36%→73%) is **proposal-stage, event-weighted, on the 3 changed
  rules** — a different scope/weighting from E2's macro 50%, and 0 after review.

## E4 — Simpler-script baseline (matched)

- **Cohort:** same 18 test rules as E3; the script changed 6.
- **Aggregation:** micro, event-weighted — matched to E3.
- **Artifact:** `data/eval/results/simple_hardener.json`
- **Command:** `uv run python scripts/simple_hardener.py`
- **Verified output:**
```
test rules: 18; the script changed 6
                      unseen  tuning  insert  omit  recode  FP  valid
community (as is)       83%     82%     70%   100%    0%    0%  18/18
simple script           83%     89%     70%   100%    0%    0%  18/18
agent (adapted arm)     77%     79%     70%    87%    0%    0%  15/18
```
- **Reading:** the fixed script does not improve unseen coverage (83%→83%). It tightens tuning-split only
  (82%→89%).

### E3 vs E4 — reconciling the two adapted-arm numbers (88% vs 77%)

Both use the same `arms.run_agent_arm` and the same event-weighted micro-average, so the cohort *definition*
matches — but the realized numbers differ because of **valid-run coverage**, and this must be stated, not
hidden:
- `run_agent_arm` scores a rule with no valid saved run as a **coverage gap = 0** (`arms.py` L159–160), and
  the micro-average is over events (`_micro(... trials)`, L183).
- In **E3** (`eval compare --split test`) every in-scope rule resolved to a valid saved run → adapted
  held-out **88%**.
- In **E4** (`simple_hardener.py`) only **15 of 18** adapted rules resolved to a valid saved run; the 3 gaps
  score 0 and pull the event-weighted held-out micro down to **77%** (`valid 15/18` in the output).
- **Same rule definitions, different realized valid coverage.** The two numbers are not a contradiction;
  they are the adapted arm under two different artifact-resolution conditions — full (18/18 → 88%) vs
  partial (15/18 → 77%) valid-run resolution, not uncertainty bounds on one measurement. The "matched
  comparison" claim in E4 is scoped to the **community vs simple-script** rows (83%→83%, identical cohort +
  weighting); the adapted row is shown for completeness and is not the matched comparison. The 77% figure is
  retained deliberately.
- **Separate config sensitivity (not the E3/E4 cause).** This gap reproduces even with no `.env` present
  (verified in a clean container: `simple_hardener` still resolves 15/18). Independently, the team observed
  that a **local `.env`** can perturb the `eval compare` path's run-matching — adapted **overall 94%→78%,
  held-out 88%→77%, tuning 100%→79%**, with three missing-run warnings — because budgets/model are part of
  a run's setup key — see
  `docs/report/independent-verification.md`. The authoritative headline (E2/E3) must therefore be
  reproduced in a controlled config **without** a local `.env`.

## E5 — Development cohort (in-sample)

- **Cohort:** 4 dev runs.
- **Aggregation:** macro per-rule.
- **Command:** `uv run python scripts/diagnose_authoritative.py dev`
- **Verified output:**
```
[stage coverage, mean over runs]
  before 77% | proposal 92% | gate 92% | after human review 85%
[held-out gains] 1 approved (Direct Autorun 71%->100%), 1 rejected
[gate] 4/4 passed; 2 improved held-out | [scored FP] 0
```
- **Reading:** the one approved held-out gain is in-sample (dev), not on the frozen test.

## E6 — Memorization control

- **Cohort:** written arm, 27 rules.
- **Command:** `uv run python scripts/memorization_probe.py`
- **Verified output:**
```
1. generalization gap (tune - heldout)   community -4% | adapted +8% | written +14%
3. source-rule leakage (0 rules) -- did the written rule copy the canonical one?
```
- **Reading:** 0 source-rule leakage across the 27 written-arm rules under the defined metric. Pretraining
  exposure cannot be excluded.

## E7 — Swap per-trick (exploratory)

- **Cohort:** 11 swap attempts; held-out = reordering + substitution.
- **Command:** `uv run python scripts/per_trick_score.py --runs "$SWAP"`
- **Verified output (held-out rows):**
```
Suspicious Execution of Powershell with Base64   0%->25%   (substitution held out)
Schtasks Creation Or Modification With SYSTEM    50%->100% (reordering+substitution held out)
Suspicious Download Via Certutil.EXE            100%->40%  (regression)
Suspicious File Downloaded From File-Sharing    100%->40%  (regression)
```
- **Reading:** 2 held-out improvements, 2 regressions — the whole point of the gate + review.

## E8 — Swap SRP-1.0 review (mechanical outcomes) + aggregate

- **Cohort:** 11 swap attempts (one, `00762cce`, produced no reviewable candidate).
- **Aggregation:** equal-weight mean over all 11; rejected and not-reviewable revert to the original.
- **Command:** `uv run python scripts/swap_review_evidence.py --runs "$SWAP"`
- **Verified output (run identifier → technique → benign denominators → outcome):**
```
run      tech        held b->a   sFP  lookFP  outcome          reasons
00762cce T1547.001    67%->67%    0     -     not-reviewable   NO_CANDIDATE
147369a8 T1059.001  100%->100%    0     0     approve
2bf39768 T1059.001     0%->25%    0     0     approve
5e43311b T1547.001    67%->67%    0     0     approve
663e3fbd T1027       100%->40%    0     0     reject   R2_AGGREGATE,R3_CATEGORY,R4_EVENT regression
7e6394e9 T1027       100%->40%    0     0     reject   R2_AGGREGATE,R3_CATEGORY,R4_EVENT regression
8004842b T1059.001  100%->100%    0     0     approve
9e995a9d T1053.005   50%->100%    0     0     approve
ecf340e8 T1003.002     0%->0%     0     0     approve
f546ad3f T1053.005  100%->100%    0     0     approve
f9e416af T1053.005    67%->67%    0     0     approve
mechanical: 8 approve, 2 reject, 1 not-reviewable (of 11)
```
- **Aggregate means (equal-weight over 11):** community 68.18% · before-review 64.09% · after-review 75.00%
  · approved improvement +6.82 pp.
- **Benign denominators:** `sFP` is the count of false alarms on the **scored-benign set of 52 events**
  (`data/eval/benign_events.jsonl`); `lookFP` is false alarms on the **29 extra out-of-corpus look-alike
  commands** (`data/eval/extra_lookalikes.yml`). So every approved proposal is 0/52 scored-benign and 0/29
  look-alike — the denominators, not just the zeros. The `run` column is the **run identifier (32-hex trace
  id)** — an execution id, not a content-derived fingerprint of the candidate; it is the primary key in
  `swap-review-decisions.jsonl` (see E9), and links to the candidate artifact `$SWAP/<run>.json`.

## E9 — Recorded decisions ↔ mechanical outcomes

- **Artifact:** `data/reviews/swap-review-decisions.jsonl` (11 rows, `reviewer: laure`, `non_blind: true`).
  Relocated out of `data/eval/` so the dataset-consistency contract (which globs `data/eval/` event files)
  does not load the ledger's distinct schema; original bytes/timestamps preserved.
- **Check:** every row's `final_decision` equals the E8 mechanical `outcome` for the same `run` id. See
  `docs/evaluation/swap-review-integrity.md` for how mechanical calculation, human assessment, and
  authenticated recording are separated (and why the recording timestamps cluster). The `run` id here is a
  run identifier (trace id), the same primary key as E8.

## E10 — Engineering quality

- **Full suite (integrated candidate):** `uv run pytest -q` → `479 passed, 1 skipped` (`test_demo` needs the SigmaHQ index). The earlier 471 is the pre-integration count (historical).
- **V2 contract tests:** `uv run pytest tests/test_deploy.py -q` → `7 passed`.
- **CI/supply-chain:** CI + CodeQL + nightly + pip-audit (`.github/workflows/`).

## E11 — Human authorization

- **Authenticated mechanism:** `detectforge review approve/reject/apply` calls `authenticate()`
  (`src/detectforge/review.py`) — constant-time compare of the presented key against
  `DETECTFORGE_REVIEWER_KEYS` (salted PBKDF2, ≥16 chars, lockout after 5 wrong), deriving the reviewer
  **name from the matching key**. It then writes the decision to `<run>.review.json` and copies approved
  rules to `approved/`. The **frozen** runs were approved through this path.
- **Verified (test key on a throwaway `data_dir`, never Laure's key):**
```
$ detectforge review apply data/swap/swap-decisions.apply.txt     # DETECTFORGE_REVIEWER_KEY set
147369a8 approved ... 663e3fbd rejected ... 10 decisions recorded   # 10 .review.json, 8 approved/ copies
                                                                    # reviewer="tester" (derived from key)
$ detectforge review approve f9e416af                              # with a WRONG key
error: wrong reviewer key                                          # nothing recorded
```
- **Swap authorization (completed):** the swap decisions were recorded through the authenticated path on
  2026-12-04 (`detectforge review apply`, reviewer `laure`, key-validated — e.g.
  `data/swap/runs/147369a8….review.json` → `"decision": "approved"`, `"reviewer": "laure"`), in addition
  to the experimental ledger. See `docs/evaluation/swap-review-integrity.md` for the name/attestation vs
  key-authentication distinction. The **frozen** runs' reviewer of record is `marwa` (also key-validated) —
  two distinct reviewers, not one.
- **Reading:** the authenticated path refuses a wrong key and records the name the key maps to, so a name
  alone cannot approve; the gate alone passed the over-broad SAM rule (E2) and the regressed certutil rules
  (E8), and the key-holding reviewer rejected them.

## E12 — Rubric demonstrations (existing traces/tests, expected vs observed, boundary)

- **C3 (consequential agent decision + boundary).** Trace `2b87ed68` (`data/snapshot/runs/`): the agent's
  rule caught 100% of unseen variations but fired on an everyday admin command (`reg delete ...\Run /v
  OldApp`); the reviewer **rejected** it. A consequential decision that changed the outcome. Boundary: for
  disguises SigmaHQ's own fixes already cover, a fixed script matches the agent (tuning 82%→89% script,
  E4) and the agent adds **no approved deployment value** on the frozen test (0 approved held-out gains,
  E2) — proposal-stage lift ≠ deployment improvement.
- **C5 (final exported state, not proposal scores).** `tests/test_deploy.py` (7 passing) verifies the
  actual exported artifact: approved → original **and** hardened exported; rejected/undecided → hardened
  **not** exported, original preserved verbatim. Acceptance = gate (≥80%, 0 scored FP) **plus** human
  review; the final-state result is E2's after-review 50%, not the 72% proposal.
- **C6 (malformed input / stale state → user-visible behavior).** `test_malformed_tool_call_is_reported_
  back_and_loop_continues` (bad tool args → reported, loop continues); `test_load_events_reports_bad_line`
  (malformed event line → named error, not a crash); `test_a_stale_approval_cannot_undo_a_later_rejection`
  (`StaleDecisionError` → user sees "reload and decide again", no silent overwrite).
- **C7 (diagnosis; isolated cause vs implemented fix).** Two diagnosed issues: (a) the `.env`
  config-dependent reproduction — **cause isolated** (budgets/model in the setup key shift run-matching),
  **mitigated** by a controlled offline config, not claimed permanently fixed; (b) the ledger-schema
  contract break — **cause isolated** (dataset glob loaded the ledger) **and fixed** (relocated to
  `data/reviews/`), retest green. The distinction is preserved: (a) has a mitigation, (b) has a fix.
- **C9 (application-level failure, recovery, no unintended change).** The ledger-schema contract failure:
  expected behavior = the dataset-consistency contract **rejects** a foreign schema in `data/eval/`
  (471→470 at the time); recovery = relocate the ledger, retest → green (**479** on the integrated candidate); no unintended modification = ledger bytes
  preserved. See `docs/report/engineering-impact.md`.
- **C10 (legitimate + denied authorization, protected state unchanged).** Verified in E11: a valid key
  records the decision; a **wrong key is refused** and records nothing; `test_a_stale_approval_cannot_undo_
  a_later_rejection` shows a denied overwrite. Experimental ledger (name) vs authenticated decision (key)
  kept distinct; Laure performs the authenticated swap recording.
- **C11 (regression → engineering response, no overclaim).** V2 additive export
  (`src/detectforge/deploy.py`, 7 contract tests) responds to the observed swap regression (certutil
  100%→40%, E7) by deploying original + approved-hardened together so coverage cannot regress **by
  construction**. No operational-effectiveness claim is made — it is not measured in production.
- **C13 (portable candidate + commands).** Swap artifacts tracked at `data/swap/runs/` with fingerprints
  (`data/reviews/swap-artifact-fingerprints.txt`); reproduction commands in §0; main-eval and a failure
  case for independent execution are listed in the handoff. Independent final verification is the
  reviewer's to complete; C13 stays **partial** until then.

---

### Scope cross-reference (which number means what)

| Number | Scope | Aggregation | Source |
|---|---|---|---|
| 50% → 72% → 50% | 3 hardenable test rules | macro per-rule | E2 |
| 83% / 88% / 76% held-out | full 18 test rules | micro event-weighted | E3 |
| 36% → 73% | 3 rules the agent changed | micro, proposal-stage | E3 |
| 83% → 83% | 18 rules (script changed 6) | micro event-weighted | E4 |
| 77% → 85% | 4 dev runs | macro per-rule | E5 |
| 68% → 75% | 11 swap attempts | equal-weight mean | E8 |

The macro (per-rule) and micro (per-event) numbers differ by design; each is labelled at point of use.

## E13 — Evaluation fairness & operating cost (C4, C8)

Both criteria read off the same frozen artifacts (`comparison_test.json`, `agent_metrics_*.json`,
`config.py`, `results.md`), so they are audited together here. Verified from committed files, not re-run.

**Shared basis — one case set.** `comparison_test.json`: the `community`, `adapted`, and `written` arms
each score the **same 18 `rule_id`s in the same order** (`rule_count=18`, `valid_rules=18`), with identical
per-rule base-event denominators (49 events per arm) and no missing or incomplete rules in E3. Each arm's
`cost` block carries `model_calls`, `prompt/completion_tokens`, `duration_s`, `accepted_rules`,
`calls_per_accepted_rule`.

**C4 — "protects final cases from tuning; checks biased selection or unequal access, tools, or budgets."**
- *No differential selection / missing-run asymmetry in the authoritative comparison:* one shared 18-rule
  case set, identical 49-event denominators, all `valid_rules=18` (above). This benchmark is the
  applicable-and-firing subset, **not** established as a representative sample of the full SigmaHQ corpus.
- *Held-out protection:* `run_tuning_set` gives feedback only on the tuning transforms (substitution,
  reordering); insertion/omission/recoding are never scored inside a run. **Zero detected exact-match
  held-out event-ID / command-string leakage** under `agent_metrics.py` across all scored model runs
  (`runs_with_heldout_leak` = 0/9, 0/54, 0/36, 0/18 test; 0/4, 0/27, 0/18, 0/9 dev); the metric excludes the
  outage, and `community` has no model transcript (N/A). The budget was never tuned on test — the 15→25
  variation ran on dev only; test stayed frozen at 15 (`results.md`, "Dev ablation").
- *Arm-specific information access (shared tool names ≠ equal access):* `community` = no model, no tools
  (`cost=null`, canonical rule scored as-is). `adapted` is **given the source SigmaHQ rule** to harden;
  `written` is **not** given the source rule — it works from the technique/intent and may only pull
  references via `search_reference_rules`. Both share `{inspect_schema, search_reference_rules,
  run_tuning_set, validate_rule, submit}`; observed per-run use in each arm's `calls_per_tool`; source-rule
  recall bounded in E6.
- *Configured limits vs realized consumption vs cost/gate-pass:* `config.py` `max_model_calls=10` (hardening),
  `write_max_model_calls=15` (writing); mean realized adapted 8.0 (72/9), written 10.98/attempted run
  (593/54); cost per gate pass 8.0 adapted (72/9), 13.18 written (593/45); `stopped_by_budget` 0/9 and 7/54 —
  realized stayed under the ceilings.
- *Remaining imbalance, conclusion limited:* arms differ by construction in budget (0 / ≤10 / ≤15), task
  (harden vs write) **and information access** (source rule given to `adapted` only), so we do **not** claim
  the differences isolate agentic reasoning. Reported alongside: matched simpler-script baseline (E4, 83→83
  on the same 18) and `adapted_effect` (3 touched rules, **proposal-stage** micro-coverage, held-out
  0.36→0.73 — consistent with 0 approved frozen hardening improvements, not in tension with it).
  Authoritative 18/18 per arm vs stricter diagnostic 15/18 adapted (E3-vs-E4) — a documented resolution
  difference, not a bound.

**C8 — "varies the limiting condition; counts failed attempts in cost; explains where cost, latency, or
reliability changes the recommendation."** Extends `agentops-analysis.md`; no figures merged across sources.
- *Distinct denominators (test):* adapted 9 attempts → 9 submitted → 9 gate-passed → 7/9 approved → **0
  approved held-out improvements**; written 54 (+1 excluded outage = 55) → 50 → 45 → 27 approved. Cost per
  approved rule is defined (adapted ≈10.3, written ≈22.0); cost per approved *held-out improvement* is
  **undefined** for the frozen hardening cohort (0 outcomes), not zero. Written-arm approvals are a separate
  task and kept separate.
- *"13.2" vs "10.98" reconciled:* same 593 written `model_calls`; `comparison_test.json` written
  `cost.calls_per_accepted_rule` = 593/45 gate-passing rules = 13.18; `agent_metrics.model_calls_mean` =
  593/54 attempted runs = 10.98. Two denominators, not a conflict.
- *Outage membership confirmed:* trace `fe2d110054194b319a1bc38c2ba6f373` (`mode=write`,
  `prompt_version=write-v2`, `technique=T1685.001`); `data/eval/selection.yml` maps `T1685.001` → `test`;
  `agent_metrics` test-written `outages_excluded=1`; 4 calls, 7,621 tokens, 49,929.71 s. Outage-inclusive
  accounting (agentops §3): attempts 54→55, approval 50.00%→49.09%, calls 593→597, mean elapsed/attempt
  122.97 s→1028.55 s (recorded value, not verified provider time).
- *Limiting condition varied (matched cohorts, independently recomputed):* dev-only, `write-v2`, provenance
  `code_sha 6051ac1030f03ed4`, budgets 15/25; both cohorts are 18 runs with identical event-fingerprint /
  technique multiplicities, models/fallbacks, and remaining budgets.

  | Metric | Budget 15 | Budget 25 |
  |---|---:|---:|
  | Attempts | 18 | 18 |
  | Gate passes | 10 | 17 |
  | Budget stops | 8 | 0 |
  | Held-out scored runs | 16 | 16 |
  | Mean held-out | 76.69% | 71.33% |
  | Model calls | 212 | 216 |
  | Total tokens | 1,313,193 | 1,496,359 |
  | Total elapsed (s) | 2,345.31 | 3,152.34 |
  | Approvals (archived review histories) | 4 | 6 |
  | Rejections (archived review histories) | 14 | 12 |

- *What the ablation shows:* more calls raise gate-passage (10/18→17/18) and remove budget stops (8→0).
  Held-out mean does **not** improve (76.69%→71.33%, within the 16-run spread). Resource use is **not**
  "about the same cost": model-call count is near-flat (+1.89%), but total tokens rise +13.95% and recorded
  elapsed time +34.41%.
- *Approval discrepancy (reported, not reconciled):* `agent_metrics_dev_budget25.json` records **0**
  approvals, but the matched cohort's **archived review histories contain 6** approvals (and 4 at budget 15);
  all 10 approved runs passed their gates. The saved aggregate and the archived review state are reported
  separately pending confirmation of the metric snapshot's chronology; neither historical metrics nor review
  histories are modified. Archived approvals rise 4→6 across the budgets, but this does **not** establish a
  causal improvement or better approved held-out coverage.
- *Recommendation (constraint-dependent):* the 25-call limit is promising where gate-passage reliability is
  the priority and higher resource consumption is acceptable; the 15-call limit is preferable where token
  consumption and elapsed time dominate. Neither budget has demonstrated superior unseen generalization or
  approved deployment effectiveness. Human authorization is preserved (`runs_approved_without_human` = 0
  everywhere). Free-tier $0 no longer holds on a paid model, where cost/latency (including the outage elapsed
  time) become material.
- *Estimated vs measured cost:* measured free-tier spend $0 + recorded calls/tokens/seconds; paid-model
  $0.04–0.55/approved rule is illustrative, not billed — do not infer dollars from call counts.

## E14 — Agentic design (C3)

Official five-point descriptor (professor's rubric): *"Tests a simpler design on the same cases. Traces a
decision that changed an outcome and justifies the chosen boundary."* (Three-point adds: explain why rules
alone struggle, and separate agent decisions, deterministic checks and human authority.) Verified from
committed artifacts, read-only.

**1. Simpler design on the same cases** (`simple_hardener.json`; all three arms on the identical 18 test
rules; saved artifact, 18/18 valid, 0 missing; the fixed script changed 6 rules, the agent 3):

| arm | overall | tuning | held-out |
|---|---:|---:|---:|
| community (baseline) | 82.31% | 81.97% | 82.61% |
| fixed script | 85.38% | 88.52% | 82.61% |
| agent (adapted) | 93.85% | 100.00% | 88.41% |

Full-cohort false-alarm rate is **0.1634% for all three arms** (not literally zero; earlier integer-percent
tables rounded it down). The fixed script lifts only the tuned transforms (+6.56 pp tuning) with **zero
held-out gain** (82.61→82.61%); the agent reaches 88.41% held-out — at proposal stage. *Why rules alone
struggle:* a fixed rewrite generalises only to the transforms it encodes; held-out disguises need
case-by-case reasoning. These are the **saved-artifact** values (adapted resolved 18/18); the later
diagnostic regeneration resolves only **15/18** adapted at **77%** held-out (E3-vs-E4) — both retained,
neither replaces the other.

**2. A decision that changed an outcome** — committed trace `fcb1efe7718540699fa5a3cd20006a34` (rule
`fd877b94`, T1003.002); 14 transcript messages, 6 model calls, 6 tool calls. Observed tool sequence:

1. `run_tuning_set` → 0.0 → 2. `validate_rule` → valid → 3. `run_tuning_set` → 0.0 → 4. `validate_rule` →
valid → 5. `run_tuning_set` → 1.0 → 6. `submit` → gate passed (16 checks recorded).

After an unsuccessful intermediate evaluation (still 0.0 at step 3, despite structural validity), the model
selected further revision and submitted only once the measured resistance reached 1.0 — observed
feedback-conditioned adaptation with a changed measured outcome (tuning 0→100%, held-out 0→100% over 6
mutated cases, 0 scored false alarms before and after). This is an **observed** execution, not a
counterfactual claim about what the model would have done without the feedback. (The candidate rule text and
attack strings are not needed to establish this — the tool sequence, measured outcomes and decision history
suffice.)

**3. Chosen boundary — who decides what:**

| Responsibility | Owner | Why |
|---|---|---|
| Candidate generation & revision | **Agent** | open-ended, feedback-dependent choices |
| Evaluation / scoring (`run_tuning_set`) | Deterministic tool | consistent, measurable results |
| Structural validation (`validate_rule`) + the 16-check gate | Deterministic | enforce explicit contracts |
| Per-rule call budget | Deterministic orchestration | bound execution |
| Final authorization | **Human** | acceptability beyond the automated evidence |

*Why the boundary matters, from this trace's disposition* (`.review.json`): the reviewer **approved, then
rejected** the candidate — it caught the disguised attacks (held-out 0→100%) but over-matched, firing on an
everyday `reg query` of the SECURITY hive, a false positive the automated benign set did not contain. The
human rejection justifies the authorization boundary; it is **not** counted as the agent's decision.

**Effectiveness finding (unchanged):** across the 9 test-hardening runs, 9/9 passed the gate; only 2 improved
held-out (both `fd877b94`, 0→1.0) and **both were rejected** for over-breadth; the 7 approved runs showed no
held-out gain — so **approved-and-held-out-improved = 0** on the frozen hardening cohort. Agentic adaptation
is a candidate-generation capability whose value depends on subsequent validation and authorization.

## E15 — Error analysis & regression (C11)

Official five-point descriptor (cumulative): 3pt — *"Groups failures by consequence. Uses records to
distinguish agent mistakes from tool or data faults."* 5pt — *"Tests a likely cause or fix on additional
cases. Reruns a regression test and reports remaining failure frequency or severity."* Read-only from
committed artifacts; `scripts/refusal_trend.py` and `analysis/significance.py` were independently executed
against `b287c85` and reproduced the numbers below.

**1. Failure taxonomy, by origin and consequence** (`docs/failure-matrix.md` Part 1 — failures hit on real
runs/data, each with a cause, a fix, and ≥1 named regression test):

| origin | documented examples | consequence |
|---|---|---|
| Agent | D1, D7, D11, D13, D23, D26 | incorrect, over-broad or invalid candidates |
| Conversion tool | D31 | exported rules fail to load or behave incorrectly |
| Evaluation data | D34 | invalid test cases distort measurement |
| Configuration | D32 | saved-run resolution changes |
| Reproducibility | D33 | inconsistent run-to-run spread |
| Model availability / execution | D10 | incomplete execution |
| Interface & security | D18, D19, D21 | unsafe display, misleading results or exposure |
| Human authorization | D8, D11 | unsafe/unacceptable proposals withheld |

The human-authorization row is not itself a system failure — it is evidence that a problematic candidate was
caught and prevented from proceeding.

**2. Cause/fix tested on additional cases + regression retest — D36 / PR #159.** Diagnosed scope mismatch:
UI/CLI `harden` targeted *every* attack of a technique, while the batch scores each rule only on its base
attacks (`selection.yml`) — a SYSTEM-only task rule was asked to catch non-SYSTEM tasks and the gate refused
it (`detects_unmutated_attacks 1/4`). Fix: with no base attacks given, hardening uses the technique's
unmutated attacks the original already detects (reproduces `selection.yml` for all 27 rules). Additional
cases + retest (team's recorded execution): both scheduled-task rules pass, Direct Autorun Keys 71%→100%
unseen; two named regression tests `test_batch.py::test_hardening_without_base_ids_targets_the_rules_own_attacks`
and `::test_targeted_base_attacks_falls_back_to_all_when_the_rule_detects_none` (source confirmed, not
independently rerun here). The frozen evaluation predates D36 and its numbers are unaffected — no
frozen-result change is attributed to D36.

**3. Remaining failure frequency after the response** (`scripts/refusal_trend.py`, no model calls;
reviewer-reproduced): harden-v7 **8/17 (47%)**, write-v2 **54/108 (50%)** — share of executions with at
least one refused submission (a mistake caught by the gate, not necessarily a failed final task); top
refusals are case-insensitive regexes and copied look-alike characters. The mistakes **persisted after the
prompt corrections**. This is *not* a controlled before/after — earlier prompt versions have small, unequal
cohorts and the gate gained checks over time — so it establishes persistence, not that the prompts failed to
reduce the true rate.

**4. Residual failure rate — recovery is incomplete** (`agent_metrics_test.json`; "recovery" = a refused
submission later followed by a gate-passing run — **not** human approval):

| | hardening | writing | combined |
|---|---:|---:|---:|
| runs with a refused submission | 6 | 28 | 34 |
| recovered (later gate-passed) | 6 | 23 | 29 |
| did not recover | 0 | 5 | 5 |
| recovery rate | 100% | 82.1% | 85.3% |

So **5 of 34 (14.7%) never recovered**, and "recovered" means gate-passed, not approved. Residual
consequences are incomplete tasks, extra model calls, and candidates that still require human rejection —
not "every refusal fixed at only the cost of extra calls."

**5. Does the response generalise? — regression significance** (`analysis/significance.py` on
`comparison_test.json`, bootstrap over rules, reviewer-reproduced; the reported tail probability is the
fraction of resamples with a non-positive mean difference, **not** a conventional null-hypothesis p-value):

| comparison | n | mean diff | 95% bootstrap CI | tail prob |
|---|---:|---:|---:|---:|
| adapted − community, overall | 16 | +11.5 pp | [0.0, 27.1] | 0.035 |
| adapted − community, held-out | 15 | +6.7 pp | [0.0, 20.0] | 0.351 |
| written − community, overall | 16 | +4.8 pp | [−11.6, 23.5] | 0.302 |
| written − community, held-out | 15 | −4.1 pp | [−27.5, 19.2] | 0.663 |

The adapted-overall lower bound is **exactly 0.0** (not rounded), so the interval touches zero. Honest
reading: adaptation shows a positive overall proposal-stage difference (+11.5 pp), but its CI touches zero
and the **held-out improvement is not statistically established** — generalisation, the central concern, is
not demonstrated. Overfit gap (tune − held-out): community 0.0 pp [−15.2, 15.2] (clean control), adapted
+12.1 pp [0.0, 25.8], written +25.3 pp [4.1, 50.0]. The written arm's overfit gap excludes zero, but the
direct adapted-vs-written gap difference spans zero, so this does **not** establish that written overfits
more than adapted. This is supporting evidence of residual generalisation failure, not proof a corrective
intervention succeeded.

**6. V2 additive deployment — three distinct claim types (not merged).** Motivation: hardened candidates can
regress (over-breadth → reviewer rejection; new held-out false alarms, D8/D11).
- *Tested artifact-preservation contract:* 7 tests in `tests/test_deploy.py` (approved exports
  original+hardened; rejected/undecided do not export the hardened; original preserved verbatim; source runs
  untouched; manifest carries provenance+limitations; index lists every package) — definitions confirmed;
  the dependency-bound suite was not independently executed here.
- *Analytical coverage-preservation property:* additive deployment cannot regress coverage by construction —
  only under the stated assumption that both rules stay active and fire disjunctively.
- *Operational effectiveness:* not established (duplicate-alert load, live behaviour) — explicitly unmeasured.

**7. Infrastructure faults investigated, not blamed on the agent — D34, D35.** D34: 16 invalid curl
"disguises" identified and every arm rescored without them (`scripts/vm_rescore.py`) — held-out scores
unchanged, tuning moved a few points, frozen data not patched. D35: a faulty VM verification procedure was
corrected and repeated — 19/19 cases confirmed after correction (team's recorded VM execution). These show
the team tested its own evaluation infrastructure rather than attributing bad results to the agent.

**Residual, overall:** failures are caught and mostly recoverable, not absent — 14.7% of refused-submission
runs never recovered; on the frozen hardening cohort 0 approved held-out improvements (E14); the written arm
overfits; and adaptation's held-out generalisation is not statistically established.

## E16 — Failure handling (C9)

Official descriptor (cumulative): 3pt — *"Tests the failure end to end. Records expected and actual
behavior, retries or fallback, and the user-visible result."* 5pt — *"Tests a harder variation of that
failure. Verifies final state, safe recovery, and prevention of unintended side effects."* Read-only;
simulated fault-injection (`ScriptedClient`) is kept distinct from real provider outages. The suite could
not be executed here (environment lacks `openai`/pySigma) — test definitions and assertions were inspected;
passing execution is attributed to the team's recorded suite.

**1. Realistic failure + matrix entry** — provider outage (down / 429 / timeout). `failure-matrix.md`
Part 2 "Model provider": primary down → fallback (run records `used_fallback`); primary+fallback both fail →
`needs_human_review` with "LLM unavailable" + the original/best attempt; mid-batch outage → the batch stops
rather than failing every remaining rule, and that run is not reused.

**2. End-to-end baseline (3-point):**
- Fallback: `test_agent_loop.py::test_client_falls_back_when_primary_fails` — primary 429 → `used_fallback`
  true, model switched to `backup`, providers tried `[primary, backup]`.
- Both fail: `test_client_raises_when_both_models_fail` — primary 503 + backup 429 → `LLMError` naming both.
- Returns original for review: `test_llm_failure_returns_original_for_human_review` — `needs_human_review`,
  `final_source=original`, reasons carry "LLM unavailable"+code, `model_calls[0].ok is False`.
- Progress preserved: `test_best_attempt_survives_a_later_failure` — a useful intermediate candidate is kept
  after a later timeout, with nothing auto-approved.
- Batch containment: `test_batch.py::test_batch_stops_when_the_model_is_unavailable` — the batch stops
  instead of continuing through the remaining rules.

**3. Harder variation (5-point)** — `test_batch.py::test_an_outage_mid_run_then_a_retry_leaves_exactly_one_finished_run`.
Setup: a hardening run makes progress (a `run_tuning_set` call) then the model dies mid-run (injected
`LLMError("HTTP 503")`); the batch is retried twice. Asserted:
- *User-visible result:* the batch stops with a note starting "stopped the batch" containing "503".
- *Final state (cut-short run):* `needs_human_review`, `final_source=best_attempt`, `record.status=proposed`
  (a person still decides); `_completed_runs == {}` — a cut-short run does not count as done.
- *Safe recovery:* the retry runs the rule once → `action=hardened`, `status=passed`, exactly **one**
  finished run.
- *No unintended side effects:* a third retry **reuses** the finished run — `action=reused`,
  `model_calls == 0` (no duplicate run, no extra model call); exactly 2 files on disk (cut-short-for-review +
  the finished run); no `approved/` directory (nothing auto-approved).

**4. Real-outage counterpart (recorded; distinct from the simulated hardening test)** — trace
`fe2d110054194b319a1bc38c2ba6f373`: write mode, `write-v2`, `needs_human_review`, `final_source=none`, 4
model calls; reasons record **both** primary and fallback failing ("primary failed …APIConnectionError;
fallback failed …"). A real **writing** outage, kept separate from the simulated **hardening** recovery
test. `agent_metrics`: `model_outages` 1/55 (written test); `runs_using_fallback_model` 0 — i.e. zero
*successful* fallback-model uses recorded, which does **not** mean fallback was never needed or attempted
(this outage did attempt the fallback, and it too failed).

**5. Tested vs inferred + boundary** — *asserted:* the batch-stop note, the needs-human-review /
best-attempt / proposed final state, the single finished run, the zero-call reuse, the two-files /
no-`approved` side-effect checks. *Not established here:* UI rendering of the stop reason (covered
separately, D10 / Review-tab) and independent passing execution (environment-blocked; attributed to the
team's recorded suite). The PR exporter's residual stands — a late external PR-creation API failure can
leave a created branch behind with no rollback. Safe recovery of a batch run does **not** generalise to
every application workflow.

## E17 — Task completion (C5)

Official descriptor (cumulative): 3pt — *"Checks final task state on representative cases. Reports successes,
failures, and the total attempted."* 5pt — *"Independently verifies final state on fresh cases. Compares the
outcome with the baseline and quantifies uncertainty where it matters."* Read-only. **Conservative
assessment: C5 at 4/5** — a plausible artifact-level five-point reading is noted (§3 below) but left to the
grader; the full five-point anchor is not asserted here.

**1. Final task-state accounting (3-point), cohorts separate:**

| final outcome | frozen hardening | frozen writing | exploratory swap |
|---|---:|---:|---:|
| attempts | 9 | 55 (incl. 1 outage; 54 ordinary) | 11 |
| gate passes | 9 | 45 | 10 |
| approved | 7 | 27 | 8 |
| approved held-out improvements | 0 | not established | 2 |
| independently-checked saved approval state | — | — | yes (8/8 YAML, 11/11 ledger) |

Swap detail: of the 8 approvals, **6 are unchanged approvals** and **2 are approved held-out improvements**;
plus **2 rejections** and **1 non-reviewable**. Completion of the review workflow is distinct from
improvement of detection performance (frozen hardening: 7 approved, 0 approved improvements).

**2. Fresh-case operational evidence (supports, but does not independently anchor, the 5-point band):**
- *Elastic SIEM* (`siem_demo.json`), one event corpus (1,488 normal / 1,078 attack / 58 look-alike): the
  **approved** set (46 loaded Kibana rules) raised **1** alert on real normal activity; the **rejected** set
  (71 rules) raised **102**. This is an observed alert-count comparison between two **differently composed**
  rule sets — **not** a matched counterfactual baseline — and alert counts are not unique events detected. 8
  rule conversions/loads failed (4 approved, 4 rejected) — a stated limitation. Read as operational evidence
  for the usefulness of the review step, not a causal estimate of its benefit.
- *Real VM logs* (`real_logs_eval.json`), on the 3 changed rules: unseen single — community 1/8, script 1/8,
  agent 15/24; unseen stacked — community 0/22, script 4/22, agent 36/66. The agent denominators carry 3
  runs per rule (**repeated evaluations, not 3× independent cases**). 287/303 executions logged exactly;
  invalid cases excluded. Proposal-stage scope.
- *Uncertainty:* bootstrap CIs (E15) quantify **proposal-stage** performance and are **not** transferred to
  approved deployment outcomes.
- *Infrastructure fidelity (not final task state):* `verified.json` — 242 events, 178 verified_true, 20
  false, 37 inconclusive — establishes that the disguises execute (evaluation-data fidelity), not rule final
  state.

**3. Independent verification — scope and limit.** Independently verified (`final-candidate-verification.md`):
8/8 approved-rule YAML content and 11/11 ledger/decision consistency on the swap (held-out) cohort — the
final **artifact and authorization state**. **Not** independently verified: operational behaviour on the
fresh cases (the SIEM and real-log evaluations are team-run; independent execution was environment-blocked).
The independent artifact/decision checks and the team-run operational evaluations do not combine into a
single independently-verified **behavioural** endpoint on the same fresh cases. C5 is therefore held at
**4/5**; the artifact-level reading of "independently verifies final state on fresh cases" (independent 8/8 +
11/11 on the held-out cohort, with the fresh-case baseline and quantified uncertainty above) is a plausible
five-point case, left to the grader rather than asserted.
