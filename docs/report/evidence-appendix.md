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
