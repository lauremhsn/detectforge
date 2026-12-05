# DetectForge — Technical Report

**Course:** EECE 798S / 503P Agentic Systems, Fall 2026 (Application path). **Authors:** Laure, Marwa Deeb.
**Repo:** github.com/lauremhsn/detectforge.

This report consolidates the project and maps it to the 13 application-rubric criteria (index in §7). The
detailed section drafts remain in `docs/report/` and `docs/`; this is the entry point and the evidence map.

## Abstract

Published detection rules can be evaded by trivial command-line disguises. DetectForge is a human-gated
system that **measures** a SigmaHQ process-creation rule's evasion resistance, **proposes** a hardened
version with an LLM agent, and **gates** every change behind deterministic checks and a human reviewer.
Two honest findings: (1) the problem is real at scale — **of the SigmaHQ rules that detect our base attacks,
60% are evadable**; (2) automated hardening is **not** safe to trust — on the **frozen test cohort it produced 0 approved
held-out improvements** (and on the exploratory swap it regressed rules), so the **measurement + gate +
human** are the contribution, not autonomous fixing. We probe this with an exploratory reversed-split
evaluation and respond with an engineering change (V2: approval-gated additive deployment). We do not
claim the agent reliably improves rules after review on the frozen held-out test set; it does not, and we
show exactly why.

## 0. Reproduce (no model calls)

```
# frozen test headline (reproduces offline from committed runs)
uv run detectforge eval compare --runs data/snapshot/runs --split test   # community/proposal coverage
uv run python scripts/diagnose_authoritative.py                          # after-review result + taxonomy (test)
uv run python scripts/diagnose_authoritative.py dev                      # dev cohort
uv run pytest -q                                                          # 479 passing (1 skipped)
# swap (exploratory) — point --runs at the committed swap runs dir
uv run python scripts/per_trick_score.py --runs <SWAP_RUNS_DIR>          # per-trick held-out before->after
uv run python scripts/swap_review_evidence.py --runs <SWAP_RUNS_DIR>     # SRP-1.0 R1-R7 on swap proposals
```

The frozen after-review 50% comes from `diagnose_authoritative.py`, not `eval compare` (which reports the
community/proposal stages). The swap runs are an **exploratory** artifact, tracked at `data/swap/runs/`
(kept out of `data/eval/`, which would break the dataset-consistency test); point `SWAP_RUNS_DIR` there.
The frozen test/dev headlines (E2/E5) reproduce from `data/snapshot/runs`.
Run the headline in a **controlled config without a local `.env`**: a local `.env` can change a run's
setup key (budgets, model) and shift `eval compare`'s run-matching — the team observed adapted **overall
94%→78%, held-out 88%→77%, tuning 100%→79%**, with three missing-run warnings, when a local `.env` was
present. Independent-verification detail: `docs/report/independent-verification.md`.

Every headline figure — with its cohort, aggregation, artifact path, exact command and **verified output** —
is in `docs/report/evidence-appendix.md`. Swap-review provenance is in `docs/evaluation/swap-review-integrity.md`.

---

## 1. DISCOVER — the problem is real (C1, C2)

**User & workflow (C1):** a detection engineer who deploys SigmaHQ rules and assumes coverage. Uetz et al.
(USENIX Security 2024) showed 129/292 Windows rules are evadable by five command-line tricks. Our own
audit (`scripts/audit_rules.py`) confirms it at scale: of 1,297 SigmaHQ rules, 410 are in scope by
category, **45 actually detect our base attacks** (the set whose evasion resistance is measurable), and of
those 45, **27 (60%) are exposed** (<80% evasion resistance) — e.g. bitsadmin/certutil download 10–12%,
wbadmin delete-backups 0%. (A rule counts as testable only if it fires on at least one base attack; the
other 365 never detect our attacks, so there is no coverage to erode.) Detail: `docs/report/system-design.md`, practitioner
interview with a security practitioner (`#what-a-practitioner-told-us`).

**Success & value (C2):** every proposed change requires human authorization. The automatic gate checks
predefined tuning (≥80%) and validation constraints; the human review policy then assesses coverage
preservation, observed false alarms, and evidence completeness, and may approve an unchanged proposal
(held-out improvement is not mandatory). Formalised in
`docs/report/system-design.md#when-is-a-result-acceptable`.

## 2. INVESTIGATE — can an agent fix it? (C3, C4, C5)

**Why an agent, and the simpler-design control (C3):** everything except rewriting the rule is
deterministic (search, scoring, the gate). A fixed script applying SigmaHQ's own standard fixes does
**not** improve unseen coverage — 83%→83% held-out, micro-averaged over the 18 test rules (it changed 6 of
them; same cohort and event-weighting as `eval compare`). The agent *can* generate candidates for
disguises the script's fixed set doesn't cover — on the 3 rules it changed, community held-out is 36% and
its proposals reach 73% (event-weighted) — but that is a candidate-generation edge, not approved
deployment: on the frozen test set those gains are 0 after review (§2). The open-ended generative step is
the only place a model is used.
Decisions + reversal conditions: `docs/decisions.md`.

**Baseline & test design (C4):** community rules scored by the same harness; disguises split by *type*
(tune = substitution + reordering; held-out = omission + insertion + recoding) so the held-out set tests
generalisation. The held-out split is hidden from the agent and the gate (memorisation control); a
memorisation probe **detected no source-rule leakage (0 of the 27 written-arm rules copied their canonical
source) under its defined metric** (prior exposure through model pretraining cannot be excluded). Provenance of the benign
set: `docs/hard-negatives.md`.

**Task completion & the frozen result (C5)** — *authoritative cohort* (matches `eval compare --split test`;
`scripts/diagnose_authoritative.py`):

| Stage (held-out, mean over the 3 hardenable test rules × 3 runs) | Coverage |
|---|---|
| community baseline | 50% |
| agent proposal | 72% |
| after automatic gate | 72% |
| **after human review** | **50%** |

The frozen **test** result: **zero approved held-out improvement.** The only two held-out gains (the SAM
rule) were **rejected** as over-broad. (Micro-averaged over all 18 test rules — 15 already robust —
community held-out is 83% and the adapted (hardened) arm 88%; the hardenable subset above is where the action is.)

## 3. UNDERSTAND — why it falls short (C7, C9, C11)

**Failure taxonomy (test cohort, 9 runs):** 4 overfit (fixed seen disguises, flat on unseen), 3 already
robust (no room), 2 held-out gain — both rejected. Full matrix: `docs/failure-matrix.md`.

**The gate is not sufficient (C7, C11):** across test, dev and swap, nearly every candidate passes the
gate, yet most do not improve held-out (test 2/9, dev 2/4, swap 2/10). **Passing the automatic gate does
not guarantee held-out improvement** — by design, the gate cannot see held-out (the memorisation control).
So held-out evaluation and the human reviewer are the backstops. (We do not claim the gate is *necessary*;
that needs an ablation we did not run.)

**Sensitivity:** the apparent test gain is driven **entirely by the SAM rule** — exclude it and the mean
per-rule held-out gain is ~0, since the other two rules are overfit (flat) or already robust (no room).
SAM itself swings 0%↔100% across its three runs, and both of its held-out gains were **rejected** in
review. The aggregate is highly sensitive to a single rule and masks substantial between-rule variability. Report level: **3 evaluated test rules, 9 executions, 0 approved held-out
gains** — no significance claimed at this n.

**Exploratory reversed-split evaluation (the swap).** We re-ran the frozen method with the split reversed
(11 attempts, run once, non-blind; one produced no reviewable candidate), reporting whatever the outcome. This is not formal cross-validation — a
different rule cohort, run with prior knowledge of the first experiment. Same pattern: fixes what it practises on, uneven on
unseen, and **regressed 2 rules (certutil 100%→40%)**. Development vs test: approved held-out improvement
appears on dev (in-sample, +1 rule, 77→85) but not on the frozen test — consistent with overfitting,
though not causally established (different cohorts/difficulty).

## 4. RESPOND — the human gate, and an engineering change (C10, C11)

**The approval policy is load-bearing (C10).** The automatic gate passed the over-broad SAM rule (frozen
test) and the regressed certutil rules (swap); the **human reviewer rejected them**, seeing held-out
before/after and the out-of-corpus look-alikes the gate does not check. Approval is authenticated:
`detectforge review` matches a reviewer **key** (salted PBKDF2, ≥16 chars, lockout on repeated failure)
and records the name that key maps to — "typing a name proves nothing; a key does" — writing the decision
to `<run>.review.json`. The **frozen runs were approved through this authenticated path** (reviewer of
record `marwa`; no frozen run approved without a key). The **swap** decisions were then also recorded
through it (`detectforge review apply`, reviewer `laure`, key-validated; records at
`data/swap/runs/*.review.json`), alongside the experimental ledger — two distinct key-holding reviewers.
Procedure + mechanism verification: `swap-review-integrity.md` / E11. Threat model + defenses:
`docs/report/security-failures-limitations.md`. *Honest scope:* the swap rubric
(`docs/evaluation/swap-review-protocol.md`) was **specified before the formal review but after aggregate
outcomes were known**, and the review was **non-blind**. So the contribution is the gated workflow — human
**authorization, accountability, and deployment control** — not a claim that human judgment beats an
equivalent deterministic implementation of the same checks (the rubric could in principle be automated;
what the human supplies is responsibility for the decision).

**Swap review result (exploratory, non-blind; `data/reviews/swap-review-decisions.jsonl`):** 11 attempts (one produced no reviewable candidate) →
**8 approve, 2 reject, 1 not-reviewable.** Of the approves, **2 are genuine held-out improvements**
(Schtasks 50→100, Base64 0→25); 6 are unchanged. After review ≈ **75%** (equal-weight mean over all 11 attempts; rejected and not-reviewable revert to the original) vs 68% community. So the
exploratory arm *does* have approved held-out improvements that survive the conservative review — unlike
the frozen test. Not independent validation.

**Engineering responses to observed failures (C11).** Two complementary changes address distinct problems
found during development and evaluation.

First, **D36 (PR #159)** aligns the live application's hardening scope with the evaluation's rule-specific
scope, fixing an observed inconsistency between application behaviour and the experimental workflow; it
ships with regression tests.

Second, **V2 (`deploy-additive`, `src/detectforge/deploy.py`)** demonstrates an approval-gated *additive*
deployment policy motivated by the observed regressions: instead of replacing an existing rule, it
preserves the original and exports an approved hardened candidate **alongside** it. Only human-approved
runs export a hardened rule; rejected/undecided export the original alone, with provenance and an
"evaluated coverage ≠ operational safety" note. Contract tests: `tests/test_deploy.py` (7).

The application's own export is separate — a per-SIEM export and a pull-request-to-a-rules-repo workflow
(**PR #161**); that is the user-facing mechanism, while V2 is a separately evaluated engineering
demonstration, not the app's default deployment policy.

The additive policy preserves original detection matches **only under the assumption that both rules stay
active and alerts are combined disjunctively**. It is not an unconditional never-regress guarantee, does
not eliminate false alarms, and is not claimed to behave identically across every SIEM backend.
Integrating it into the application export remains future work; neither response is a redesign of the
agent, and neither is independently validated.

## 5. Cross-cutting evidence (C6, C8, C9, C12, C13)

- **Tools, state, interface (C6):** typed-tool contracts (`docs/interfaces.md`); malformed model output and
  stale/locked approval are tested at the interface (failure matrix D10/D18/D20).
- **Operating constraint & cost (C8):** free-tier limit, ~8 model calls/rule (hardened) vs 13.2 (written),
  cost per approved rule ~$0.04–0.55 on a paid model; a budget ablation varies the limiting condition
  (`docs/report/evaluation.md`, `eval gate-thresholds`). Outage-inclusive accounting and the
  cost-per-approval vs cost-per-approved-improvement distinction: `docs/report/agentops-analysis.md`.
- **Failure handling (C9):** ~27-entry failure matrix, each tied to a guarding test; retries/fallback
  model. Residual risk: the pull-request exporter (`export_pr.py`) can leave a newly created branch behind
  if the final PR-creation call fails — the error is reported and credentials are redacted, but
  external-state rollback is not implemented (acknowledged, not yet closed).
- **Engineering quality (C12):** contract snapshot + `tests/test_contracts.py`; a workflow test catches a
  broken CI file (D27); **479 tests pass** (1 skipped: `test_demo` needs the SigmaHQ index); CI + CodeQL +
  nightly + pip-audit. A real integration failure and its retest — the ledger-schema contract break and
  the fix that restored the suite to green — is documented as
  concrete C12 evidence in `docs/report/engineering-impact.md`.
- **Reproducibility (C13, partial):** committed runs rerun the headline offline (controlled config, §0);
  two independent-review records in a separate Linux environment — a preliminary working-tree snapshot
  (`docs/report/independent-verification.md`) and a final-candidate record against the submission archive
  (`docs/report/final-candidate-verification.md`). The latter independently confirmed **12/12 artifact
  fingerprints, 11/11 ledger decisions, 8/8 approved rule YAML, 10 workflow/export tests, and an
  application-level failure case executed**. **Still partial:** the main evaluation has not been
  independently executed end-to-end — it was blocked by the reviewer's offline Python 3.13 environment
  (uncached wheels, missing `sigma` module), not a repo defect — so that gap is stated, not self-awarded.

## 6. Limitations & missing evidence

Small n (3 hardenable test rules, 3 runs; 11 swap, 1 run); one recoding disguise (recoding effectively
unmeasurable, 0% for all arms); scored-FP under-reports over-breadth (rejections came via the extra
look-alikes); the swap is non-blind and exploratory; a single model (no model-comparison run — protocol in
Appendix A); "0 false alarms" is in-sample, not production-safe; no analyst task-time study; public SigmaHQ rules may
have appeared in model pretraining (limits the memorisation claim); the objective rubric is not compared
against an equivalent automated implementation (so no claim of uniquely human judgment); the 60% audit
figure is over the applicable-and-firing population, not all SigmaHQ rules; additive deployment can
increase duplicate alerts and operational load; the swap rubric was specified after aggregate outcomes
were known and the review was non-blind; provider routing + model nondeterminism limit exact repeatability
of future agent runs; the three cohorts differ in baseline difficulty, limiting cross-cohort comparison;
reproduction is config-sensitive (a local `.env` can shift `eval compare`'s run-matching, §0); and C13 is
**partial** — no independent execution of the main evaluation or an application-level failure case against
the final submission commit yet. **Frozen evaluation vs live application:** the reported results are the
frozen committed runs (`data/snapshot/runs`), produced under the experimental model configuration and
the pre-D36 hardening scope. The current application differs — it uses a paid model with a free-model
fallback, the D36-aligned (PR #159) rule-specific scope, and keeps live runs/decisions only until it
restarts or sleeps (session-dependent state). So a grader's live run may differ from the frozen numbers;
that does not invalidate the frozen evaluation, but it is not an exact replication. The pull-request
exporter does not roll back a branch it created if the subsequent PR-creation call fails (the error is
reported and credentials redacted, but the external branch is not cleaned up). Full list:
`docs/limitations.md`, `docs/attempts-not-implemented.md`.

## 7. Criteria → evidence index

| # | Criterion | Evidence (file / command / result) |
|---|---|---|
| 1 | User & workflow | system-design.md; audit 27/45 exposed; practitioner interview |
| 2 | Success & value | system-design.md "when acceptable"; gate ≥80% + reviewer policy |
| 3 | Agentic design | decisions.md; simpler-script held-out 82.6→82.6 vs agent 88.4 (E4); consequential trace + boundary (evidence-appendix E14) |
| 4 | Baseline & test design | evaluation.md; transform split; leakage 0% (memorization_probe.py); evidence-appendix E13 (fairness audit) |
| 5 | Task completion | final-state accounting frozen/writing/swap; SIEM 1 vs 102 + real logs (evidence-appendix E17); independent 8/8 YAML + 11/11 ledger; operational independence env-blocked (held at 4/5) |
| 6 | Tools/state/interface | interfaces.md; D10/D18/D20 |
| 7 | Traces & diagnosis | 144 runs + 128 review histories (data/snapshot/runs); failure-matrix.md; gate-vs-held-out |
| 8 | Operating constraint & cost | evaluation.md cost; gate-thresholds ablation; agentops-analysis.md; evidence-appendix E13 (cost audit) |
| 9 | Failure handling | failure-matrix.md Part 2; fallback/both-fail + batch-stop tests; harder outage+retry + real outage fe2d1100 (evidence-appendix E16); PR-exporter residual branch-cleanup risk |
| 10 | Security & human control | review.py authenticate() (key, not name); E11; SAM + certutil rejected |
| 11 | Error analysis & regression | failure-matrix.md taxonomy; results.md residuals; recovery 29/34 + significance (evidence-appendix E15); D36/#159; CI eval-gate (D22) |
| 12 | Engineering quality | test_contracts.py; test_workflows.py (D27); 479 tests; engineering-impact.md |
| 13 | Reproducibility & report | §0 (controlled config); evidence-appendix.md; independent-verification.md + final-candidate-verification.md (12/12 fingerprints, 11/11 ledger, 8/8 YAML, 10 tests, failure case; main eval env-blocked = partial) |

## Appendix A — model-comparison protocol (exploratory, if run)

**Status: proposed future work, not executed.** A separate, clearly-labeled experiment: hold the prompt
(harden-v7), evaluation protocol, dataset and budget fixed; change **only the model**. It would examine
whether the observed overfit/generalisation pattern *persists* under an alternative model — a
**descriptive** observation, not a causal claim that any failure is model-specific (one model run once
cannot establish that, given the documented run-to-run variance). To be execution-ready it still needs:
the exact alternative model id, a single pre-declared primary outcome, a fixed rule cohort, a repetition
count, provider/fallback behaviour pinned, a rule for incomplete executions, equal stopping/budget
constraints, and the same review policy. Isolation from the frozen V1 runs must be **verified, not
assumed**: a distinct setup key routes it to a new cohort, but — given the earlier cohort-selection bug —
the existing frozen headline should be confirmed unchanged before and after. If not run, it stays here as
future work and is never described as an executed contribution.

## Appendix B — experiments ledger

| Experiment | Status | Cohort | Headline | Reproduce |
|---|---|---|---|---|
| Frozen V1 (test) | frozen | 3 rules × 3 runs | after-review 50%, 0 approved held-out gains | `diagnose_authoritative.py` (after-review); `eval compare` (community/proposal) |
| Frozen V1 (dev) | frozen | 4 rules | after-review 85% (1 approved gain; in-sample) | `diagnose_authoritative.py dev` |
| Swap (exploratory) | reviewed, non-blind | 11 attempts × 1 (1 no reviewable candidate) | after-review 75% (2 approved gains, 2 regressions rejected) | `per_trick_score.py`, `swap_review_evidence.py` |
| V2 additive export | engineering, post-hoc | — | approval-gated feature + tests | `pytest tests/test_deploy.py` |
