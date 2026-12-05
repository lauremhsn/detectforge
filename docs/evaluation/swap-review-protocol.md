# Swap-review rubric and integrity protocol (SRP-1.0)

**Experiment:** exploratory swapped-split hardening evaluation (11 proposals).
**Reviewer:** Laure. **Author:** independent methodological reviewer.
**Registration status:** specified *before* human review but *after* aggregate outcomes were known. A
prospective review protocol for an existing exploratory experiment — **not** a preregistration of the
experiment and **not** a blind evaluation. Implemented by `scripts/swap_review_evidence.py`.

## Objective

Decide, under a uniform, conservative policy, whether each proposal is suitable for approval. Approval does
not imply improvement, and improvement does not justify approval. Reviewed criteria: measured held-out
improvement, preservation of existing coverage, observed false positives, deterministic-gate compliance,
and human-approved suitability.

## Rubric (all mandatory; any failure → reject)

| ID | Criterion | Reject condition |
|----|-----------|------------------|
| R1 | Deterministic gate | gate not explicitly passed |
| R2 | Aggregate held-out coverage | any decrease vs baseline |
| R3 | Per-category (per-trick) coverage | regression in any evaluable category |
| R4 | Individual event coverage | any previously detected event lost (where event-level evidence exists) |
| R5 | Scored-benign false alarms | ≥1 observed |
| R6 | Extra-look-alike false alarms | ≥1 observed |
| R7 | Evidence completeness | missing, contradictory, or unverifiable evidence |

**Thresholds (conservative by choice, not claimed universal):** human approval never overrides a failed
gate; aggregate improvement can hide individual regressions, so preservation is checked per-category and
per-event; the benign sets are small, so a single observed false alarm is disqualifying; zero observed
false alarms does **not** establish production safety; missing evidence is never read as a pass.
**Over-breadth** is grounded only in an observed look-alike/benign false alarm — no post-hoc subjective
over-breadth criteria. Qualitative concerns may be recorded separately but must not change the formal
decision.

## Decision procedure

Evaluate R1→R7 in order; reject on the first failure, **but still record every criterion** (for complete
failure-category reporting). Edge cases: unchanged coverage with all criteria passing → approve, but **not
counted as a held-out improvement**; agent gave up / no valid candidate → *not-reviewable* (NO_CANDIDATE);
a category with no events → N/A, never read as zero coverage; missing event-level data → do not claim
preservation was established, record the limitation.

## Integrity protocol

1. **Freeze before review:** commit this protocol; record the registration timestamp + commit hash, the 11
   run ids, and artifact fingerprints. Do not change the rubric after review begins.
2. **Declare non-blinding:** the reviewer has seen aggregate (and some individual) outcomes; this review is
   non-blind and not independent validation. Mitigations: fixed thresholds, full-cohort review, every
   decision recorded with evidence. Review in a fixed order unrelated to performance; record that order.
3. **Review the full cohort:** all 11 appear in the record regardless of result; nothing drops from the
   denominator for being unfavorable.
4. **No intervention:** no modifying candidates, rerunning, or changing data/thresholds during review.
   That would be a separate experiment.

## Registration status (what exists vs what does not)

Honest accounting against the integrity requirements above — no retrospective evidence was manufactured:

- **Fixed review order (R1→R7):** defined in this protocol and applied mechanically by
  `swap_review_evidence.py`. Met.
- **Artifact fingerprints:** sha256 of the 11 swap run candidates in
  `data/reviews/swap-artifact-fingerprints.txt` (includes this protocol's own hash). Met.
- **Run ids / full cohort:** all 11 run ids recorded; none dropped. Met.
- **Registration timestamp + commit hash:** **not pre-recorded before review began.** The rubric was
  specified after aggregate outcomes were already known (already disclosed; the review is non-blind). We do
  not back-date a registration. This is a stated limitation, not a satisfied requirement. The git history
  of this file and the fingerprint manifest is the only timestamp evidence available, and it post-dates the
  outcomes.

So the swap review is a **prospectively-specified, fully-mechanical, full-cohort rubric with fingerprinted
artifacts** — but **not a pre-registered, blinded protocol**. Treat its positive result as exploratory.

## Decision record (per proposal) → `data/reviews/swap-review-decisions.jsonl`

review id, run id, rule id, candidate fingerprint, timestamp, reviewer, gate status, held-out before,
held-out after, category regression, event regression, scored-benign FP (count/denom), look-alike FP
(count/denom), R1–R7 results, final decision, rejection codes, improvement status (improved / unchanged /
regressed), justification, protocol version. Also retain the Review-tool audit records.

**Reason codes:** R1_GATE, R2_AGGREGATE_REGRESSION, R3_CATEGORY_REGRESSION, R4_EVENT_REGRESSION,
R5_BENIGN_FP, R6_LOOKALIKE_FP, R7_INSUFFICIENT_EVIDENCE, NO_CANDIDATE, APPROVED.

## Reporting

Report mutually exclusive outcome categories accounting for all 11, with exact counts (not just
percentages): approved, rejected, not-reviewable; and separately, approved-with-improvement vs
approved-unchanged. Distinguish candidate performance from final approved performance; for rejected/
unavailable proposals use the original baseline. Do **not** present this as independent confirmation of
generalisation — the experiment is exploratory and its aggregate outcomes were seen beforehand.

## What would make this review untrustworthy

Changing thresholds after seeing proposals; reviewing only successful candidates; excluding unsuccessful
attempts; making exceptions; modifying proposals mid-review; treating missing evidence as a pass; ignoring
look-alike false alarms; reporting unchanged coverage as improvement; presenting non-blind as blind;
deleting rejection records; reporting candidate coverage as approved coverage; claiming zero observed
false alarms proves production safety. **The protocol stands even if the result is zero approvals.**

## Caveats

The zero-false-alarm policy is a conservative choice, not an industry standard. An objective rubric
evaluates *policy compliance*; it does not by itself demonstrate the added value of human judgment over an
equivalent deterministic check (the rubric is, deliberately, mechanical). Because aggregate results were
already known, the protocol cannot remove all outcome-informed bias; its value is limiting further
discretion and making every decision auditable.
