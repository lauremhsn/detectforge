# Swap-review integrity note

This note addresses a review-integrity observation: the 11 decisions in
`data/reviews/swap-review-decisions.jsonl` carry `decided_at` timestamps that fall within ~46 ms of each
other, which looks like programmatic batch recording. It is. This note explains what that timestamp cluster
does and does not mean, by separating three distinct steps. Timestamps are **not** modified, and nothing
here is reconstructed after the fact.

## The three steps are separate

**1. Mechanical rubric calculation (no human).** `scripts/swap_review_evidence.py` computes the SRP-1.0
outcome for each proposal deterministically from the run artifacts — R1 gate, R2 aggregate held-out, R3
per-category, R4 event-level, R5 scored-benign FP, R6 extra out-of-corpus look-alike FP, R7 evidence
completeness. Same inputs → same outcome, for anyone, every time. This step needs no human and takes
milliseconds. It emits a scaffold with `mechanical_outcome` and the reasons, but **no `final_decision`**.

**2. Human assessment (Laure, reviewer of record).** Laure reviewed the 11 proposals individually against
that evidence — held-out before/after, the scored-benign result, and the extra look-alike set the gate does
not check — and decided whether to ratify each mechanical outcome. She did not need to override any; the two
regressions (`663e3fbd`, `7e6394e9`, certutil 100%→40%) and the no-candidate attempt (`00762cce`) were
rejected / not-reviewable as the rubric flagged, and she confirmed the eight approvals (including the two
real improvements, Schtasks and Base64) against their evidence. This step is human judgment exercised over a
deterministic rubric; its contribution is verification and accountability, not a second, subjective score.

**3. Batch authorization / recording.** After assessing the proposals, Laure recorded all 11 ratified
decisions in one operation (`swap_review_evidence.py ... --reviewer laure`), which stamps each row with
`final_decision = mechanical_outcome`, `reviewer`, `decided_at`, and `non_blind: true`. Because the write is
a single pass over the scaffold, the `decided_at` values cluster within ~46 ms. **The timestamps record when
the decisions were written, not how long the assessment took.**

## Two different records — do not conflate them

There are two separate things, and the distinction matters:

- **The experimental ledger** `data/reviews/swap-review-decisions.jsonl`, stamped by
  `swap_review_evidence.py --reviewer laure`. This records a reviewer **name** and the agreement with the
  mechanical outcome. It is **not** key-authenticated: its own tool's docstring says it does not record
  decisions, and a name field proves nothing on its own. Treat it as an experimental review record plus
  Laure's attestation that she assessed the 11 proposals individually (non-blind) — not as proof of
  credential verification.
- **The authenticated application control** `detectforge review approve/reject/apply`, which validates a
  reviewer **key** (`authenticate()` in `src/detectforge/review.py`: constant-time compare against
  `DETECTFORGE_REVIEWER_KEYS`, salted PBKDF2, ≥16 chars, lockout after 5 wrong), derives the reviewer name
  from the matching key, and writes `<run>.review.json`. This is where "a name proves nothing; a key does"
  actually holds. The **frozen** runs were approved through this path.

## What each record does and does not evidence

- The ledger **does** evidence: who the reviewer of record claims to be, that each `final_decision` matches
  the reproducible mechanical outcome for the same `run` id, and that the review was non-blind. It **does
  not** by itself evidence credential verification or per-proposal deliberation time. The ~46 ms cluster is
  the recording write, not a measure of review effort.
- The authenticated `.review.json` **does** evidence key verification (a wrong key is refused; the recorded
  name is the one the key maps to).

## Authenticated authorization of the swap (performed)

On 2026-12-04, Laure recorded the swap decisions through `detectforge review apply` — personally, entering
her reviewer key at the `getpass` prompt (never passed as an argument). In **Command Prompt**, from the
repo root:

```
set DETECTFORGE_DATA_DIR=data\swap
set DETECTFORGE_REVIEWER_KEYS=laure:<her-key>
uv run detectforge review apply data\swap\swap-decisions.apply.txt
```
The key authenticated, and the tool wrote authenticated `<run>.review.json` under `data\swap\runs\` (reviewer
`laure`) plus the 8 `approved\` copies — e.g. `147369a8….review.json` → `"decision": "approved"`,
`"reviewer": "laure"`. The mechanism was also verified end-to-end separately: a valid key recorded the
decisions with the name derived from the key; a wrong key was refused and recorded nothing
(`docs/report/evidence-appendix.md`, E11).

So the swap now has two records: the **experimental ledger** (name, non-blind, the ~46 ms cluster above) and
the **authenticated** `.review.json` files (key-validated, reviewer `laure`). The **frozen** runs were
reviewed the same authenticated way by a different reviewer of record, `marwa` — two distinct key-holding
reviewers across the two cohorts, which is stronger than one reviewer deciding everything. The human still
supplies judgment + accountability over a deterministic rubric, not a second subjective score; the non-blind
timing limitation is unchanged.

## Honest framing (consistent with REPORT.md §4 and §6)

The SRP-1.0 rubric is deterministic by design, so the mechanical outcomes could in principle be automated.
What the human supplies is **authorization, accountability, and responsibility for the decision** — plus a
check that the evidence each mechanical outcome rests on is correct and complete, and a place to catch
anything outside the rubric. The review being **non-blind and batch-recorded** is already stated as a
limitation; this note is the full disclosure behind that line. The claim is *not* that a human out-scores an
equivalent automated reviewer on this rubric.

## Reproduce

```
# mechanical outcomes (deterministic, no human):
uv run python scripts/swap_review_evidence.py --runs data/swap/runs
# recorded decisions (stamped ledger):
cat data/reviews/swap-review-decisions.jsonl
```
Each ledger row's `final_decision` equals the mechanical `outcome` for its `run` id (verified in
`docs/report/evidence-appendix.md`, E8–E9).
