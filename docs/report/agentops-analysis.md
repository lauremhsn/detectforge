# AgentOps and operating constraints — C8 evidence audit

**Status:** Independent inspection of the supplied `detectforge.zip` snapshot; integration draft. This document distinguishes inspected saved metrics, new arithmetic, and checks still required on the final submission candidate. No model calls were made and no experiment artifacts were modified.

## 1. Rubric requirement

C8 requires a measured operating constraint, relevant latency/usage/cost per successful task, variation of the limiting condition, inclusion of failed attempts in cost, and an explanation of when the constraint changes the recommendation.

## 2. Existing test-cohort accounting

Source: `data/eval/results/agent_metrics_test.json`; supporting definitions: `scripts/agent_metrics.py` and `docs/report/evaluation.md`.

| Outcome/resource | Hardened | Written |
|---|---:|---:|
| Runs included in saved quality metrics | 9 | 54 |
| Additional excluded outage | 0 | 1 |
| Candidate submitted | 9/9 | 50/54 |
| Gate passed | 9/9 | 45/54 |
| Candidate approved | 7/9 | 27/54 |
| Budget exhausted | 0/9 | 7/54 |
| Total recorded model calls (evaluated runs) | 72 | 593 |
| Mean recorded tokens per evaluated run | 67,319.67 | 69,366.48 |
| Mean recorded elapsed seconds | 321.73 | 122.97 |
| Model calls per approved candidate (evaluated runs) | 10.29 | 21.96 |

Approval is not the same as an improvement: the frozen hardening cohort produced zero approved held-out improvements, so calls per approved held-out improvement are undefined (no successful outcome), not zero. The writing arm's approvals are a separate outcome with a different task and must not be interpreted as hardening gains.

## 3. Outage-inclusive resource accounting

The saved metric implementation excludes outage rows from both quality and resource calculations (`scripts/agent_metrics.py`, `summarise`, lines 183–189 and 237–244 in the inspected snapshot). It does include other unsuccessful non-outage attempts in the numerator for calls per approved candidate.

The archive contains a test-technique, `write-v2`, 15-call-budget outage artifact at `data/snapshot/runs/fe2d110054194b319a1bc38c2ba6f373.json`. Its recorded model calls: 4; prompt tokens: 7,253; completion tokens: 368; duration: 49,929.71 s. The test selection file places its technique in the test cohort. This is consistent with the single excluded test-writing outage, but the final cohort-selection code should explicitly confirm membership before publication.

Conditional on that confirmation:

| Resource/outcome | Outage excluded | Outage included |
|---|---:|---:|
| Attempts | 54 | 55 |
| Approvals | 27 | 27 |
| Approval rate | 50.00% | 49.09% |
| Total recorded calls | 593 | 597 |
| Calls per attempted run | 10.98 | 10.85 |
| Calls per approved candidate | 21.96 | 22.11 |
| Total recorded tokens | 3,745,790 | 3,753,411 |
| Tokens per approved candidate | 138,732.96 | 139,015.22 |
| Mean recorded elapsed seconds per attempt | 122.97 | 1,028.55 |
| Mean recorded elapsed minutes per attempt | 2.05 | 17.14 |

Arithmetic: total calls = sum across attempts; calls per approval = total calls / 27; outage-inclusive mean elapsed time = (54 × 122.97148148 + 49,929.71) / 55. These are recorded model-call and token counts, not necessarily provider-billed requests or tokens. The long elapsed duration is a recorded value, not an independently verified provider response time or active user wait. Confirm its meaning; do not silently discard it, and do not attribute its entire duration to the provider without evidence.

Free-tier model expenditure is reported as $0 in the original evaluation documentation. This does not include reviewer labor, infrastructure, waiting or quota opportunity cost. Paid-model prices in the original report are illustrative estimates, not actual expenditure. Exact hypothetical paid-model costs require separate input/output token totals, the stated rates, and explicit treatment of failed requests. Do not infer dollar cost from model-call counts alone.

## 4. Existing operating-condition variation (development only)

Source: `docs/report/results.md`, section “Dev ablation: model-call budget for writing”. Reported cohort: nine development rules, two executions per budget. The test budget remains frozen.

| Metric | 15-call limit | 25-call limit |
|---|---:|---:|
| Attempts | 18 | 18 |
| Gate passes | 10 | 17 |
| Gate pass rate | 55.56% | 94.44% |
| Budget-related failures | 8 | 0 |
| Total model calls (all attempts) | 212 | 216 |
| Calls per gate pass | 21.20 | 12.71 |
| Mean held-out coverage (reported scored subset of 16 runs) | 77% | 71% |

New descriptive arithmetic: gate pass rate difference +38.89 percentage points; total calls difference +4 (+1.89%); calls per gate pass decreased by 40.07%. The data do not establish improved final approval, better generalization, equal token consumption, equal monetary cost, or a causal latency benefit. Exact matched run identities and scored-subset selection still require verification. In particular, the saved `agent_metrics_dev.json` covers 27 writing runs, not the 18-run matched lower-budget subset, so its whole-cohort mean must not substitute for the ablation result.

## 5. Practical recommendation supported by these measurements

Use resource accounting and final task status, rather than candidate quality alone, to decide whether the workflow is worth using. Report gate passage, approval and approved improvement separately. For the evaluated frozen hardening cohort, no demonstrated approved improvement justifies a positive effectiveness claim. Preserve conservative authorization and communicate the limitations of free-tier availability. The development ablation supports a descriptive trade-off between the call limit and gate passage, not a claim of better deployment outcomes. The substantial recorded outage duration makes availability and elapsed-time reporting material even when the actual model fee is zero.

## 6. Final integration checks

- Confirm the excluded outage trace is the exact one in the saved test-writing metric cohort. Recompute operational resources with all attempted executions using explicit cohort manifests; keep quality metrics and outage-inclusive operational metrics separate.
- `agent_metrics.py` currently selects by prompt version, date, technique split and budget, rather than matching the complete per-rule dataset/setup fingerprint. This is an observed code property, not proof that its saved metrics are contaminated. Check membership against the authoritative cohort; prior diagnostics suffered from a related selection error.
- Explain 10.98 calls per writing execution in AgentOps versus 13.2 calls/rule in `eval compare`; verify the denominators/selection rather than merge the two statistics.
- Report separate input/output token totals, recorded failed-call counts, latency distribution (including outliers), and hypothetical costs only if the underlying data support them.
- Verify the matched 15/25 development ablation and document approval status or its absence. Do not rerun the frozen experiment to fill these reporting gaps.
- Link the verified final C8 evidence from `GRADING_RUBRIC.md`, `REPORT.md` and the existing evidence appendix. Avoid introducing duplicate contradictory totals.

Suggested existing command to validate locally (not executed by this independent audit): `uv run python scripts/agent_metrics.py --split test --runs-dir data/snapshot/runs`. For the 25-call dev reporting subset, the script accepts `--split dev --budget 25`; this does not by itself reconstruct the matched 15-call comparator. Confirm the exact arguments and outputs from the final snapshot.

**Independent audit scope:** The archive's saved JSON, reporting code and outage metadata were inspected directly. Arithmetic was performed independently. The repository's application and metrics scripts were not executed, so this document does not certify a full-credit C8 score or clean-checkout reproducibility.
