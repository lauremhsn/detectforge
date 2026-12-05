# DetectForge — Application rubric evidence map (working draft)

EECE 503P/798S · Fall 2026 · Laure Mohsen and Marwa Deeb

This is an index to evidence, not a self-awarded grade. Paths are relative to the repository root. The official application rubric (pages 2–3) governs assessment. References are based on the public repository and team-supplied report; final local artifacts and results remain to be checked against the submission version. Remove working notes only after checking the corresponding evidence.

Start with [REVIEWING.md](REVIEWING.md), then [technical report](docs/report/REPORT.md) and [evidence appendix](docs/report/evidence-appendix.md). The latter two paths are team-reported additions awaiting final checkout verification.

| Criterion | Evidence location | Full-credit verification / expected evidence |
|---|---|---|
| C1 User and workflow | [Review guide §1](REVIEWING.md#1-who-needs-this-2-min), [system design](docs/report/system-design.md), audit evidence E1 | Document actual analyst task, practitioner observations, applicable population and risk; audit denominator 27/45, not all rules. |
| C2 Success and user value | [Acceptance policy](docs/report/system-design.md#when-is-a-result-acceptable), report §1, review protocol | Confirm development-only threshold sensitivity, distinguish gate and final authorization, inspect acceptance and refusal on documented cases. |
| C3 Agentic design | [System design](docs/report/system-design.md#why-an-agent), [evaluation](docs/report/evaluation.md), report §2 | Verify matched simpler-design comparison and show a specific trace decision with its recorded consequence. Reconcile differing comparison outputs before claiming an advantage. |
| C4 Baseline and test design | [Evaluation](docs/report/evaluation.md), report §2, evidence appendix E2–E6 | Establish case selection, frozen configuration, information access, budgets and weighting. Distinguish probe result from absence of pretraining exposure. |
| C5 Task completion | [Review guide](REVIEWING.md), report §2 and §4, evidence appendix E2/E5/E8 | Independently inspect completed final states on fresh authorized fixtures. Report attempted, completed, approved and improved separately; include variation and limits. |
| C6 Tools, state and interface | [Interfaces](docs/interfaces.md), [architecture](docs/architecture.md), [failure matrix](docs/failure-matrix.md) | Identify exact malformed-response or stale-state interface test, expected and actual user-visible result and state scope. |
| C7 Traces and diagnosis | [Failure matrix](docs/failure-matrix.md), review guide §4, report §3 | Link an actual trace to diagnosed fault, corrective change and replay or retest; report observed outcome. |
| C8 Operating constraint and cost | [Evaluation — Efficiency](docs/report/evaluation.md#efficiency), evidence appendix E3 | Verify latency, calls, tokens, failed-attempt costs and budget trade-off with explicit cohort and denominator. Cost per approved improvement is undefined for a cohort with no such improvements. |
| C9 Failure handling | [Failure matrix](docs/failure-matrix.md), [demo guide](demo/README.md) | Identify harder partial-completion/retry fixture and verify final state, recovery and absence of unintended duplicate side effects. |
| C10 Security and human control | [Threat model](docs/threat-model.md), [security analysis](docs/report/security-failures-limitations.md), review integrity note | Verify legitimate and unauthorized access, protected final state and residual risk. Separate experimental ledger from authenticated application authorization. |
| C11 Error analysis and regression | [Failure matrix](docs/failure-matrix.md), [results](docs/report/results.md), report §3–4 | Connect observed failure to follow-up test, remaining failure frequency or severity and scope of engineering response. |
| C12 Engineering quality | [Architecture](docs/architecture.md), [interfaces](docs/interfaces.md), [failure matrix](docs/failure-matrix.md), [tests](tests/) | Show specific broken-contract detection and valid workflow completion after correction; D32 is a documented candidate. |
| C13 Reproducibility and report | [Review guide](REVIEWING.md), report §0, evidence appendix | Independent reviewer runs main evaluation and one failure case from final snapshot, records version, inputs, commands, observed results and tolerance. |

## Engineering impact candidates

- D32: documented configuration mismatch found in a fresh checkout; targeted configuration regression test. Verify final snapshot independently.
- D33: documented result-ordering reproducibility defect. Link exact retest output.
- Contract tests and CI: identify concrete failure caught and subsequent successful run rather than treating a tool inventory as demonstrated impact.

## Final verification record (pending)

Record final commit, exact command, artifact path, expected result, observed result, verifier, and any blocker for each check. No check has been executed by the author of this draft. Do not claim independent reproduction or personal-key authorization based on copied output or a reviewer-name field alone.
