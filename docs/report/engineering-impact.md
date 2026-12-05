# Engineering impact — evidence for C7, C12, C13 and engineering bonus

**Status:** Evidence map drafted from the supplied repository archive. Historical incidents below are documented by the team in `docs/failure-matrix.md`; the independent check described separately was performed on the archive. This document does not claim that the entire final application was independently run.

## 1. Demonstrated engineering impact

The grading rubric awards additional engineering credit for practices beyond the minimum with demonstrated impact. The strongest evidence is not the number of tests but the connection between a real failure, a corrective change and a check that prevents its recurrence.

| Incident | Observed problem (team record) | Corrective action (team record) | Verification entry point |
|---|---|---|---|
| D27 — CI workflow validity | An invalid YAML workflow prevented CI from running; four PRs were merged without CI results. | Fixed the workflow and added workflow-structure validation to the test suite. | `tests/test_workflows.py` |
| D32 — configuration reproducibility | A fresh clone yielded 77% instead of 88% because three saved test rules were missing from the comparison under different default configuration. | Aligned default configuration and example configuration with the frozen setup. | `tests/test_config.py::test_a_clean_checkout_reproduces_the_frozen_setup` |
| D33 — stable experiment ordering | Identical saved results gave different reported repeat spreads when file modification times changed across environments. | Replaced filesystem-time-dependent ordering with a stable trace identifier. | `docs/failure-matrix.md` D33; documented comparison rerun in `REVIEWING.md` |

These incidents provide concrete examples of CI reliability, configuration discipline and deterministic experiment reporting. They should be accompanied by original commit/PR references where available. Historical incident descriptions do not establish that current code is free of all similar defects.

## 2. Independent verification performed on the archive (D27)

I read `tests/test_workflows.py` and all four `.github/workflows/*.yml` files directly from `detectforge.zip` without opening the environment file or running application code.

Using the installed PyYAML parser, all four workflow documents parsed as mappings with nonempty `jobs`; each job contained `steps` or `uses`:

| File | YAML/structure check |
|---|---|
| `.github/workflows/audit.yml` | Pass |
| `.github/workflows/ci.yml` | Pass |
| `.github/workflows/codeql.yml` | Pass |
| `.github/workflows/nightly.yml` | Pass |

A synthetic YAML fixture containing the historical unquoted step label with a colon followed by a space raised a `yaml.scanner.ScannerError`. This independently reproduced the documented parser failure class, without modifying any archived file. The actual test in the snapshot validates workflow YAML and required job structure; it is not a general semantic validator for GitHub Actions.

This is a narrow independent structural check and failure reproduction. It is not a GitHub Actions execution, a verification of historical CI logs, or a rerun of the project's full evaluation.

## 3. Independent inspection of the D32 regression test

`tests/test_config.py::test_a_clean_checkout_reproduces_the_frozen_setup` explicitly removes `DETECTFORGE_` environment overrides, constructs settings without an environment file, and checks saved run provenance against current default model and budget settings. It excludes the separate budget-ablation configuration. The test also requires checking more than 100 applicable saved runs. Its source was inspected; it was not executed in this audit.

This provides a targeted contract check addressing the documented setup failure. A clean final submission checkout must still reproduce the reported main results; configuration matching is not a substitute for executing the evaluation.

## 4. Suggested grading-map references

- **C7:** D32 or D33 as a traceable diagnosis and documented retest; supply the exact historical result and final verification output. A complete C7 anchor still requires trace evidence, not merely a failure-matrix entry.
- **C12:** D27 and D32 show targeted tests addressing concrete broken contracts. Pair them with the final suite result and a valid workflow completion check.
- **C13:** D32/D33 demonstrate the importance of reproducibility engineering. The independent D27 failure check is supporting evidence; the professor's requirement for an independent main-test rerun is still outstanding for the final snapshot.
- **Engineering bonus:** Lead with the actual historical impact of D27, D32 and D33. Cite CI/test artifacts and original commit/PR history rather than claiming credit solely for tooling presence.

## 5. Remaining verification before submission

The repository maintainer should execute `uv run pytest tests/test_workflows.py tests/test_config.py -q` in the final submission snapshot and record the actual output. Add historical commit/PR links to D27/D32/D33 if available, and pair the documented historical fixes with the final valid-workflow result. No execution outcome is supplied here for that command because it was not run in this independent environment.

## 6. Artifact identity for this inspection

The following SHA-256 values identify the inspected snapshot files (not a claim about the final submission):

| File | SHA-256 |
|---|---|
| `docs/failure-matrix.md` | `3a4eb69ef4686c3fc3d8655c04b480d2fb7ac58df275896ad65be30eb2f92703` |
| `tests/test_workflows.py` | `abf29705e5cf5725a79bf9fa1166fc86068e2620834c45dd23c0385def44b3db` |
| `tests/test_config.py` | `4c406a1fa478e7425560535d54d730673f566ba44fcc35d63634384f56a5312c` |

Update the evidence links and verification record when integrating with the final candidate. Preserve the distinction between documented team results, independent structural checks and unexecuted verification requests.
