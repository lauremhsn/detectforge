# Independent verification — final technical candidate

Candidate: `b287c852676fb8377ec17a87cf81bb4fb56e8aa2` (GitHub ZIP comment identifies this commit; not a Git object verification). Archive SHA-256: `ca2f41775dba74f9e42910a16772026c0b38858f9b0b65ee506e0421756b5d72`.

## Independently executed checks

In a separate Linux environment, extracted the uploaded archive to a temporary directory. No `.env` or `.git` directory was present. Original archive unchanged.

- Recomputed raw-byte SHA-256 against the supplied manifest: 11/11 swap run files and 1/1 protocol document match.
- Compared each of 11 experimental ledger decisions to the latest corresponding application review history and approved artifact presence: 11/11 agree (8 approved, 2 rejected, 1 not-reviewable; 10 review histories).
- Compared all eight approved YAML files to the corresponding saved run's `final_rule_yaml`: 8/8 identical decoded text.
- These checks establish artifact consistency, not the identity of the person entering a credential, the chronology of review, or fresh event-level scoring.

Executed from extracted root with available Python 3.13.5:

```sh
PYTHONPATH=src python -m pytest --noconftest tests/test_export_pr.py tests/test_workflows.py -q
```

Observed: `10 passed in 0.09s` (five application export tests and five workflow tests). The export tests inject simulated transport; no real external calls or PRs were made. `--noconftest` bypasses the dependency-heavy shared fixture file; these particular tests do not require its fixtures.

Application failure case: `test_a_failure_names_the_step_and_status_but_never_the_token_or_the_response` passed; verifies safe error reporting after a simulated final PR-request failure. Invalid-setting tests verify refusal before transport calls. Successful-path test verifies new-branch export without base-branch update. Residual risk: source creates a branch before requesting the PR; no cleanup/rollback is implemented for a failed final request. Tests do not establish full recovery or real service behavior.

## Blocked execution

Only Python 3.13.5 available; repository requests 3.12. Attempted:

```sh
uv sync --all-groups --offline --no-python-downloads --python /usr/bin/python3.13 --frozen
```

Observed failure: uncached `pygments==2.21.0` wheel; network disabled for offline install. `sigma`, `langfuse`, `hypothesis`, `streamlit` not installed in available interpreter.

```sh
PYTHONPATH=src python -m detectforge.cli eval compare --runs data/snapshot/runs --split test
```

Observed `ModuleNotFoundError: No module named 'sigma'`. No main evaluation result generated. Full suite and authoritative diagnostics not independently executed. The archive also lacks `data/sigmahq`; `REVIEWING.md` lists `uv run detectforge sigmahq fetch` as a prerequisite, but the submission manifest's verification command sequence omits it. Fresh-checkout instructions should include the pinned, checksum-verified reference-corpus acquisition step.

## Interpretation

C13: independently executed application failure case and artifact consistency verification against the pinned technical candidate; main evaluation execution remains blocked by environment. Do not claim full independent reproduction. Earlier team-operated results and the reported integrated 479 passed / 1 skipped remain distinct from these 10 independently executed tests. Later local grading-rubric changes are outside this archive's scope.
