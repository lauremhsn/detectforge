# DetectForge — submission manifest & verification

What goes in the submission, what stays local, and the exact commands to verify a clean checkout.

## Include (commit)

- `src/**`, `tests/**`, `scripts/**`
- `docs/**` (REPORT.md, evidence-appendix.md, submission-manifest.md, swap-review-protocol.md,
  swap-review-integrity.md, agentops-analysis.md, engineering-impact.md, independent-verification.md,
  system-design.md, results.md, failure-matrix.md, limitations.md, …)
- `data/snapshot/runs/**` — frozen runs; the headline reproduces from these
- `data/eval/**` — dataset + the cited `results/*.json` (rule_audit, comparison_test, simple_hardener,
  elastic_parity, reviewer_check)
- `data/swap/runs/**` — swap run JSONs **and** the key-authenticated `*.review.json` + `approved/*.yml`
  (C10 evidence); `data/swap/swap-decisions.apply.txt` (the review-apply input)
- `data/reviews/swap-review-decisions.jsonl` (experimental ledger) + `swap-artifact-fingerprints.txt`
- `pyproject.toml`, `uv.lock`, `.github/workflows/**`, `README`, `.gitignore`, `GRADING_RUBRIC.md`
- `.gitattributes` — pins the fingerprinted artifacts (`data/swap/runs/**`, the manifest, the ledger) to
  byte-exact so hashes stay reproducible on any platform

**Two export paths (both ship):** the application's own export — per-SIEM packs + pull-request-to-a-rules-
repo (`src/detectforge/rules/export_pack.py`, `export_pr.py`, PR #161, with `tests/test_export_pack.py` /
`test_export_pr.py`) — comes from current `main`. Our V2 `deploy-additive` (`src/detectforge/deploy.py`,
`tests/test_deploy.py`) is the separate additive-deployment research demonstration. Both are included; see
REPORT §4.

## Keep local / exclude

- `.env` — **never commit** (holds OPENROUTER_API_KEY)
- `.venv/`, `__pycache__/`, `.pytest_cache/`, `data/exports/`
- `issue_dump/` — GitHub-issue scaffolding, not a deliverable
- `swapped_split/` — keep `run_swapped.py`, `union_score.py`, `run.log` as swap provenance; the 11 `*.yml`
  are redundant (embedded as `final_rule_yaml` in `data/swap/runs/*.json`)

## Clean-checkout dependencies that bite

- `uv sync --all-groups` — fpdf2 is in the `ui` group; the full suite needs it
- the SigmaHQ corpus is **fetched, not committed** (it isn't in the archive) — run `uv run detectforge
  sigmahq fetch` to re-run the C1 audit from source or clear the one skipped test; the committed
  `data/eval/results/rule_audit.json` already holds the C1 result. `data/eval/results/sysmon_events.jsonl`
  (committed) for `reviewer_check.py`
- Offline reproduction needs **no** API or Langfuse keys

## Verify (Windows CMD, repo root, controlled config)

```
ren .env .env.bak
uv sync --all-groups
uv run detectforge eval compare --runs data\snapshot\runs --split test
uv run python scripts\diagnose_authoritative.py
uv run python scripts\diagnose_authoritative.py dev
uv run python scripts\swap_review_evidence.py --runs data\swap\runs
uv run pytest -q
ren .env.bak .env
```

Expected: community 82/83, adapted 94/88 (8.0 calls), written 83/76 (13.2); test after-review **50% / 0
approved**; dev **85% / 1**; swap **8 approve / 2 reject / 1 not-reviewable**; **479 passed, 1 skipped** (`test_demo` needs `sigmahq fetch`). Run without a
local `.env` — a local `.env` shifts `eval compare` run-matching (adapted overall 94→78, held-out 88→77,
tuning 100→79, 3 missing-run warnings).

The block above reproduces the headline **offline** from the frozen runs — the SigmaHQ corpus is not
needed for it. To re-run the C1 audit from source or clear the one skipped test (`test_demo`), first run
`uv run detectforge sigmahq fetch` (network, no keys), which populates `data/sigmahq*/`; the full suite
then reports **480 passed**.

## Authenticated swap review (done)

Recorded 2026-12-04 via `detectforge review apply` (reviewer `laure`, key-validated); records at
`data/swap/runs/*.review.json`. Frozen runs' reviewer of record is `marwa`. Re-run only needs a reviewer
key configured; the key-authenticated records already stand. Procedure + distinctions: `swap-review-integrity.md`.
