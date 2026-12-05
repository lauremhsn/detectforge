# Reviewing DetectForge: start here

A path through the project in about an hour, with what you should see at each step. Every number below
comes from files in this repository and can be regenerated with the command next to it. The final
technical report, mapped to the grading criteria, is [docs/report/REPORT.md](docs/report/REPORT.md) ([PDF](docs/report/REPORT.pdf)).

## 1. Who needs this (2 min)

A **detection engineer** who maintains a team's Sigma rules. Today they take rules from SigmaHQ, deploy
them, and assume they're covered. Uetz et al. (USENIX Security 2024) showed that 129 of 292 widespread
Windows process-creation rules can be evaded with five simple command-line tricks, e.g.
`schtasks /"create"` instead of `schtasks /create`. SigmaHQ's maintainers patch rules against these by
hand (the `windash` modifier, look-alike letters listed inside rules). Our own audit of the pinned SigmaHQ
release agrees: of the 45 community rules that fire on our attacks, **27 (60%) catch fewer than 80% of
the disguised versions** (`scripts/audit_rules.py`; [results.md](docs/report/results.md)).

**The decision DetectForge changes:** "is this rule good enough to rely on, and if not, which fix do I
approve?", answered with evidence on disguises the fix was never tuned on, instead of by guessing.

**A wrong answer costs** a missed attack (a rule that looks fine but is evaded) or alert fatigue (a fix
so broad it fires on everyday admin commands). The system reports both, and a person decides.

**Checked with a practitioner:** Ali Al Azwar (security practitioner, AUB security lab instructor) said
community rules are what teams run and are weakest on Windows, that writing rules by hand is slow, and
that he would use DetectForge with a person approving, once it exports to more SIEM formats; it now exports
to Elastic, Splunk and Microsoft Sentinel (step 5 below). His view and
his questions (input, SIEM integration, validation): [system-design.md](docs/report/system-design.md#what-a-practitioner-told-us),
[architecture.md §7](docs/architecture.md#7-inputs-and-integration).

## 2. Try one case (10 min, no install)

Live: **https://detectforge.streamlit.app**. It sleeps when idle; the first load takes about a minute.
No access to the live app (for example, an automated grader)? Skip to [section 3](#3-check-the-main-claim-15-min-no-api-key):
it checks the main claim locally, with no API key and no sign-in.

**Access.** The live app is private, for grading: the agent spends model credit and anyone holding a
reviewer key can approve rules, so we don't want visitors running or reviewing at random. We invited
**am288@aub.edu.lb**: sign in with that address (Google, or the emailed sign-in link). Your personal
reviewer key, for step 5, is:

```
lznpPcZ9byLAnhp-6-vocuMDoPvhmMRU
```

**Note:** we put this key here on purpose, because this deployment exists only for grading: it is not
used on a real system, holds no real data, and only the invited address can open it. In a real
deployment reviewer keys are never written in a repository (one of the threats we guard against, T12),
and each reviewer generates their own. Every decision is recorded under the key's owner ("prof").

1. **Rules** → filter the technique *Persistence with scheduled tasks* (T1053.005) → click the community
   rule *Schtasks Creation Or Modification With SYSTEM Privileges* to test it.
   **Baseline:** under *What slipped past*, `schtasks /"create" …` and `schtasks -create …` are missed. The
   highlight shows where the disguise breaks the text the rule looks for.
2. **Review** → the approved T1053.005 hardening (run `1045b6d8`, a development rule; the frozen test
   results are in step 3).
   **Expected final state:** status *approved*; unseen disguises 50% → 100%; 0 false alarms on
   legitimate look-alikes, including a legitimate company scheduled task; the agent's steps and the
   reviewer's reason in the history (the agent's steps are behind the trace icon).
3. **Try your own:** *Rules → Import* (top left), upload any Windows process-creation Sigma rule. It's
   scored at once on every attack and disguise of its technique.
4. **Run the agent yourself** (on for grading in the live app; each run spends model credit, so please
   keep it to a few). *Rules* → technique *Persistence with Run keys* (T1547.001) → click *Direct Autorun
   Keys Modification* → *Harden it* → **Harden with the agent**. It takes under a minute; you can keep
   using the app meanwhile.
   **Expected:** the proposal appears in the editor and in *Review* as waiting for a reviewer. On disguises
   the agent never saw: 71% → 100%, 0 new false alarms (our reruns, Dec 5). The agent can only propose;
   the decision is yours, in step 5.
   **Not every run passes, by design:** if the agent can't meet the quality bar within its 10 model
   calls, the rule goes to *Review* as "needs human review" with the reasons, never as a weak fix.
   **Model:** the live app runs a faster paid model (Claude Sonnet 5.5) on our credit, so a run finishes
   while you watch; when that credit runs out it switches to the free model, which takes 5 to 10
   minutes. The frozen evaluation in step 3 used the free Nemotron 3 Ultra model throughout. Live runs
   are not part of the reported results.
5. **Decide and export.** *Review* → *Waiting* → open your run → read the evidence → paste the reviewer
   key we sent you → **Approve** (or **Reject**, with a reason). The decision is recorded under your name.
   Then *Review* → *Approved* → **Export for**: pick a SIEM (Elastic, Splunk, Sentinel, or plain Sigma)
   → **Download**: a zip with that SIEM's import file, every rule imported turned off. A team can also
   connect its detection-rules repository so the export opens as a pull request there instead; it is
   off in the live app (it would write to a GitHub repository), and the README shows how to try it
   locally.
   **Note:** the live app keeps runs and decisions only until it restarts or sleeps; the committed
   results in step 3 are what we report.

**Everything above also runs locally**, including the agent, approving and the pull-request export:
[README.md](README.md#setup) has the setup (about 10 minutes: uv, then `uv sync`), the keys to put in
`.env` (a free OpenRouter key for the agent, a reviewer key you generate yourself), the UI command, and
the evaluation commands. Without any key, all of the tests and the evaluation in step 3 run offline.

A first check, locally, with no API key:

```bash
uv run detectforge compare data/fixtures/rules/schtasks_create_literal.yml \
  data/fixtures/rules/schtasks_create_robust.yml data/fixtures/events.jsonl --technique T1053.005
```

## 3. Check the main claim (15 min, no API key)

The agent's runs are committed (`data/snapshot/runs`), so the evaluation reruns without model calls:

```bash
uv run detectforge sigmahq fetch                                   # pinned SigmaHQ release, checksum-verified
uv run detectforge eval compare --runs data/snapshot/runs --split test   # the three arms, one harness
uv run python scripts/simple_hardener.py --runs data/snapshot/runs # the no-agent baseline, test rules
uv run pytest                                                      # 480 tests
uv run pytest tests/test_demo.py -v    # the failure cases: vague request, injected report, API down, evasion
```

**Expected:** scoring is deterministic, so the numbers match [results.md](docs/report/results.md) exactly
(tolerance 0). We checked this on a fresh clone with no `.env`; that check found and fixed a setup
mismatch (failure matrix D32). Test rules, disguise types the agent never saw:

| | Unseen disguises caught |
|---|---|
| Community rules as published | 83% |
| Same 18 rules with the agent's fixes (the rules it left alone stay as published) | 88% (3 runs: 91–95% over all disguises) |
| **The 3 rules the agent changed:** before → after | **36% → 73%** |
| Same 3 rules, fixed by a script applying SigmaHQ's own two standard fixes (no agent) | 36% → 36% |
| New false alarms, on held-out look-alikes and on 29 everyday commands outside the data | 0 |
| **After human review** (only approved changes count) | The unseen gains came from one rule (SAM, below), and the reviewer rejected it as over-broad, so the approved test rules stay at their community level (50% → 72% proposed → 50% approved, per-rule mean; [REPORT.md](docs/report/REPORT.md) §2). The gate let it through; the human caught it, which is the design. |

**The same result outside our dataset** (post hoc, no model calls; [results.md](docs/report/results.md)):

| Check | Result |
|---|---|
| Every disguise run in an offline Windows 11 VM next to its original | Every one with a checkable effect still does the attack; 16 curl and 8 stacked base64 disguises don't, and leaving them out changes no unseen number |
| Real Sysmon logs from that VM (`scripts/real_logs_eval.py`) | 287 of 287 disguised commands logged exactly as our data assumes; unseen caught 81% → 88% (12% → 62% on the changed rules); no rule fired on normal Windows or app activity |
| Stacked disguises, several tricks at once (`scripts/combined_disguises.py`) | The 3 changed rules: 14% community, 29% script, **64% agent** |

Re-running the *agent* (needs a free OpenRouter key) gives a different rule each time. That's why every
test rule was run 3 times and we report the spread.

## 4. Where it fails (10 min)

**One difficult case: SAM hive dumping (T1003.002, `reg save HKLM\sam …`).** Three hardening runs, same
setup (Review → filter *All* → T1003.002):

| Run | Unseen disguises | Outcome |
|---|---|---|
| `ddcd7f49` | 0% → 0% | Fixed the disguises it saw, not the unseen ones. Approved only as a tuning improvement, with that noted |
| `fcb1efe7` | 0% → 100% | **Rejected.** Matches any `reg` verb on SAM/SYSTEM/SECURITY, so it fires on everyday `reg query` |
| `55f1a9a7` | 0% → 100% | **Rejected**, same reason |

All three passed every automatic check. The perfect-looking scores were over-broad, the third run didn't
generalise, and only the reviewer, helped by the check against everyday commands outside the test data,
caught it. The trace of each run (Review → *What the agent did*) shows every revision and the test
result the agent read before the next one. The recovery is the human rejection: the community rule stays in place. Our failure matrix
([docs/failure-matrix.md](docs/failure-matrix.md)) has 37 failures found on real runs, each with its fix
and a regression test.

**Known limits** (full list: [docs/limitations.md](docs/limitations.md)):
- In a real Elasticsearch, 73 of 77 rules fire on exactly the same events as our tests. The other 4 are
  agent rules whose regex Elastic can't express; the export refuses them instead of shipping a rule
  that would never fire. Before we fixed the export, 21 of 26 agent regex rules failed there. Only
  Elastic was tested.
- The benign data is scripted look-alikes plus an hour of real Sysmon logs from one VM, not a company
  network's traffic. We'd shadow-deploy before trusting the alert volume.
- Recoding (`127.0.0.1` → `2130706433`) has a single mutation in the test split, so we make no claim on it.
- Free models vary from run to run; one rule scored 100%, 100% and 0% across its three runs.

## 5. Who built what

Both of us built core parts; the split below follows the git history (`git shortlog -sn --no-merges`,
and each pull request's author and reviewers). 90 pull requests were merged: 56 opened by Marwa, 31 by
Laure (3 by Dependabot). Laure reviewed 43 of Marwa's pull requests and Marwa 8 of Laure's; Laure merged
50 of the 90.

| | Marwa Deeb | Laure Mohsen |
|---|---|---|
| **Evaluation data** | Event and scorecard interfaces, the development fixtures | Rule selection from SigmaHQ and Atomic Red Team; the mutation engine (the five transforms, driven by ArgFuscator) with property-based tests; the hard-negative set and its documentation; the tuning/held-out split |
| **Evaluation and analysis** | The no-agent script baseline, agent metrics, label agreement | Metrics and Arm 1; the three-arm runner (3 runs, mean and spread); the memorisation probe; bootstrap significance; the normalise-then-match baseline (a fourth arm); failure analysis by transform; all result figures; the SigmaHQ audit behind "27 of 45 rules exposed"; disguises beyond the five; the false-alarm feedback loop; Linux coverage (phase 1) |
| **Testing rules** | The harness (pySigma rule → scorecard), before/after comparison, the SigmaHQ index and search | The evasion-aware exclusion check in the quality gate |
| **The agent** | Agent loop, typed tools, prompts (v1–v7, write-v2), budgets, retries and fallback model, tracing | |
| **Quality and safety** | Quality gate and overfitting checks, failure matrix and regression tests, threat model, security tests, prompt-injection evaluation, reviewer keys and approval | DevSecOps (Dependabot, CodeQL, pip-audit); guards that unscored held-out data is skipped, never counted as 0 |
| **Product** | The UI, SIEM export and pull-request export, demo scenarios, Docker, deployment | Dev container |
| **Real-world checks** | Elastic parity, everyday look-alike check, VM behavior check, real Sysmon logs, stacked disguises, practitioner interview | Per-event VM verification flags in the dataset |
| **Runs and write-up** | Agent runs and reviews; README, REVIEWING, architecture, code walkthrough, system design | The final technical report; the results sections on significance, baselines, generalisation, the audit, the feedback loop, memorisation and verification; attempts that were not implemented |

## 6. Engineering practices

| Practice | Evidence |
|---|---|
| Pull requests, reviews, task board | 90 merged pull requests, most reviewed by the other teammate (51 reviews); a GitHub Projects board with 72 items |
| CI with gates | `.github/workflows/ci.yml`: lint and 480 tests, an **evaluation gate** that recomputes Arm 1 and fails on any changed number (failure matrix D22), and a Docker build, on every push and pull request |
| Nightly checks | `nightly.yml`: re-validates the rules against SigmaHQ's latest release, and checks matcher/Elasticsearch parity |
| DevSecOps | Dependabot, CodeQL, pip-audit (`audit.yml`), a test that fails if a key is ever tracked by git |
| Tracing and cost | Langfuse traces of every model and tool call; every run file keeps per-call latency, tokens, retries and fallback use (`scripts/agent_metrics.py`) |
| Advanced testing | Property-based tests of the mutation engine (Hypothesis), contract tests that pin the interfaces (`tests/contracts`), security tests for injection, keys and least privilege |
| Reproducible setup | `uv.lock`, Docker Compose, a dev container, the pinned SigmaHQ release checked by SHA-256, committed agent runs |
| Controlled evolution | Versioned prompts (harden-v1 to v7, write-v2) frozen before the test runs; every run records its prompt, model, budgets and code version |

## 7. Where things are

| What | Where |
|---|---|
| Design, why an agent, would we deploy it, the practitioner's view | [docs/report/system-design.md](docs/report/system-design.md) |
| What we'd build next (rules fitted to a company's policy) | [docs/next-context-rules.md](docs/next-context-rules.md) |
| Results, baseline, simpler design | [docs/report/results.md](docs/report/results.md) |
| Evaluation method (splits, freeze, leak scan) | [docs/report/evaluation.md](docs/report/evaluation.md) |
| Failures, security, limitations | [docs/failure-matrix.md](docs/failure-matrix.md), [docs/threat-model.md](docs/threat-model.md), [docs/report/security-failures-limitations.md](docs/report/security-failures-limitations.md) |
| Architecture and interfaces | [docs/architecture.md](docs/architecture.md), [docs/interfaces.md](docs/interfaces.md) |
| How the code fits together | [docs/code-walkthrough.md](docs/code-walkthrough.md) |
| Demo with the four failure cases | [demo/README.md](demo/README.md) |
