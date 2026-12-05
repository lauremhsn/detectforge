# Report section: Users, Agentic justification, System design

Draft text for the final report. Numbers are from the test split, run once after the prompts were
frozen (`detectforge export`, `scripts/agent_metrics.py`). Sources: `docs/architecture.md`, `docs/code-walkthrough.md`,
the code.

---

## Users and workflow

Detection teams deploy community Sigma rules and treat "we have a rule for this technique" as
"we are covered". Uetz et al. showed that assumption fails often: 129 of 292 widespread Windows
process-creation rules can be evaded with five simple command-line transforms. DetectForge serves the
people who have to close that gap:

| User | Their question | Where DetectForge answers it |
|---|---|---|
| SOC lead | Where are we weak, and can we prove it to an auditor? | Posture: coverage per technique, a downloadable report |
| Detection engineer | A new threat came in: are we covered? Can this rule be made harder to evade? | Threats, Rules: a measured verdict, then hardening |
| Senior reviewer | Is this proposed change safe to ship? | Review: a verdict, the evidence, approve or reject with a personal key |
| Platform owner | What does the agent cost, and does it fail? | Lab, traces, an export of every run |

The workflow mirrors how a detection engineer already works, with the slow parts automated:
**request → find existing rules → measure them against attacker variations → harden (or, if no rule
is usable, write one) → human approval**. The interface is not a chatbot: chat-like input is used only
for the request; decisions happen in a review queue with evidence.

### What a practitioner told us

We walked Ali Al Azwar through the system: he works in the field and teaches the lab
sections of AUB's security courses (interview on Dec 2, 2026). The notes below are paraphrased, and they
are his view, not our measurements.

- **The problem is real.** Community rules are what teams generally run, but they are weak in places,
  especially on Windows (he finds them stronger on Linux). Writing rules by hand takes a long time, and
  "those of us who work in this field know how much it hurts".
- **Hardening first is the right order.** He expected improving a community rule to beat writing one
  from scratch, which is what our results show (Arm 2 vs Arm 3).
- **He would use it, with a person approving.** He would trust it as part of his own setup, because it
  gives a baseline that someone reviews before use, and because someone finally checks a team's
  existing rules and decides whether to change them.
- **Before using it in production** he would want more output formats than Elastic (other SIEMs use
  their own query languages, which pySigma can map to).
- **Two directions he sees beyond our scope:**
  - giving hardened rules back to SigmaHQ;
  - adapting rules to one company's own situation, for example "RDP reaching a server outside working
    hours", where the community rule exists but without the time window, and the need can be business
    policy rather than security.

  Both are listed as next steps; the second needs event fields (time, user, logon type) we don't model
  today.
- He also asked the questions an operator would ask: what goes in, where the VM fits, how it sits next
  to a SIEM, how we validated it, and whether it learns over time. The answers are in
  [architecture.md §7](../architecture.md#7-inputs-and-integration).

## When is a result acceptable?

**The acceptance test for one proposal.** A hardened or written rule is ready for a decision when the
quality gate passes:
- it's valid Sigma and exports to Elastic EQL without being changed;
- it catches the original attacks and at least 80% of the disguised ones the agent tuned on;
- it loses no attack the original caught and raises no new false alarm on the tuning look-alikes;
- it narrows nothing the original had, and copies no test-specific strings or characters.

Then it is scored on what the agent never saw: unseen disguise types and held-out look-alikes, plus 29
everyday commands outside the dataset.

**What a wrong result costs.** A rule that's too narrow means a missed attack, the problem we started
from. A rule that's too broad means alert fatigue: analysts learn to ignore it. A rule that doesn't run
in the SIEM means silent non-coverage, which is why "exports to EQL" is a gate check.

**When the user can accept, and when review is needed.** Every rule needs a person's approval; the
review page tells them how much scrutiny it needs:

| The review page says | When | What the reviewer does |
|---|---|---|
| Ready for your decision | The gate passed, no new false alarms on held-out look-alikes, silent on the everyday commands | Checks the before/after on unseen disguises, approves |
| Check before approving | It fires on held-out look-alikes or on everyday commands outside the data | Looks at those commands: approving means they'd alert |
| Needs your judgement | The gate refused it (the run ended as "needs human review") | Approving overrides the checks, so the comment must say why |

The 80% threshold is a choice, and we checked how much it matters. The ablation
(`detectforge eval gate-thresholds`, dev runs only, so the test split stays untouched) shows the pass
rate is the same anywhere from 60% to 100%: proposed rules reach 100% on the tuning disguises or fail
for another reason. False alarms, not the threshold, are what limit quality. The threshold the
reviewer actually relies on is the unseen score shown next to it: on the test split, the rules the agent
hardened went from 36% to 73% on disguises it never saw.

## Why an agent

Most of DetectForge is deliberately *not* agentic. Searching rules, generating variations, replaying
rules on events, scoring them and deciding whether a proposal is acceptable are all deterministic code,
because those steps must be reproducible and auditable. The language model is used in exactly two
places, where deterministic code cannot do the job:

1. **Turning a request or threat report into ATT&CK techniques.** Free text varies too much for keyword
   rules alone; the model answers through one typed tool, and every technique it names is checked
   against the rule index (keyword search is the fallback).
2. **Revising a detection rule.** Hardening is an open-ended design task: the agent must understand the
   attack behavior, read which variations the rule misses, and rewrite its logic around signals every
   variant keeps, without breaking what already works or adding false alarms. There is no fixed recipe;
   it needs several rounds of *propose → test → read the feedback → revise*. That loop, driven by tool
   results rather than by a fixed script, is what makes it agentic.

We tested this rather than assuming it. A fixed script that applies SigmaHQ's own two standard fixes
(`windash`, no `.exe`) to every rule gains nothing on unseen disguises (83% → 83% on the test rules; 36%
→ 36% on the three hard ones), while the agent reaches 88% and 73% (results.md, "Could a simple script
do it?"). The recipe is worth running first, since it is free; the agent is for what it can't fix.

The agent's autonomy is bounded on purpose. It chooses which tool to call and how to revise the rule,
but it cannot see held-out data, cannot approve or deploy anything, and works within budgets. Code
decides whether its proposal is good enough to show as "passed", and a human decides whether it ships.

## Architecture

```
request ─▶ intake (LLM) ─▶ reference index ─▶ runner: harden or write?
                                                   │
                     tuning split only ─▶  agent loop (LLM) ◀─▶ 5 typed tools ─▶ harness, gate, index
                                                   │
                                     proposal or best attempt + full trace
                                                   │
             held-out split ─▶ runner scores before/after (no agent) ─▶ saved run + provenance
                                                   │
                                     Review (human, reviewer key) ─▶ approved/
```

The components that produce numbers (reference index, dataset, harness, quality gate, evaluation) are
plain, tested Python with no model involved. The **harness** replays a Sigma rule over JSON events and
returns a scorecard (hits, misses, false alarms, per evasion type); every number in the UI, the CLI and
the report comes from it. The **quality gate** is the deterministic referee: validity, deployability
(the rule must convert to an Elastic query), evasion resistance on the tuning variations, no lost
attacks, no new false alarms, broaden-never-narrow (every original field, exclusion and metadata kept),
and an overfitting linter (no characters or strings copied from the test attacks, no over-short values,
case-insensitive regexes).

## Agent design

- **One agent, typed tools.** A single agent with five tools, each with a Pydantic schema:
  `search_reference_rules`, `inspect_schema`, `validate_rule`, `run_tuning_set` and `submit`. Unknown
  tools and arguments are refused and fed back to the agent. A multi-agent design was not needed: the
  task is one coherent revision loop, and splitting it would add coordination without adding evidence.
- **Behavior-first prompting.** The prompt asks the agent to describe the attack behavior before
  writing, and to key on signals every variant must keep (the executable, short essential tokens)
  rather than literal strings.
- **The prompt evolved from failures.** Each version (harden-v1 to v7, write-v1 to v2) was a response
  to a failure on real dev runs, logged in the failure matrix: copied look-alike characters, invalid
  regex escapes, answers cut off by the output limit. Where a check could be written in code, it went
  into the gate instead, so it doesn't depend on the model following instructions.
- **Two paths.** If a usable community rule exists, the agent hardens it (the main path); only if none
  exists does it write a new one, with that technique's community rules hidden so the agent-written
  arm can't copy them.
- **Budgets and termination.** Per run: model calls (10 when hardening, 15 when writing), tokens,
  tuning runs, submissions, output length, timeouts. A run ends when the gate accepts a submission or a
  budget runs out; in the second case it is saved as *needs human review* with its best attempt and the
  reasons. Nothing fails silently.
- **Frozen before testing.** The writing prompt (write-v2) and the hardening prompt (harden-v7) are
  frozen by a test that fails if their text changes, before the test-technique runs.

## Reliability and AgentOps

- **Schema-validated outputs:** every tool input and every saved run is a Pydantic model.
- **Retries, fallback, degradation:** the client retries with backoff, then falls back to a second
  model; intake degrades to keyword search; a run that can't finish is saved for human review.
- **Tracing:** every model and tool call is recorded with latency, tokens, retries, fallbacks and
  errors, in the saved run file and optionally in Langfuse. `detectforge export` turns all runs into
  tables with mean and spread per configuration.
- **Provenance:** each run records the prompt version, model, budgets and fingerprints of the code, the
  starting rule and the events, so results from different setups are never mixed, and finished runs
  with the same setup are reused instead of re-run.
- **Regression gates:** every failure found on real runs (29 in the failure matrix) has a regression test;
  CI recomputes the community-rule baseline on every change and fails on any difference. A nightly job
  re-checks the rules against SigmaHQ's latest release and compares our matcher with a real Elasticsearch.

## Real-world constraints

| Constraint | How it is handled |
|---|---|
| **Cost** | Free models only (an OpenRouter free model with a free fallback); the constraint is requests per day, shown against today's usage. Measured on the test split: 8.0 model calls per hardening run and 11.0 per written rule; per approved rule, 10.3 (hardening) and 22.0 (writing). At illustrative paid prices this is about $0.04 to $0.55 per approved rule (results.md, Cost). |
| **Latency** | Measured on the test split: about 5.4 minutes per hardening run and 2.0 per written rule on free-tier models, dominated by model response time (queueing). |
| **Privacy** | Only public (SigmaHQ, Atomic Red Team, LOLBAS) and synthetic data. Runs locally; the API key and reviewer keys stay in the environment file and never reach saved runs, traces or logs. |
| **Human approval** | The agent can only propose. Approving needs a personal reviewer key, and the decision is recorded under its owner. |
| **Security** | The agent is treated as untrusted: least-privilege tools, untrusted text quoted as data and escaped in the UI, no path to held-out data (see the Security section). |

## Would we deploy it today?

**Yes, as a proposal tool in a detection team's rule-maintenance workflow; no, not as something that
deploys rules on its own.** That is how it is built: it can't deploy anything, and every rule needs a
person's approval. Ali Al Azwar gave the same answer for his own setup: yes, as a
baseline a person approves, once it exports to more SIEM formats. It now does: Elastic, Splunk and
Microsoft Sentinel import files, or a pull request to the team's rules repository.

Why we'd trust it in that role:
- It never makes coverage worse without a person seeing it. Every proposal shows before/after on
  disguises the agent never saw, and the false alarms it would add.
- On the frozen test split, hardened rules gained on unseen disguises (36% → 73% on the rules it changed)
  with no new false alarms. It left alone the rules that needed nothing.
- Community rules exported as EQL fire on exactly the same events in a real Elasticsearch.

Why a person has to stay in the loop, and what we'd do first in a real team:
- **Over-breadth.** A reviewer rejected 2 of 9 hardened rules that passed every automatic check but
  fired on everyday `reg query` commands. The look-alike set can't cover a real network's traffic, so
  we'd shadow-deploy approved rules for a week to measure real alert volume before enabling them.
- **Portability.** Checked in Elastic only: 46 of 50 approved agent rules fire on exactly the same events
  there, and the other 4 are refused at export. Any other SIEM would need the same parity test first,
  and the practitioner named more formats as his first requirement.
- **Scope.** Only Windows process-creation rules and the five Uetz tricks are covered. A clean score
  means "resists these five tricks", not "evasion-proof".
