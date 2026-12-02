# DetectForge: Architecture

How the system is put together, how data and control move through it, and why it's built this way.
For the code itself see the [walkthrough](code-walkthrough.md); for the data formats, the
[interfaces](interfaces.md); for attackers and defences, the [threat model](threat-model.md); for what
can go wrong, the [failure matrix](failure-matrix.md).

## 1. The problem it serves

A detection team has rules for a technique and assumes it's covered. Uetz et al. (USENIX Security
2024) showed that many widely used Sigma rules miss the same attack once the command line is varied
in ways Windows ignores (quotes inserted, `-` instead of `/`, arguments reordered…). DetectForge
answers, per technique: **are we actually covered, and can we prove it?** It measures each rule's
**evasion resistance** (the share of behavior-preserving variations it still detects), has an agent
harden weak rules (or write one when none exists), and leaves every change to a human.

| User | Job | Where |
|---|---|---|
| SOC lead / manager | Where are we weak? Prove coverage to an auditor | UI: Posture, coverage report |
| Detection engineer | A new threat came in: are we covered? Fix a weak rule | UI: Threats, Rules; CLI |
| Senior reviewer | Approve or reject what the agent proposed, with evidence | UI: Review; CLI `review` |
| Platform owner | What does the agent cost, is it failing? | UI: Lab; Langfuse traces; `detectforge export` |
| Researcher (us) | Before/after evaluation on held-out variations | CLI: `eval`, `harden-selection` |

## 2. Components

```mermaid
flowchart LR
    subgraph Inputs["Inputs (untrusted)"]
        REQ[Request / threat report]
        SIG[SigmaHQ release<br/>pinned, checksum-verified]
        ART[Atomic Red Team<br/>base attacks]
        LOL[LOLBAS / SigmaHQ<br/>false-positive notes]
    end

    subgraph Data["Dataset (deterministic)"]
        SEL[dataset select<br/>rules + base attacks]
        MUT[dataset mutate<br/>5 Uetz transforms]
        NEG[dataset negatives<br/>benign look-alikes]
        EV[(events JSONL<br/>tune / heldout)]
    end

    subgraph Core["Deterministic core"]
        IDX[Reference index<br/>search]
        HAR[Harness<br/>Sigma matcher → Scorecard]
        CMP[compare<br/>before / after]
        GATE[Quality gate<br/>+ overfitting linter]
    end

    subgraph Agent["Agent (LLM, budgeted)"]
        INT[Intake<br/>request → techniques]
        LOOP[Agent loop<br/>harden or write]
        TOOLS[5 typed tools]
    end

    subgraph Human["Human decision"]
        REV[Review<br/>reviewer key]
        APP[(approved/)]
    end

    REQ --> INT --> IDX
    SIG --> IDX
    ART --> SEL --> MUT --> EV
    LOL --> NEG --> EV
    IDX --> LOOP
    LOOP <--> TOOLS
    TOOLS --> HAR & GATE & IDX
    EV -- tuning split only --> TOOLS
    LOOP --> RUNS[(saved runs<br/>+ provenance)]
    EV -- held-out split --> CMP --> RUNS
    RUNS --> REV --> APP
```

| Component | Code | Role | Model? |
|---|---|---|---|
| Reference index | `reference/` | Pinned SigmaHQ release; search by technique and keywords; marks rules that can never fire on our fields | no |
| Dataset | `dataset/` | Rule selection, base attacks, mutations, hard negatives, split into tune / held-out | no |
| Harness | `harness/` | Replays a rule on events, returns a scorecard; `compare` gives before/after per transform | no |
| Quality gate | `gate.py`, `rules/lint.py` | Validity, evasion resistance, false alarms, no lost attacks, deployability, overfitting checks | no |
| Intake | `intake.py` | Request or report → ATT&CK techniques (one typed tool; ids checked against the index) | yes |
| Agent loop | `agent/loop.py` | Hardens an existing rule, or writes one when none is usable | yes |
| Tools | `agent/tools.py` | `search_reference_rules`, `inspect_schema`, `validate_rule`, `run_tuning_set`, `submit` | no |
| Runner / batch | `agent/runner.py`, `agent/batch.py` | Chooses the path, scopes data, scores held-out after the run, saves it with provenance | no |
| Review | `review.py` | Decisions by authenticated reviewers; approved rules copied to `approved/` | no |
| Evaluation | `eval/` | Arms and metrics; regression gate on committed results | no |
| UI | `ui/` | Product page; Posture, Threats, Rules, Review, Reports, Lab, Settings | intake/agent only when enabled |
| Tracing | `tracing.py` | Every model and tool call to Langfuse (optional); always saved in the run file | no |

The model touches **two** places only (intake and the agent loop). Everything that produces a number
is plain, tested code.

## 3. One agent run

```mermaid
sequenceDiagram
    participant R as Runner
    participant L as Agent loop
    participant M as LLM (primary → fallback)
    participant T as Tools
    participant G as Gate
    participant H as Harness (held-out)

    R->>R: usable community rule for this technique?<br/>yes → harden · no → write
    R->>L: rule (or none) + tuning events only
    loop until gate passes or a budget runs out
        L->>M: system prompt + task + tool results
        M-->>L: tool call
        L->>T: validate_rule / run_tuning_set / search / inspect_schema
        T-->>L: typed result (data, never instructions)
        L->>G: submit(rule)
        G-->>L: passed, or the failed checks
    end
    L-->>R: proposal or best attempt + reasons, full trace
    R->>H: score original and proposal on held-out events
    R->>R: save run (status, evidence, provenance)
    Note over R: Status is "proposed" until a human decides in Review
```

Budgets per run: model calls, tokens, tuning runs, submissions, per-answer output length, and
timeouts. A run that ends without a passing rule is saved as **needs human review** with its best
attempt and the reasons; nothing fails silently.

## 4. Data and the evaluation boundary

- **Events** (one JSON line each): Sysmon process-creation fields plus `label`, `technique`,
  `transform`, `base_id`, `split`. Every variant points to its base attack (`base_id`).
- **Split by transform type**: the agent tunes on some evasion types and is scored on the others. The
  `ToolContext` refuses held-out events at construction, so no tool, result or error message can reveal
  them. The held-out score is computed by the runner after the agent has finished.
- **Rule split**: dev rules for iterating on prompts; test rules run once, after prompts, model and
  loop are frozen.
- **Provenance**: each run records the prompt version, model, budgets and fingerprints of the code,
  the starting rule and the events. Runs with the same setup are reused, which spreads a batch over
  several days of free quota, and results from different setups are never mixed.

## 5. Deployment

| Where | What runs | Model | Approving |
|---|---|---|---|
| Laptop (development, evaluation, demo) | CLI + UI on `localhost` | OpenRouter free model; fallback model; optional local Ollama | on, with reviewer keys |
| Streamlit Community Cloud (public) | UI only | off (`DETECTFORGE_UI_ALLOW_AGENT_RUNS` unset) | off (no reviewer keys) |
| GitHub Actions | lint, all tests, eval regression gate | none (scripted fake model) | n/a |
| Windows 11 evaluation VM (isolated, snapshots) | base attacks and behavior checks of mutations | none | n/a |

Configuration is environment variables / `.env` only (`config.py`); switching the LLM provider is a
base URL and a model name.

## 6. Key design decisions

| Decision | Why | Alternative not taken |
|---|---|---|
| Harden existing rules first; write only as a fallback | Teams already run community rules; measuring and raising them is the honest question | Generate rules from scratch (no baseline to compare) |
| Deterministic harness, gate and comparison | Numbers must be reproducible and auditable; CI can gate them | LLM-as-judge for rule quality |
| Single agent with five typed tools | The task is one loop (revise → test); fewer moving parts, least privilege | Multi-agent planner/critic |
| Code chooses harden vs write | A routing decision with a clear rule shouldn't depend on a model | Let the model decide |
| Held-out split by transform type | Shows generalisation to evasions the agent never saw | Random split (leaks near-duplicates) |
| Human approval, authenticated by reviewer key | The agent may follow injected text; only a person can approve | Auto-deploy on gate pass |
| Pure-Python matcher over JSON events | Fast, testable, no SIEM needed; pySigma for parsing and conversion | Replaying EVTX through a SIEM |
| Free OpenRouter model, provider-agnostic client | Zero budget; any OpenAI-compatible endpoint (incl. local Ollama) by configuration | Paid frontier model |
| Everything saved in the run file, tracing optional | Evidence survives without the tracing backend | Tracing backend as the only record |

Each decision with its evidence and what would change our mind: [decisions.md](decisions.md).

## 7. Inputs and integration

The questions an operator asks first. Ali Al Azwar, a security practitioner who teaches AUB's security labs, asked exactly these when we walked him
through the system ([system-design.md](report/system-design.md#what-a-practitioner-told-us)).

**What goes in?**
- A request: a technique or a plain-language need ("detect scheduled-task persistence"), or a threat
  report. Both are untrusted text.
- Rules: the community Sigma rules from a pinned SigmaHQ release, or a rule pasted in.
- Events: process-creation records as JSON lines, with Sysmon Event ID 1 fields (`Image`,
  `CommandLine`, `ParentImage`, optionally `OriginalFileName`, `ParentCommandLine`), plus labels for
  scoring. We read event records, not raw `.evtx` files or a live log stream. Any source that can export
  those fields works (Sysmon via `Get-WinEvent`, a SIEM export, an EDR export).

**What comes out?**
- A scorecard per rule: attacks caught, missed, and false alarms, by disguise type.
- For a weak rule, a proposed hardened rule with its evidence, waiting for a person.
- After approval, the rule as Sigma YAML and as an Elastic query (EQL, or Lucene):
  `detectforge convert --target eql`.

**Where does the Windows VM fit?**
It is the ground truth for the dataset, not part of the running system. In an isolated, offline
Windows 11 VM we ran every disguised attack next to its original, with the exact command line, and
checked the attack's effect (task created, hive saved, Run key written…): 69 of 69 checkable disguises
still do the attack, and 16 curl disguises turned out not to (reported, not used for the headline). The
same VM, with Sysmon installed, records real logs to check that our event format matches what
Windows actually writes (results pending). A team would not need the VM to use DetectForge; they need it only to
re-validate a new dataset.

**How would it sit next to a SIEM?**
Beside it, not inside it. DetectForge never deploys anything and has no write access to the SIEM:

```
SIEM rule set (Sigma) ──▶ DetectForge: measure ─▶ harden ─▶ person approves ─▶ export ──▶ SIEM
        ▲                                                                                │
        └──────────────── alerts and false alarms (future: fed back as test data) ◀──────┘
```

Today the export is Elastic (EQL and Lucene), checked in a real Elasticsearch: 73 of 77 rules
(community and approved agent rules) fire on exactly the same events there as in our tests, and the
other 4 are refused at export with the reason rather than shipped broken. Other SIEMs (Splunk,
Sentinel, QRadar) have pySigma backends; each would need the same parity check before use.

**How was it validated?**
- Rules are matched against the exact command line as Windows logs it, with Sigma's own semantics
  (pySigma parses every rule).
- Every disguise was run in the VM to confirm it still performs the attack.
- Scores that count are on disguise types the agent never tuned on, and on test techniques run once after
  the prompts were frozen.
- Our matcher and a real Elasticsearch fire on the same events for 73 of 77 exported rules (`scripts/elastic_parity.py`); the other 4 are refused at export.
- A person reviewed every agent proposal; 2 of 9 hardened rules that passed every check were rejected
  for over-breadth.

**Does it learn over time?**
Not in the model. Each run starts from the rule and the test data; what persists is the approved rules
and the failure matrix (each failure found became a check or a prompt change, with a regression test).
Feeding production false alarms and reviewer rejections back as test data is the natural next step.
