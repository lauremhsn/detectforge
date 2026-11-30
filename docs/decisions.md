# Key decisions: what we chose, why, and what would change our mind

Each decision lists the evidence behind it and the observation that would make us reverse it. Some were
chosen for convenience; where that's the case we say so and report whether the result was good enough.
The short table is in [architecture.md §6](architecture.md#6-key-design-decisions).

## The approach

**1. Harden existing community rules first; write a new rule only as a fallback.**
- *Why:* teams already deploy SigmaHQ rules, so "is the rule we run good enough, and can it be fixed?"
  is the question they have. A hardened rule also has a baseline to compare with; a written one doesn't.
- *Evidence:* hardened rules: 7 of 9 approved, 0 of 9 runs with new false alarms on unseen look-alikes.
  Written rules: 27 of 54 approved, 4 of 54 runs with new false alarms (results.md, Arm 2 vs Arm 3).
- *Would change our mind:* written rules matching hardened ones on approval rate and false alarms.

**2. An agent only for the step a fixed recipe can't do.**
- *Why:* searching, scoring, the quality gate and routing are deterministic code. The one open-ended step,
  rewriting a rule so it survives disguises nobody listed, is where a model earns its cost.
- *Evidence:* a script applying SigmaHQ's own two standard fixes to every rule gains nothing on unseen
  disguises (36% → 36% on the rules the agent hardened); the agent reaches 73% (results.md, "Could a
  simple script do it?"). The script does fix the `/` vs `-` swaps it was designed for, so it should run
  first.
- *Would change our mind:* a recipe that matches the agent on unseen disguises without adding false
  alarms. Then we'd drop the model.

**3. One agent with five typed tools, not several agents.**
- *Why:* the task is one loop (edit → test → read the misses → edit). Splitting it into a planner and a
  critic adds coordination and more model calls without adding evidence; the critic's job is already done
  by the deterministic gate.
- *Evidence:* on the test split, 29 of the 34 runs where the gate refused a submission ended with an
  accepted rule: the agent read the reason, fixed it and resubmitted.
- *Would change our mind:* a measurable failure a second agent would fix, such as runs that stall
  without a refusal to react to.

**4. The code, not the model, decides harden vs write, and what "good enough" means.**
- *Why:* routing has a clear rule (is there a usable community rule?), and quality must be reproducible
  and auditable. No LLM-as-judge: everything we judge can be checked deterministically, and a judge model
  would add cost, bias and memorisation risk.
- *Evidence:* the gate's checks (valid, deployable to Elastic, ≥80% on tuning disguises, no lost attacks,
  no new false alarms, nothing narrowed, no copied test strings) each have a regression test.

## Evaluation

**5. Held-out data split by disguise type, and test techniques run once after freezing the prompts.**
- *Why:* a random split would leak near-duplicates (the same trick on another command) and inflate the
  score. Splitting by type asks the real question: does the fix survive a trick it never saw?
- *Evidence:* tuning = substitution + reordering; unseen = insertion, omission, recoding. A scan of every
  transcript: 0 of 63 test runs ever saw a held-out event. Prompts were frozen (harden-v7, write-v2) by a
  test that fails if their text changes.
- *Would change our mind:* evidence that the disguise types are too related to count as unseen (e.g.
  a fix for one transferring to all, which we don't see: insertion stays the hardest).

**6. Community rules as the baseline, scored by the same harness.**
- *Why:* it's the current practice ("deploy the SigmaHQ rule and trust it"), and the fair comparison is
  the same rule before and after, on the same events.
- *Evidence:* every arm is scored by one function (`eval/arms.py`); the rerun from the committed runs
  matches the report exactly.

**7. Three runs per rule on the test split.**
- *Why (partly convenience):* the free tier allows about 1,000 calls a day; three runs show the spread,
  which matters more than one lucky run.
- *Evidence:* the spread is real: one rule scored 100%, 100% and 0% on unseen disguises across its runs.
- *Would change our mind:* more budget. Five or more runs would narrow the uncertainty.

## Technology

**8. A pure-Python Sigma matcher over JSON events, not replaying logs through a SIEM or a log scanner
(Chainsaw, Zircolite).**
- *Why:* fast enough to rescore every rule on every event in seconds, testable in CI with no
  infrastructure, and pySigma does the parsing, so we only implement matching.
- *Evidence:* the risk is that our matcher differs from a real SIEM. We measured it in a real
  Elasticsearch: 73 of 77 rules fire on exactly the same events; the other 4 are refused at export with
  the reason (results.md, "Do the numbers hold in a real SIEM?").
- *Would change our mind:* a team whose SIEM disagrees with our matcher. Then the nightly parity job
  should run against that SIEM.

**9. EQL as the Elastic export, with our own regex translation.**
- *Why:* measured. pySigma's Lucene export is case-sensitive on command lines and lost 251 event matches;
  its EQL export broke agent regexes (refused, or silently matching nothing). We translate regexes to
  Elastic's dialect and refuse what can't be translated.
- *Would change our mind:* a backend fix in pySigma upstream, which would let us drop our translation.

**10. Free models through OpenRouter (Nemotron Ultra, Gemma as the fallback), behind a
provider-agnostic client.**
- *Why (convenience):* zero budget. Any OpenAI-compatible endpoint, including a local model, is a
  configuration change.
- *Evidence:* the result met our bar on these models; cost per approved rule on a paid model would be
  about $0.04 (small) to $0.55 (large), so money isn't the constraint, reviewer time is.
- *Would change our mind:* the run-to-run spread. A stronger model might be more consistent; we didn't
  test a second model (limitations L8).

**11. Command lines from Atomic Red Team, mutated by code, instead of captured logs.**
- *Why:* real attack commands, published and reproducible, with a published evasion taxonomy (Uetz et
  al.) applied deterministically. Only public or synthetic data.
- *Evidence:* the VM behavior check runs each mutation and its original on Windows and compares the
  effect (`scripts/vm/`).
- *Would change our mind:* mutations that don't keep the attack's behavior in the VM. Those would be
  dropped from the score.

**12. Every run saved as one JSON file with its full trace and provenance; Langfuse optional.**
- *Why:* the evidence must survive without a tracing service, travel with the repo, and be re-scored
  without model calls.
- *Evidence:* the committed runs (`data/snapshot/runs`) rerun the whole evaluation offline.

**13. Streamlit for the UI.**
- *Why (convenience):* the whole team works in Python, it's free to host, and it was quick to build the
  review workflow on.
- *Trade-off:* a single process with simple sessions. Fine for a team tool; a company deployment would
  need a proper web app behind single sign-on.

## Human control

**14. Nothing deploys without a person; approval needs a personal reviewer key.**
- *Why:* the agent reads untrusted text (rules, reports) and could be steered; a rule that's too broad
  passes every automatic check (we saw it happen). Keys make each decision attributable.
- *Evidence:* 0 approvals without a person in any run; the reviewer rejected all three over-broad rules
  that passed the gate; a stale or repeated approval can't undo a newer decision (failure matrix D30).
- *Residual risk:* keys live in the server's environment file; a company would use single sign-on and
  roles, with the approver not being the requester (limitations L15).
