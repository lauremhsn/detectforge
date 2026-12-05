# Q&A prep: likely questions, short answers, where the evidence is

Answer in two sentences, then point at the evidence. If a number is marked **[final]**, say "on the
test split, run once after freezing" and give the latest value from results.md.

---

## The problem and the idea

**0. Does anyone in industry actually care, or did you invent the problem?**
They care, and it shows in the rules themselves: SigmaHQ's maintainers hand-patch rules against these
tricks. The reg.exe rule we use literally lists look-alike letters (`ˢave`, `eˣport`, `hk˪m`), and Sigma
added a `windash` modifier so a rule matches `-create` as well as `/create`. That rule also cites
practitioner research on command-line obfuscation, and "detection validation" is a product category
(breach-and-attack simulation: Picus, AttackIQ, SafeBreach, Cymulate; Atomic Red Team is Red Canary's).
Those tell a team it missed; DetectForge also proposes the fix, proves it on disguises it never saw, and
routes it to a person. We're an application project: the value is automating that patching loop safely.

**0b. Did you check the idea with anyone who does this job?**
Yes: Ali Al Azwar, a security practitioner who also teaches the lab sections of AUB's security courses. He said
community rules are what teams run, are weak especially on Windows, and writing rules by hand is slow
and painful. He expected hardening to beat writing from scratch, and said he would use it, with a person
approving, once it exports to more SIEM formats (it now exports to Elastic, Splunk and Sentinel). He also pointed us to a need we don't cover yet: rules
adapted to one company's policy (RDP to a server outside working hours). *Evidence:* system-design.md,
"What a practitioner told us".

**1. Isn't this just testing rules? Why is it a research contribution?**
Testing rules against evasions exists (Uetz et al. measure it; AMIDES detects evasions with ML). To our
knowledge, nobody *repairs* existing community rules with an agent, judges the repair on evasion types
it never saw, and puts a human approval step in front of deployment. *Evidence:* CLAUDE.md §12 prior
work, slide B6.

**2. Who would actually use this?**
A detection engineer who maintains a SOC's Sigma rules, a SOC lead who has to say "are we covered", an
approver (a senior engineer), and a manager who wants a report. Today the engineer does this loop by
hand. *Evidence:* the four roles on the landing page and Settings → Team & access.

**3. Why Windows process creation only?**
It's where the evasion problem was measured (Uetz et al.: command-line rules), where Atomic Red Team
gives real attack commands, and where a command line is enough to test a rule. Linux and cloud are
future work. *Evidence:* scope on the landing page, limitations L13.

## Why an agent

**4. Is this really agentic, or a pipeline with an LLM call?**
The agent chooses its next step from tool results: it runs the rule, reads which attacks slipped past,
edits, re-tests, and when a check refuses its submission it fixes the reason and resubmits (it did so
in 29 of 34 refused cases). A fixed pipeline can't know which edit closes a gap without opening
another. *Evidence:* Review → "What the agent did" (full transcript), agent metrics in the Lab.

**5. Why not just a script that adds every disguise to the rule?**
The disguises are open-ended (any ignored character, any equivalent flag), so listing them is the
literal-string approach that fails in the first place. The agent has to find what every variant keeps;
a script can't decide that, and listing variants is exactly the overfitting we test against.

**6. Why not fine-tune a model?**
No labelled corpus of good rule repairs exists, and the free-tier setting rules out training. More
importantly, quality is decided by deterministic checks and held-out tests, not by the model, so the
model is swappable. *Evidence:* the gate, provenance per run.

**7. What stops the agent from doing something harmful?**
It has five narrow tools: search rules, inspect the schema, validate, run the tuning set, submit. No
file or network access, no way to approve or deploy, and it never receives held-out data. *Evidence:*
tests that a whole run needs no network and writes no files; the leak scan (0 of 63 runs).

## Evaluation (the professor's focus)

**8. How do you know the agent didn't just memorise the test?**
Two layers: it tunes on two disguise types (substitution, reordering) and is judged on three it never
sees (insertion, omission, recoding); and the test techniques were run once, after the prompts were
frozen. We also scanned every transcript: 0 of 63 test runs ever saw a held-out event. *Evidence:*
scripts/agent_metrics.py, evaluation.md.

**9. 73% doesn't sound high. Is it good?**
It's the same 3 rules going from 36% to 73% on disguises the agent never saw (it doubled), with zero new
false alarms; on stacked tricks 14% to 64%. Across all test rules the system goes from 83% to 88%,
because most rules needed nothing. We don't claim evasion-proof rules; we claim measured, approved
improvement. (The official runner counts each disguised attack once. Averaging per rule instead gives
50% to 72% and 82% to 86%; same story. Quote the runner's numbers.)

**10. Why only 3 rules hardened?**
The agent only works on a rule that misses something it can see; 15 of 18 test rules already catch
every tuning variation (or have none). That's by design: it doesn't touch what isn't broken. The flip
side, which we report: 3 of those still miss unseen disguises (e.g. Certutil at 50%), so testing only
with known variations hides gaps (limitation L18).

**11. Written rules score 76%, hardened 73%. So writing is better?**
They're different rules, so it's not a ranking. Hardening improves an existing rule without new false
alarms; writing covers a technique from nothing but more of its rules need rejecting (27 of 54).

**12. Why does zero-shot (95%) beat writing with variations (72%)?**
It doesn't really: its unseen variations are mostly omission (45 of 60), the easiest type. On insertion
the two are close (67% vs 61%). And the zero-shot rules raised the only false alarms on unseen
legitimate commands (4 of 18 runs). *Evidence:* results.md, Arm 3.

**13. Is 3 runs per setup enough?**
It's enough to show spread, and the spread matters: one rule's three hardening runs scored 100%, 100%
and 0% on unseen variations. That's why we report the mean, the spread and pass@k (94% pass in at
least one of 3, 72% in all 3), not a single lucky run. It's a limitation of the free tier (L14).

**14. How do you evaluate the agent itself, not only its rules?**
From every recorded step: task success, recovery after refusals, tool-call success, redundant calls,
whether its explanations claim more than its own test showed (0 of 38), held-out leaks (0), approvals
without a person (0), cost and latency. *Evidence:* evaluation.md, mapped to the course's metric
families.

**15. Did you use an LLM as a judge?**
No, deliberately: everything we need to judge can be checked deterministically, and a judge model
would add cost, bias and memorisation risk. Human judgment is used where it's needed (approval, labels)
and its consistency measured.

**16. How reliable are your false-alarm labels?**
A model rater labelled all 58 hard negatives blind against the dataset author: 91% raw agreement, kappa
0.66 (substantial). The 5 disagreements all point to one ambiguity in the rubric (a "friendlier
target" for the same action). A second human labeller wasn't collected; the blind sheet is ready
(data/eval/labelling/). *Evidence:* scripts/label_agreement.py.

**17. Did the agent memorise SigmaHQ rules?**
Possibly: the model may have seen them, and the probe that would measure it wasn't run (L7). But recall
can't explain the results: hardening starts *from* the community rule, so recalling it adds nothing; and
written rules catch fewer unseen disguises (76%) than the community rules (83%), which copying them would
not produce. *Evidence:* limitations L7, results.md.

## Real world

**18. Are you integrated with a SIEM? How would it sit on top of one?**
Beside it, not inside it: rules go in, scorecards and approved rules come out, and nothing is deployed
without a person. We checked the export in a real Elasticsearch: 73 of 77 rules (all 27 community rules
and 46 of 50 approved agent rules) as EQL fire on exactly the same events as our tests; the other 4 are
refused at export with the reason. Other SIEMs have pySigma backends but would need the same check.
*Evidence:* architecture.md §7, scripts/elastic_parity.py.

**18b. What is the input? Do you read event logs?**
A request (technique or threat report), the community Sigma rules, and process-creation events as
JSON lines with Sysmon Event 1 fields. We read event records, not raw `.evtx` files; anything that can
export those fields works (Sysmon, a SIEM or EDR export). *Evidence:* architecture.md §7.

**18c. Where does the Windows VM fit?**
It validates the dataset, not the running system: we ran every disguise next to its original in an
offline VM and checked the attack still happened (69 of 69 checkable). A team using DetectForge doesn't
need it. *Evidence:* results.md, VM check.

**18d. Does it learn over time from what it sees?**
Not the model. Approved rules persist, and every failure we found became a check or a prompt change
with a regression test. Feeding production false alarms and reviewer rejections back in as test data is
the next step.

**18e. Can it adapt a rule to our own policy, e.g. RDP outside working hours?**
Not today: our events are process starts, with no time window, user or logon type, and Sigma has no
time-of-day condition. It fits the same loop (adjust a community rule, test on matching and
non-matching examples, a person approves), and it's the first next step the practitioner asked for.

**19. Your data is synthetic. Would this hold on real logs?**
The attack commands are real (Atomic Red Team), the disguises are generated from a published taxonomy,
and the rules are real SigmaHQ rules. What's missing is a real environment's benign traffic, so we
added 29 everyday admin commands outside the dataset and re-checked every rule: community rules fire on
none. And we ran all 176 disguises next to their originals in a Windows VM: every one we could check
for its effect (69 of 69) still performs the attack. It also caught 16 curl disguises that don't work (curl
won't take `/k`); they were tuning-only, and the unseen results don't change without them.

**20. What did you find that you didn't expect?**
Two things. Harder-to-evade rules tend to be broader: three agent rules passed every automatic check but
fired on everyday `reg query` commands, and the reviewer rejected all three. And agent rules with
regular expressions didn't port to Elastic: 21 of 26 were refused at first, and once that was fixed, some
loaded but silently matched nothing (Elastic's regex must match the whole line). We probed Elasticsearch
construct by construct, now translate each regex for it, and refuse the few we can't translate; 46 of 50
approved agent rules now fire identically in Elastic, and the gate checks this.

**21. What does it cost?**
$0 on free models; the limit is requests per day. On a paid model, an approved rule costs roughly $0.04
(small model) to $0.55 (large model). Reviewer time, not model cost, is the constraint.

## Safety and operations

**22. What about prompt injection in a threat report?**
Reports and rules are passed as quoted data; the model answers through typed tools whose output code
checks against the SigmaHQ index; nothing can be approved from there. Demo: the injected report maps to
the right technique and the instruction does nothing. *Evidence:* tests/test_demo.py, test_security.py.

**23. What happens when the model is down?**
Retries, then a fallback model; if both fail, the run ends as "needs human review" with the reason,
never silently. Demo: the API-failure case on the command line.

**24. Who issues reviewer keys and how are they protected?**
An admin sets them in the server's secret configuration, never in code; each decision is recorded under
the key's owner; repeated wrong keys lock decisions for a while. In a company: single sign-on and
roles, with the approver not being the requester. *Evidence:* Settings → Team & access.

**25. What if the reviewer is wrong?**
Every decision keeps its reason and history (a changed mind is visible), and an approved rule can be
rejected later, which removes it from the approved set. The nightly job re-checks rules against new
SigmaHQ releases and flags any rule whose score drops.

## Process

**26. What would you do with two more months?**
Shadow deployment to a SIEM to measure real alert volume; more
disguise types per rule so tuning sees more; Linux coverage; a second model to test portability.

**27. Did you tune on the test set at any point?**
No. Prompts went v1 to v7 on dev only, each in response to measured failures (the failure matrix has
29 rows, each with a regression test). Test was run once after freezing; the budget ablation was run on
dev only and reported next to, not instead of, the test result.

**28. How do you know the reviewer's rejections were right?**
We scored every rule that reached a reviewer on the real Windows logs from the VM (1,433 normal process
starts): none of the 50 approved rules fires on normal activity; rejected rules do (e.g. on an everyday
`reg query` of the Run key). Then we ran 34 routine admin commands in the VM, including the registry
reads behind the rejections: 13 of 54 rejected rules fired (30 alerts), and 2 of 50 approved rules
fired once each. Review cut false alarms from 30 to 2, not to zero, which is why we'd shadow-deploy
before enabling.
*Evidence:* scripts/reviewer_check.py, results.md "Were the reviewer's decisions right?".
