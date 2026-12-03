# Slide outline: DetectForge (Dec 5)

About 15 minutes of slides plus an 8-minute live demo, then questions. One idea per slide; the
visual carries it and the words are the speaker notes. Numbers are from the test split, run once after
the prompts were frozen, as counted by the official three-arm runner (each disguised attack once). Theme: the app's "forge" palette (warm stone background, charcoal ink, ember accent, steel
blue), so the slides and the live demo look like one product.

---

## 1. Title
**DetectForge: attackers disguise, your rules should still fire.**
- Visual: the landing page's replay console (screenshot), product name, course, date.
- Say: "Detection teams trust that having a rule means being covered. We measured whether that holds,
  and built an agent that closes the gaps, with a person approving every change."

## 2. The problem
**A rule existing is not the same as being covered.**
- Visual: one command, three versions: `schtasks /create …` caught; `schtasks /"create" …` and
  `schtasks -create …` missed. Windows runs all three the same.
- Number: 129 of 292 widely used Sigma rules beaten by five simple tricks (Uetz et al., USENIX Security 2024).
- Number: in our library, community rules as published catch **83%** of unseen disguises; 10 of 24
  measured rules can be slipped past.
- Number: across the whole pinned SigmaHQ Windows set, **27 of the 45** published rules that fire on
  our attacks can be evaded (below 80%), e.g. *Dumping of Sensitive Hives Via Reg.EXE* at 0%.
- Expert view: Ali Al Azwar (security practitioner, AUB security lab instructor) confirmed community rules are what
  teams run, are weakest on Windows, and that writing rules by hand is slow and painful.

## 3. Who it's for and their workflow
**SOC lead, detection engineer, approver, manager.**
- Visual: four role cards with the question each one asks (Posture, Threats, Rules/Review, Reports).
- Say: today a detection engineer tests a rule by hand: write dozens of variations, replay, edit,
  re-check for false alarms. DetectForge does that loop; the human keeps the decision.

## 4. What DetectForge does
**Find → Attack → Forge → Check → Approve → Export.**
- Visual: the forge-loop graphic from the landing page; the human step highlighted.
- Say: hardening an existing community rule comes first; writing a new rule is the fallback when none
  exists. It improves the rules a SIEM runs; it is not a SIEM.

## 5. Why an agent, not a script or a chatbot
**The fix depends on what slipped past, and only measuring shows that.**
- Visual: one hardening trajectory: measure → read the misses → edit → re-test → refused by a check →
  fix → pass (a real run's steps, from the Review page).
- Say: a script can't know which edit closes a gap without opening another; a chatbot answers once.
  The agent chooses its next step from tool results. Fixed checks and a person, not the model, decide
  what ships. Five narrow tools; it can't deploy or read held-out data.

## 6. Architecture
**A thin agent inside deterministic walls.**
- Visual: the architecture diagram (docs/architecture.md): intake → SigmaHQ index → harness (our Sigma
  matcher) → agent with 5 tools → 16-check quality gate → review queue → export; tracing and
  provenance underneath.
- Say: everything that judges is deterministic and tested (450 tests); the model only proposes.

## 7. How we evaluate (the professor's question)
**Judged on what the agent never saw.**
- Visual: a 2×2: variation types (agent tunes on substitution + reordering; judged on insertion,
  omission, recoding) × techniques (dev for iterating; test run once after freezing).
- Say: three arms: community rules as published, the same rules hardened by the agent, rules the
  agent wrote with the community rules hidden. 3 runs per setup, mean and spread.

## 8. Results: hardening
**Better where it was needed, without new false alarms.**
- Visual: before/after bars.
- Numbers: the rules the agent hardened go from **36% → 73%** of unseen disguises (they doubled), with
  **0 new false alarms**; on stacked tricks **14% → 64%**. Over all test rules **83% → 88%** unseen
  (94% on all variations), because most rules needed nothing.
- Honest line: across all disguises the gain is statistically significant (bootstrap over rules,
  p = 0.035); on unseen disguises alone it is a trend (p = 0.35, n = 15 rules). One rule gained in 2
  of 3 runs and not the third.
- Cheap baselines for contrast: normalising the input (no model) reaches 87%; hardening 94%.

## 9. Results: writing from scratch
**Nothing → 76% of unseen disguises, with the community rules hidden.**
- Visual: bars for community (83%), hardened (88%) and written (76%), unseen disguises.
- Numbers: 45 of 54 passed the checks, 27 approved by a reviewer. Written rules overfit the variations
  they saw (+25% tune vs unseen gap, significant); hardened ones much less. So hardening first, writing
  only as a fallback, is the right order.
- Say: zero-shot looks better only because its unseen variations are mostly the easy type; the main
  weakness of writing is generalising to disguises it never saw (16 of the failures).

## 10. Evaluating the agent itself
**Not just its rules: what it did on the way.**
- Visual: a small table.
- Numbers: 0 of 63 runs ever saw held-out data; 0 rules approved without a person; 82% of refused
  submissions fixed and passed; pass@3 94% vs all-3 72% (honest spread); 0 rationales claiming more
  than their own test showed.

## 11. Does it hold in a real SIEM?
**Approved rules: 1 false alarm. Rejected rules: 102.**
- Visual: the two Kibana screenshots side by side (docs/report/figures/siem_false_alarms_*.webp), same
  filter: real normal activity only.
- Say: every approved and rejected agent rule became a Kibana (Elastic Security) detection rule, run by
  Elastic's own engine over the attacks and 1,488 real process starts from our Windows VM, including an
  admin session. Rules the reviewer rejected raise 102 false alarms on everyday activity (19 rules);
  approved ones raise 1 (a read-only `reg query`). The human decisions hold up in the SIEM.
- Also: the EQL export fires on exactly the same events as our tests in Elasticsearch (27/27 community
  rules); exports to Splunk and Microsoft KQL exist but were not run in those SIEMs.
- Honest line: one rejected rule causes 62 of the 102; the other 18 cause 40. Local single-node Elastic
  with replayed events, not a production SOC.

## 12. Why a human approves every change
**The rejection that proves the point.**
- Visual: the reg.exe case: the fix catches the disguised `reg save` but also fires on
  `reg query HKLM\SECURITY\Policy`; every automatic check passed; the reviewer rejected it.
- Say: harder to evade tends to mean broader; a fixed test set can't see everything. The agent
  proposes, a person decides, and the reason is kept in the audit trail.

## 13. Reliability, AgentOps and security
**It fails loudly and safely.**
- Visual: three columns.
- Reliability: retries, fallback model, budgets; a run that can't finish ends as "needs human review",
  never silently; provenance on every run.
- AgentOps: every model and tool call traced (latency, tokens, retries, errors); the Lab; cost ≈ $0
  on free models, about $0.04 to $0.55 per approved rule on paid ones.
- Security: threat reports and rules are data, not instructions (injection tested); least-privilege
  tools; reviewer keys; 29 failures found on real runs, each with a regression test.

## 14. Live demo (8 minutes)
Follow demo/README.md: landing → Posture → Threats with the **injected report** (failure case) →
Rules: pick a rule → test it (the highlighted disguise) → harden it (the agent's live steps, Cancel)
→ Review (verdict, unseen disguises, the everyday-command check, approve with a key) → Reports (PDF)
→ **vague request** (failure case) → **API failure** on the command line (failure case) → Kibana:
the approved vs rejected false-alarm filter (keep `docker compose -f docker-compose.siem.yml` running).
Backup: the deployed snapshot site, and screenshots on the next slide in case the network fails.

## 15. Limitations, honestly
- Windows process creation only; generated variations from Atomic Red Team, not a breach.
- 4 of 50 approved agent rules can't be exported to Elastic (regex features it lacks); they were
  reviewed before the deployability check covered EQL, and it now refuses them with the reason.
  Only Elastic was run live; Splunk and KQL exports were not.
- Few runs on a free model; the unseen-only gain is a trend, not significant (p = 0.35).
- 20 of 235 checked disguises broke the attack in the VM; they are flagged but still in the scores.
- Memorization: the agent reproduces 0% of the source rules' idiosyncratic conditions (clean).
- Only rules a team can see improving get hardened; tuning-only testing hides gaps (Certutil 50% unseen).

## 16. Closing
**"DetectForge doesn't claim rules are evasion-proof. It measures how well each rule holds up, raises
it where it can, proves it on variations the agent never saw, and leaves every decision to a person."**
- Visual: the live link and a QR code to the deployed app.
- Next steps, the ones the practitioner asked for: rules adapted to a company's own policy (e.g. RDP
  outside working hours), learning from the SIEM's own false alarms, giving hardened rules back to
  SigmaHQ (packaging exists); then Linux (early work shows a narrower evasion surface there).

---

## Backup slides (for questions)
- **B1. Splits and why:** which types and techniques are held out, and why insertion is the headline.
- **B2. The 16 quality checks** and the real failure behind each.
- **B3. Budget ablation:** 25 calls raise the pass rate (10/18 → 17/18) but not the unseen score.
- **B4. Label agreement:** model rater vs dataset author 91%, kappa 0.66, and the rubric ambiguity.
- **B5. Cost table:** tokens per approved rule and the paid-model estimate.
- **B7. Rule audit:** 1,297 SigmaHQ rules, 410 testable, 45 fire on our attacks, 27 exposed.
- **B8. False-alarm feedback:** the gate refuses an exclusion an attacker could type (`/e:true`).
- **B6. Prior work:** Uetz et al. (AMIDES), SIGMERGE, CTI-REALM, IntelEX: to our knowledge none repairs
  existing rules with a held-out evaluation and human approval.
