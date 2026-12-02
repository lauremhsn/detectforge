# Next step: rules fitted to a company's own policy (design note)

Status: **design only, not built.** It comes from the practitioner interview (Ali Al Azwar, Dec 2,
[system-design.md](report/system-design.md#what-a-practitioner-told-us)), who called it the feature
teams need most. Tracked in issue #129.

## The need

Teams rarely need a rule exactly as the community wrote it. They need it fitted to their environment,
and sometimes the reason is business policy, not an attack:

> "Alert when RDP reaches a server outside working hours."

SigmaHQ has RDP logon rules, but none with a time window, a list of servers, or the people allowed to
connect. Today an engineer copies the rule and edits it by hand, and nobody checks that the edit still
catches what it should and stays quiet on what it should.

## Why DetectForge doesn't do it yet

| What's missing | Today | Needed |
|---|---|---|
| **Log source** | Process creation only (Sysmon Event 1) | Logons: Windows Security Event 4624 with logon type 10 (RDP) |
| **Fields** | `Image`, `CommandLine`, `ParentImage` | Time of the event, user, source host, target host, logon type |
| **Time windows** | Sigma has no time-of-day condition | A way to say "outside 08:00–18:00, Monday–Friday" (below) |
| **Test data** | Attacks and look-alikes | For each policy, events that should alert and events that shouldn't |
| **The gate** | "Broaden, never narrow" | Narrowing is the point here, so the gate must allow it, but only along the stated policy |

## Design

The loop stays the same: **request → find the closest rule → change it → test it → a person approves**.
Only the inputs and the checks change.

1. **The request becomes a policy.** In chat: "RDP to the finance servers outside working hours". The
   model turns it into a typed policy, checked by a schema like every other tool input: the base
   behaviour (RDP logon), conditions (target in a host list, time outside a window), exceptions
   (named admin accounts). The person confirms the policy before anything is written, because a
   misread policy is the main way this goes wrong.
2. **Find the base rule.** The same SigmaHQ search, filtered to the logon log source.
3. **Change the rule.** The agent adds the policy's conditions to the community rule. Two ways to write
   the time window:
   - **A derived field** (our choice): the event pipeline adds `hour` and `weekday` fields when logs are
     ingested, so the rule stays plain Sigma (`hour|lt: 8`). Portable, testable with our harness, but
     every SIEM must add the same fields.
   - **Per SIEM**: leave the time out of Sigma and add it in each SIEM's query language. Less work now,
     but the harness can't test it, so we'd rather not.
4. **Test it.** Generated cases for the policy: in hours vs out of hours, a finance server vs another
   server, an allowed admin vs anyone else, plus the community rule's own attack examples. The gate
   checks that the rule fires on every case the policy says should alert, and on none of the others.
5. **Show what is no longer alerted.** Narrowing a rule hides events on purpose. The review page lists
   exactly what the original rule caught and the new one doesn't (RDP during working hours, for
   example), so the approver sees the trade-off before saying yes.
6. **A person approves**, with the same reviewer key and audit trail as every other change.

## How we'd evaluate it

- 2–3 example policies (RDP outside hours; a service created on a domain controller; PowerShell run by
  a non-admin account), with held-out cases the agent never sees.
- Measured the same way as hardening: does the fitted rule fire on every held-out case it should, and
  on none it shouldn't, compared with the unmodified community rule.

## Effort and risk

- **Effort:** the logon event fields and a small synthetic dataset first; then a policy schema, an
  "adapt" mode in the runner, the gate's policy check, and the "no longer alerted" view. Roughly the
  size of the original hardening path.
- **Main risk:** a policy that silently hides an attack (an attacker who logs in during working hours).
  That's why the policy is confirmed before the rule is written, and why the approver sees what the
  rule will stop catching.
