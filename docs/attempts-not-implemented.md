# Attempts that didn't get implemented

Things we tried or scoped during the project and left out of the final system, with the reason.
Forward-looking ideas we'd still pursue live in `future-work.md`; this file is only what we tried and
didn't ship.

## Command-line exclusions to silence a reported false alarm (#134)

The real-logs run found a community rule firing on two benign admin commands. We tried the obvious fix:
add an exclusion keyed on a token in the benign command that no attack uses (the log name, and `/e:true`).
Both removed the false alarm and lost no attack, so the naive no-regression check passed — but the
evasion-aware gate **refused both**. A command-line token is attacker-controlled, so an attacker just
appends it to evade. The `/e:true` case is the clean example: the benign command enables logging, the
attack disables it, and an attacker can append `/e:true` to the disabling command. We left the exclusions
out and escalated to rule redesign instead — silently weakening the rule is exactly the failure the
Exclusion-Ratchet exists to prevent.

## Patching the disguise engine's broken disguises (16 curl, 8 base64)

The VM behaviour check found 16 curl disguises (Windows-style `/k` prefixes curl doesn't accept) and 8
stacked disguises (characters inserted inside a PowerShell `-EncodedCommand` payload, breaking the base64)
that don't actually carry out the attack. The fix is to teach the disguise engine which programs accept
which option styles and never corrupt an encoded payload. We **didn't patch it**: the dataset is frozen
for this evaluation, and changing it would change the setup hash and break the match to the committed
runs. We reported the finding and flagged the broken disguises instead (`verified.json`, results VM check).

## Hard negatives that trip the community rules (L2)

We tried to add benign look-alikes close enough to the attack that the *community* rules would false-alarm
on them — so we could show that tuning exclusions reduces false positives, not just that hardening avoids
adding them. Even after drawing near-misses from each rule's SigmaHQ `falsepositives:` notes, **0 of 27
community rules fire on any hard negative**. The rules are precise enough on our set that there was nothing
for tuning to fix, so the "tuning lowers false positives" result isn't in. We report the gap
(limitations L2) and added 29 everyday look-alikes outside the frozen set as a broader stress check.
