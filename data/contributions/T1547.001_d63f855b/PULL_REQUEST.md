# Harden: Direct Autorun Keys Modification

### Summary of the Pull Request

Hardens `rules/windows/process_creation/proc_creation_win_reg_direct_asep_registry_keys_modification.yml` against command-line evasion: the five transforms of Uetz et al. (USENIX Security 2024),
i.e. inserted, substituted or omitted characters, reordered arguments and recoded arguments. The detection
logic was changed so that disguised forms of the same command are still caught; the rest of the rule is
unchanged.

### Changelog

update: Direct Autorun Keys Modification - catch disguised forms of the command line (T1547.001)

### Evidence

On disguise types the change was **not** tuned on, and on legitimate look-alike commands it never saw:

| | Before | After |
|---|---|---|
| Disguised attacks caught | 5/7 (71%) | 7/7 (100%) |
| False alarms on legitimate look-alikes | 0 | 0 |

All attacks of this technique in the dataset, by disguise:

| Disguise | Before | After |
|---|---|---|
| no disguise | 2/2 | 2/2 |
| inserted characters | 4/6 | 6/6 |
| substituted characters or arguments | 4/6 | 6/6 |
| omitted characters | 1/1 | 1/1 |

False alarms on all legitimate look-alikes: 0 before, 0 after.

Commands the original rule missed and the hardened rule catches:

    REG A­DD "HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\Run" /V "Atomic Red Team" /t REG_SZ /F /D "C:\Path\AtomicRedTeam.exe"
    REG A­DD HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnceEx\0001\Depend /v 1 /d "C:\Path\AtomicRedTeam.dll"
    REG ᵃᵈᵈ "HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\Run" /V "Atomic Red Team" /t REG_SZ /F /D "C:\Path\AtomicRedTeam.exe"
    REG ᵃᵈᵈ HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnceEx\0001\Depend /v 1 /d "C:\Path\AtomicRedTeam.dll"

These are synthetic command lines (Atomic Red Team procedures with the five disguises); a sample of the
disguised commands was run in a Windows VM with Sysmon to confirm they still do the attack.

pySigma validation: passed. Warnings:
- none

### How this change was made

Proposed by an LLM agent (DetectForge) that only saw the tuning split, re-scored by a deterministic
harness, and approved by a human reviewer before this pull request was prepared. Please review the
detection logic as you would any other change.

### Before submitting (remove this section from the pull request)

- [ ] Replace `YOUR NAME` in `author:` with your name.
- [ ] Copy the rule over `rules/windows/process_creation/proc_creation_win_reg_direct_asep_registry_keys_modification.yml` in a fork of SigmaHQ/sigma (same file, same id).
- [ ] Run SigmaHQ's checks locally (yamllint, `sigma check`, its tests).
- [ ] Follow SigmaHQ's CONTRIBUTING.md and pull request template; add a Sysmon EVTX sample if you have one.
