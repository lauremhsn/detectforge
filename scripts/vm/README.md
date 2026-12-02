# VM behavior check: do the disguised attacks still work?

The evaluation assumes each mutation does the same thing as the command it was made from. This check
runs every attack mutation and its original inside an isolated Windows VM and compares what happened.

## What it does

`behavior_check.ps1` runs each original command, then its mutation, with the **exact** command line from
the dataset (CreateProcess, no shell in between, so `cmd.exe` never strips quotes or carets). Where the
attack leaves a checkable trace, it checks that trace and resets it between runs:

| Technique | Checked effect |
|---|---|
| T1053.005 scheduled task | a new scheduled task exists |
| T1547.001 Run keys | the Run / RunOnceEx value was written |
| T1003.002 SAM dump | the hive file was saved to Temp |
| T1543.003 service | the service was created |
| T1047 WMI | notepad was started |
| T1685.001 audit/log tampering | audit policy disabled, event log disabled or cleared |
| T1490 recovery | the boot configuration value changed |

Everything else (downloads, LOLBins needing payloads) is compared on exit code only, since the VM is
offline. Verdicts: `effect-preserved`, `effect-lost`, `same-outcome`, `outcome-differs`, `inconclusive`
(the original itself had no effect in the VM, e.g. a missing Atomic Red Team payload).

## Steps

1. **VM.** VirtualBox 7 (free) + the Windows 11 Enterprise evaluation ISO (Microsoft Evaluation Center,
   90 days). In VirtualBox: *New*, pick the ISO, keep unattended install on, user name **`analyst`**
   (the dataset's paths use `C:\Users\analyst`), tick *Guest Additions*. 4 GB RAM, 2 CPUs, 64 GB disk.
2. **While the VM still has network:** if `wmic` is missing (Windows 11 24H2 made it optional), install it:
   *Settings → System → Optional features → Add → WMIC*.
3. **Copy in** `behavior_check.ps1`, `data/eval/base_events.jsonl`, `data/eval/mutations.jsonl` into one
   folder (VirtualBox shared folder, or drag and drop).
4. **Turn off Microsoft Defender** real-time and tamper protection in the VM (*Windows Security → Virus &
   threat protection → Manage settings*). Otherwise it blocks some originals and mutations alike, and
   the result says more about Defender than about the mutations. Isolated VM only.
5. **Snapshot** the VM (*Machine → Take Snapshot*, "clean"), then **disconnect the network**
   (*Devices → Network → uncheck Connect Network Adapter*). The script refuses to run online.
6. **Run** from PowerShell opened *as administrator*, in that folder:
   ```powershell
   Set-ExecutionPolicy -Scope Process Bypass -Force
   .\behavior_check.ps1
   ```
   A few minutes; GUI programs that stay open are stopped after 10 s.
7. **Copy `vm_results.jsonl` back** to `data/eval/results/vm_results.jsonl` on the host, then **restore the
   clean snapshot** (the run changes audit policy, boot settings and logs).

## Reading the result

Report `effect-preserved` out of the mutations with an effect check as the headline, and
`same-outcome` separately as the weaker evidence. Every `effect-lost` or `outcome-differs` row is a
mutation that may not preserve behaviour: look at its outputs in the file, and list it in the report.

## Checking the reviewer's decisions (admin session)

`admin_session.ps1` runs everyday administrator commands on the programs our rules watch (`reg query` of
`HKLM\SYSTEM` / `HKLM\SECURITY`, listing tasks and services, reading event logs and audit policy, routine
LOLBin use). Almost all of it only reads; a scratch key and task named `DetectForgeAdminCheck` are created
and removed. With Sysmon installed, offline, from an elevated PowerShell:

```powershell
Set-ExecutionPolicy -Scope Process Bypass -Force
.\admin_session.ps1
.\export_sysmon.ps1 -Out admin_session.jsonl
```

Copy `admin_session.jsonl` back to `data/eval/results/` and score every rule that reached a reviewer:

```bash
df scripts/reviewer_check.py --sysmon data/eval/results/admin_session.jsonl --out data/eval/results/reviewer_check_admin.json
```

Restore the clean snapshot afterwards.
