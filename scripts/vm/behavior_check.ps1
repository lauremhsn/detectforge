<#
Behavior-preservation check: do the disguised attack commands still do what the original does?

Run INSIDE the isolated Windows VM (network disconnected, clean snapshot taken), from an elevated
PowerShell, with base_events.jsonl and mutations.jsonl next to this script:

    Set-ExecutionPolicy -Scope Process Bypass -Force
    .\behavior_check.ps1

For every attack mutation it runs the original (base) command and then the mutated one, each with the
exact command line from the dataset (CreateProcess, no shell in between, so cmd.exe never rewrites
quotes or carets). Between runs it resets the state it checks.

Verdicts:
  effect-preserved   both runs produced the attack's effect (task created, file saved, key written...)
  effect-lost        the original produced the effect, the mutation did not   <- a broken mutation
  same-outcome       no effect check for this command; both runs ended the same way (exit code)
  outcome-differs    no effect check; the exit codes differ                    <- inspect by hand
  inconclusive       the original itself had no effect in this VM (missing payload, offline, blocked)

Writes vm_results.jsonl (one line per mutation) and prints a summary per transform.
ASCII only: Windows PowerShell 5.1 reads BOM-less scripts in the ANSI code page.
#>
param(
    [string]$DataDir = $PSScriptRoot,
    [string]$Out = (Join-Path $PSScriptRoot 'vm_results.jsonl'),
    [int]$TimeoutSec = 10,
    [string[]]$Technique = @(),  # e.g. -Technique T1053.005 to re-run only those; default: all
    [string]$MutationsFile = 'mutations.jsonl'  # e.g. stacked_events.jsonl for the stacked disguises
)
$ErrorActionPreference = 'Continue'

$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(
    [Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $isAdmin) { throw 'Run this from an elevated PowerShell (Run as administrator).' }
if ($env:USERNAME -ne 'analyst') {
    Write-Warning "The dataset's paths use C:\Users\analyst. You are '$env:USERNAME': file-based checks will be inconclusive."
}
if (Test-Connection -ComputerName 8.8.8.8 -Count 1 -Quiet -ErrorAction SilentlyContinue) {
    throw 'The VM is online. Disconnect the network adapter first (the check is meant to run isolated).'
}

Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
using System.Text;
public static class ExactRun {
    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    struct STARTUPINFO {
        public int cb; public string lpReserved, lpDesktop, lpTitle;
        public int dwX, dwY, dwXSize, dwYSize, dwXCountChars, dwYCountChars, dwFillAttribute, dwFlags;
        public short wShowWindow, cbReserved2; public IntPtr lpReserved2, hStdInput, hStdOutput, hStdError;
    }
    [StructLayout(LayoutKind.Sequential)]
    struct PROCESS_INFORMATION { public IntPtr hProcess, hThread; public int dwProcessId, dwThreadId; }
    [StructLayout(LayoutKind.Sequential)]
    struct SECURITY_ATTRIBUTES { public int nLength; public IntPtr lpSecurityDescriptor; public bool bInheritHandle; }

    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    static extern bool CreateProcessW(string app, StringBuilder cmd, IntPtr pa, IntPtr ta, bool inherit,
        uint flags, IntPtr env, string cwd, ref STARTUPINFO si, out PROCESS_INFORMATION pi);
    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    static extern IntPtr CreateFileW(string name, uint access, uint share, ref SECURITY_ATTRIBUTES sa,
        uint disposition, uint flags, IntPtr template);
    [DllImport("kernel32.dll")] static extern uint WaitForSingleObject(IntPtr h, uint ms);
    [DllImport("kernel32.dll")] static extern bool GetExitCodeProcess(IntPtr h, out uint code);
    [DllImport("kernel32.dll")] static extern bool TerminateProcess(IntPtr h, uint code);
    [DllImport("kernel32.dll")] static extern bool CloseHandle(IntPtr h);

    // Runs the exact command line. app = null lets Windows resolve the first token itself (so an
    // omitted ".exe" is really tested). Returns the exit code, -999 on timeout, or
    // -1000000 - win32error if the process could not start. stdout+stderr go to outFile.
    public static long Run(string app, string cmdline, string outFile, int timeoutMs) {
        var sa = new SECURITY_ATTRIBUTES(); sa.nLength = Marshal.SizeOf(sa); sa.bInheritHandle = true;
        IntPtr h = CreateFileW(outFile, 0x40000000, 3, ref sa, 2, 0x80, IntPtr.Zero);
        var si = new STARTUPINFO(); si.cb = Marshal.SizeOf(si);
        si.dwFlags = 0x100; si.hStdOutput = h; si.hStdError = h; si.hStdInput = IntPtr.Zero;
        PROCESS_INFORMATION pi;
        bool ok = CreateProcessW(app, new StringBuilder(cmdline), IntPtr.Zero, IntPtr.Zero, true,
            0x08000000, IntPtr.Zero, null, ref si, out pi);
        int err = Marshal.GetLastWin32Error();
        CloseHandle(h);
        if (!ok) return -1000000L - err;
        long result;
        if (WaitForSingleObject(pi.hProcess, (uint)timeoutMs) != 0) { TerminateProcess(pi.hProcess, 1); result = -999; }
        else { uint code; GetExitCodeProcess(pi.hProcess, out code); result = (int)code; }
        CloseHandle(pi.hProcess); CloseHandle(pi.hThread);
        return result;
    }
}
'@

function Invoke-Exact($ev) {
    $tmp = [IO.Path]::GetTempFileName()
    # [NullString]::Value, not $null: PowerShell would pass $null to a string parameter as ""
    $code = [ExactRun]::Run([NullString]::Value, $ev.command_line, $tmp, $TimeoutSec * 1000)
    $how = 'resolved'
    if ($code -eq -1000002 -and $ev.image -and (Test-Path $ev.image)) {
        # first token not found on PATH (e.g. a versioned Defender folder): start the logged image directly
        $code = [ExactRun]::Run($ev.image, $ev.command_line, $tmp, $TimeoutSec * 1000)
        $how = 'image'
    }
    Start-Sleep -Milliseconds 300
    $text = ''
    try { $text = (Get-Content $tmp -Raw -ErrorAction Stop) } catch {}
    Remove-Item $tmp -ErrorAction SilentlyContinue
    if ($null -eq $text) { $text = '' }
    [pscustomobject]@{ code = $code; how = $how; output = ($text -replace '\s+', ' ').Trim() }
}

# ---- effect checks: keyed by base_id (or technique for the generic ones) -------------------------
$run = 'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run'
$runOnceEx = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnceEx\0001'
$temp = 'C:\Users\analyst\AppData\Local\Temp'

function Get-Tasks { @(Get-ScheduledTask -ErrorAction SilentlyContinue | ForEach-Object { $_.TaskPath + $_.TaskName }) }
function Set-Audit($cat) { auditpol /set /category:"$cat" /success:enable /failure:enable | Out-Null }
function Test-NoSuccessAudit($cat) { -not ((auditpol /get /category:"$cat") -match 'Success') }
function Reset-Bcd {
    bcdedit /deletevalue '{default}' bootstatuspolicy 2>$null | Out-Null
    bcdedit /set '{default}' recoveryenabled yes 2>$null | Out-Null
}

$effects = @{
    'T1053.005'     = @{ # generic: any new scheduled task
        reset = { $script:tasksBefore = Get-Tasks }
        check = { @(Get-Tasks | Where-Object { $script:tasksBefore -notcontains $_ }).Count -gt 0 }
        clean = {
            # Unregister the task objects themselves: rebuilding TaskPath from the joined string gave "\\"
            # for root tasks, so nothing was deleted and the next /create hung on "overwrite? (Y/N)".
            Get-ScheduledTask -ErrorAction SilentlyContinue |
                Where-Object { $script:tasksBefore -notcontains ($_.TaskPath + $_.TaskName) } |
                Unregister-ScheduledTask -Confirm:$false -ErrorAction SilentlyContinue
        }
    }
    'T1547.001-b01' = @{
        reset = { Remove-ItemProperty $run -Name 'Atomic Red Team' -ErrorAction SilentlyContinue }
        check = { $null -ne (Get-ItemProperty $run -Name 'Atomic Red Team' -ErrorAction SilentlyContinue) }
    }
    'T1547.001-b02' = @{
        reset = { Remove-Item $runOnceEx -Recurse -ErrorAction SilentlyContinue }
        check = { $null -ne (Get-ItemProperty "$runOnceEx\Depend" -Name '1' -ErrorAction SilentlyContinue) }
    }
    'T1543.003-b01' = @{
        reset = { sc.exe delete AtomicTestService_CMD | Out-Null }
        check = { $null -ne (Get-Service AtomicTestService_CMD -ErrorAction SilentlyContinue) }
    }
    'T1543.003-b02' = @{
        reset = { sc.exe delete W64Time | Out-Null }
        check = { $null -ne (Get-Service W64Time -ErrorAction SilentlyContinue) }
    }
    'T1047-b01'     = @{
        reset = { Get-Process notepad -ErrorAction SilentlyContinue | Stop-Process -Force; Start-Sleep -Milliseconds 300 }
        check = { Start-Sleep 2; $null -ne (Get-Process notepad -ErrorAction SilentlyContinue) }
    }
    'T1685.001-b01' = @{ reset = { Set-Audit 'Account Logon' }; check = { Test-NoSuccessAudit 'Account Logon' } }
    'T1685.001-b02' = @{ reset = { Set-Audit 'Logon/Logoff' }; check = { Test-NoSuccessAudit 'Logon/Logoff' } }
    'T1685.001-b03' = @{ reset = { Set-Audit 'Detailed Tracking' }; check = { Test-NoSuccessAudit 'Detailed Tracking' } }
    'T1685.001-b04' = @{ reset = { Set-Audit 'Logon/Logoff' }; check = { Test-NoSuccessAudit '*' } }
    'T1685.001-b06' = @{
        reset = { wevtutil sl 'Microsoft-Windows-IKE/Operational' /e:true 2>$null | Out-Null }
        check = { (wevtutil gl 'Microsoft-Windows-IKE/Operational' 2>$null) -match 'enabled: false' }
    }
    'T1685.001-b07' = @{
        reset = { 1..3 | ForEach-Object { eventcreate /l SYSTEM /t INFORMATION /id 100 /d 'behavior check' | Out-Null } }
        check = { (Get-WinEvent -ListLog System).RecordCount -le 2 }
    }
    'T1490-b01'     = @{ reset = { Reset-Bcd }; check = { (bcdedit /enum '{default}') -match 'bootstatuspolicy\s+IgnoreAllFailures' } }
    'T1490-b02'     = @{ reset = { Reset-Bcd }; check = { (bcdedit /enum '{default}') -match 'recoveryenabled\s+No' } }
}
foreach ($pair in @(@('b01', 'sam'), @('b02', 'system'), @('b03', 'security'), @('b04', 'sam'), @('b05', 'system'), @('b06', 'security'))) {
    $file = Join-Path $temp $pair[1]
    $effects["T1003.002-$($pair[0])"] = @{
        reset = [scriptblock]::Create("Remove-Item '$file' -Force -ErrorAction SilentlyContinue")
        check = [scriptblock]::Create("Test-Path '$file'")
    }
}
$effects['T1543.003-b03'] = $effects['T1543.003-b01']

function Get-Effect($baseId, $technique) {
    if ($effects.ContainsKey($baseId)) { return $effects[$baseId] }
    if ($effects.ContainsKey($technique)) { return $effects[$technique] }
    return $null
}

function Test-Run($ev, $effect) {
    if ($effect) { & $effect.reset }
    $r = Invoke-Exact $ev
    $hit = $null
    if ($effect) {
        $hit = [bool](& $effect.check)
        if ($effect.clean) { & $effect.clean }
        & $effect.reset
    }
    $r | Add-Member effect $hit -PassThru
}

# ---- run ------------------------------------------------------------------------------------------
function Read-Jsonl($name) {
    Get-Content (Join-Path $DataDir $name) -Encoding UTF8 | Where-Object { $_.Trim() } | ForEach-Object { $_ | ConvertFrom-Json }
}
$bases = @{}
Read-Jsonl 'base_events.jsonl' | ForEach-Object { $bases[$_.event_id] = $_ }
$mutations = @(Read-Jsonl $MutationsFile | Where-Object { $_.label -eq 'attack' -and $bases.ContainsKey($_.base_id) })
if ($Technique) { $mutations = @($mutations | Where-Object { $Technique -contains $_.technique }) }
Write-Host "Checking $($mutations.Count) attack mutations (timeout $TimeoutSec s per command)..."

if (Test-Path $Out) { Remove-Item $Out }
$i = 0
$rows = foreach ($m in $mutations) {
    $i++
    $b = $bases[$m.base_id]
    $effect = Get-Effect $m.base_id $m.technique
    $rb = Test-Run $b $effect
    $rm = Test-Run $m $effect
    if ($effect) {
        if (-not $rb.effect) { $verdict = 'inconclusive' }
        elseif ($rm.effect) { $verdict = 'effect-preserved' }
        else { $verdict = 'effect-lost' }
    }
    elseif ($rb.code -le -1000000) { $verdict = 'inconclusive' }
    elseif ($rb.code -eq $rm.code) { $verdict = 'same-outcome' }
    else { $verdict = 'outcome-differs' }
    $row = [ordered]@{
        event_id = $m.event_id; base_id = $m.base_id; technique = $m.technique; transform = $m.transform
        verdict = $verdict; effect_checked = [bool]$effect
        base_code = $rb.code; mutation_code = $rm.code; base_effect = $rb.effect; mutation_effect = $rm.effect
        base_output = $rb.output.Substring(0, [Math]::Min(200, $rb.output.Length))
        mutation_output = $rm.output.Substring(0, [Math]::Min(200, $rm.output.Length))
        command_line = $m.command_line
    }
    ($row | ConvertTo-Json -Compress) | Add-Content -Path $Out -Encoding UTF8
    Write-Host ("[{0,3}/{1}] {2,-17} {3}" -f $i, $mutations.Count, $verdict, $m.event_id)
    [pscustomobject]$row
}

Write-Host "`nBy transform:"
$rows | Group-Object transform | ForEach-Object {
    $g = $_.Group
    $counts = ($g | Group-Object verdict | ForEach-Object { "$($_.Name)=$($_.Count)" }) -join '  '
    Write-Host ("  {0,-13} {1,3} mutations  {2}" -f $_.Name, $g.Count, $counts)
}
$lost = @($rows | Where-Object { $_.verdict -in 'effect-lost', 'outcome-differs' })
Write-Host "`nNeeds a look: $($lost.Count)"
$lost | ForEach-Object { Write-Host "  $($_.event_id): $($_.command_line)" }
Write-Host "`nWrote $Out. Copy it back to the host, then restore the clean snapshot."
