<#
Everyday administrator commands, for checking the reviewer's decisions on real Sysmon logs.

The reviewer rejected some agent rules that passed every automatic check, because they fired on everyday
admin commands such as "reg query HKLM\SYSTEM\...". This script runs commands like those (and other
routine admin work on the same programs our rules watch) so Sysmon logs them. Then export the logs with
export_sysmon.ps1 and score every saved rule on them on the host with scripts/reviewer_check.py.

Run in the isolated VM, from an elevated PowerShell, with Sysmon installed:

    Set-ExecutionPolicy -Scope Process Bypass -Force
    .\admin_session.ps1
    .\export_sysmon.ps1 -Out admin_session.jsonl

Nearly everything only reads. The few writes use a scratch key or task named DetectForgeAdminCheck and
are removed right after. Restore the clean snapshot afterwards anyway.
ASCII only: Windows PowerShell 5.1 reads BOM-less scripts in the ANSI code page.
#>

$scratchKey = 'HKLM\SYSTEM\CurrentControlSet\Services\DetectForgeAdminCheck'
$export = Join-Path $env:TEMP 'detectforge_run_keys.reg'

$commands = @(
    # Registry: reading and maintaining the hives the SAM-dump rules watch (without saving a hive)
    @('reg.exe', 'query HKLM\SYSTEM\CurrentControlSet\Control\Lsa'),
    @('reg.exe', 'query HKLM\SYSTEM\CurrentControlSet\Services\EventLog\Security /v MaxSize'),
    @('reg.exe', 'query HKLM\SECURITY\Policy'),
    @('reg.exe', 'query HKLM\SAM\SAM\Domains\Account'),
    @('reg.exe', "add $scratchKey /v Start /t REG_DWORD /d 4 /f"),
    @('reg.exe', "query $scratchKey"),
    @('reg.exe', "delete $scratchKey /f"),
    @('reg.exe', 'query HKLM\Software\Microsoft\Windows\CurrentVersion\Run'),
    @('reg.exe', 'query HKCU\Software\Microsoft\Windows\CurrentVersion\Run'),
    @('reg.exe', "export HKLM\Software\Microsoft\Windows\CurrentVersion\Run $export /y"),
    # Scheduled tasks and services: listing, and one routine task created and removed
    @('schtasks.exe', '/query /fo LIST'),
    @('schtasks.exe', '/query /tn \Microsoft\Windows\Defrag\ScheduledDefrag /v'),
    @('schtasks.exe', '/create /tn DetectForgeAdminCheck /tr "C:\Windows\System32\cleanmgr.exe /sagerun:1" /sc weekly /d SUN /st 03:00 /f'),
    @('schtasks.exe', '/delete /tn DetectForgeAdminCheck /f'),
    @('sc.exe', 'query type= service state= all'),
    @('sc.exe', 'qc wuauserv'),
    # Event logs and audit policy: reading only
    @('wevtutil.exe', 'el'),
    @('wevtutil.exe', 'gl Security'),
    @('wevtutil.exe', 'qe System /c:5 /rd:true /f:text'),
    @('auditpol.exe', '/get /category:*'),
    # Boot and recovery settings: reading only
    @('bcdedit.exe', '/enum'),
    @('vssadmin.exe', 'list shadows'),
    @('wbadmin.exe', 'get versions'),
    # LOLBins used for routine work
    @('certutil.exe', "-hashfile $env:WINDIR\System32\notepad.exe SHA256"),
    @('certutil.exe', '-store My'),
    @('bitsadmin.exe', '/list /allusers'),
    @('rundll32.exe', 'shell32.dll,Control_RunDLL desk.cpl'),
    @('mshta.exe', 'about:blank'),
    # General inventory
    @('whoami.exe', '/all'),
    @('net.exe', 'user'),
    @('net.exe', 'localgroup administrators'),
    @('ipconfig.exe', '/all'),
    @('tasklist.exe', '/v'),
    @('systeminfo.exe', '')
)

foreach ($c in $commands) {
    $exe, $arguments = $c
    Write-Host "$exe $arguments"
    try {
        $p = Start-Process -FilePath $exe -ArgumentList $arguments -NoNewWindow -PassThru `
            -RedirectStandardOutput (Join-Path $env:TEMP 'df_out.txt') -RedirectStandardError (Join-Path $env:TEMP 'df_err.txt')
        if (-not $p.WaitForExit(10000)) { $p | Stop-Process -Force }
    } catch {
        Write-Host "  could not start: $($_.Exception.Message)"
    }
}
Get-Process mshta, rundll32 -ErrorAction SilentlyContinue | Stop-Process -Force
Remove-Item $export -ErrorAction SilentlyContinue
Write-Host "Done. Now run: .\export_sysmon.ps1 -Out admin_session.jsonl"
