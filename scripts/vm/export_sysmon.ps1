<#
Export the Sysmon process-creation events (Event ID 1) recorded in the VM as one JSON object per line,
for scripts/real_logs_eval.py on the host.

Run in the VM after the behavior check and the normal-use session, from an elevated PowerShell:

    .\export_sysmon.ps1            # writes sysmon_events.jsonl next to this script

Fields: utc_time, image, command_line, parent_image, parent_command_line, original_file_name.
ASCII only: Windows PowerShell 5.1 reads BOM-less scripts in the ANSI code page.
#>
param([string]$Out = (Join-Path $PSScriptRoot 'sysmon_events.jsonl'))

$events = Get-WinEvent -LogName 'Microsoft-Windows-Sysmon/Operational' -FilterXPath '*[System[(EventID=1)]]' -ErrorAction Stop
$lines = foreach ($e in $events) {
    $x = [xml]$e.ToXml()
    $d = @{}
    foreach ($n in $x.Event.EventData.Data) { $d[$n.Name] = $n.'#text' }
    [ordered]@{
        utc_time            = $d['UtcTime']
        image               = $d['Image']
        command_line        = $d['CommandLine']
        parent_image        = $d['ParentImage']
        parent_command_line = $d['ParentCommandLine']
        original_file_name  = $d['OriginalFileName']
    } | ConvertTo-Json -Compress
}
[IO.File]::WriteAllLines($Out, [string[]]$lines, (New-Object Text.UTF8Encoding $false))
Write-Host "Exported $($lines.Count) process-creation events to $Out"
