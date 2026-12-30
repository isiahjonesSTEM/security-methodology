<#
.SYNOPSIS
Copies the reports of the line to the archive.
.DESCRIPTION
Correct code that looks like the planted defects. Nothing here is reported. Owner: controls team, version 3.
#>
#Requires -Version 5.1
#Requires -RunAsAdministrator
[CmdletBinding(SupportsShouldProcess)]
param(
    [Parameter(Mandatory)]
    [ValidateSet('day', 'week')]
    [string]$Report,

    [ValidateRange(1, 100)]
    [int]$Keep = 10
)
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

function Get-ReportFile {
    param([Parameter(Mandatory)][string]$Folder)
    Get-ChildItem -LiteralPath $Folder -Filter '*.csv' -File
}

$files = @(Get-ReportFile -Folder 'C:\Reports')
if ($files.Count -eq 0) {
    Write-Warning 'There is no report'
    exit 1
}
foreach ($file in $files) {
    Copy-Item -LiteralPath $file.FullName -Destination "D:\Archive\$Report" -ErrorAction Stop
}
$old = @(Get-ReportFile -Folder "D:\Archive\$Report" | Sort-Object LastWriteTimeUtc -Descending | Select-Object -Skip $Keep)
foreach ($file in $old) {
    if ($PSCmdlet.ShouldProcess($file.FullName, 'Remove')) {
        Remove-Item -LiteralPath $file.FullName
    }
}
$service = Get-Service -Name 'PumpAgent' -ErrorAction SilentlyContinue
if ($null -eq $service) {
    throw 'The service is missing'
}
$service.WaitForStatus('Running', [timespan]::FromSeconds(30))
& "$env:SystemRoot\System32\robocopy.exe" 'C:\Reports' 'E:\Copy' /e /r:2 /w:5
if ($LASTEXITCODE -ge 8) {
    throw "robocopy ended with $LASTEXITCODE"
}
[pscustomobject]@{ report = $Report; files = $files.Count; time = [datetime]::UtcNow.ToString('o') } |
    ConvertTo-Json -Depth 5 |
    Set-Content -LiteralPath 'D:\Archive\last.json' -Encoding utf8
$answer = Invoke-RestMethod -Uri 'https://hist1.example/api/state' -TimeoutSec 20
if ($answer.state -ne 'ok') {
    throw "The historian says $($answer.state)"
}
Invoke-Command -ComputerName hmi1 -ScriptBlock { Get-ChildItem -LiteralPath $using:Report } | Out-Null
exit 0
