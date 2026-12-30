# Sample with planted defects, one label for each. It is read by the tests and is never run.
#Requires -PSEdition Desktop
param(
    [Parameter(Mandatory)][string]$Line = 'L1',               # EXPECT SH-PSV-21
    [string]$Limit
)
Set-StrictMode -Version Latest
$processes = Get-Process | Where-Object Name -like 'pump*'
"count: " + $processes.Count                                  # EXPECT SH-PSV-01
$service = Get-Service | Where-Object Name -EQ $Line
$service.Refresh()                                            # EXPECT SH-PSV-02
if ($processes -eq $null) { 'none' }                          # EXPECT SH-PSV-03
$names = 'a', 'b', 'c'
if ($names -ne 'a') { 'no a' }                                # EXPECT SH-PSV-04
$mode = 'off'
if ($mode = 'on') { 'runs' }                                  # EXPECT SH-PSV-05
$typed = Read-Host 'Level'
if ($typed -gt 9) { 'high' }                                  # EXPECT SH-PSV-06
$half = [int]($names.Count / 2)                               # EXPECT SH-PSV-07
function Add-Level($A, $B) {
    $list = New-Object System.Collections.ArrayList
    $list.Add($A)                                             # EXPECT SH-PSV-09
    return $A + $B
}
$sum = Add-Level(1, 2)                                        # EXPECT SH-PSV-08
$total = 0
function Step-Total {
    $total += 1                                               # EXPECT SH-PSV-10
}
Step-Total
"total $total $sum $half"
$folder = 'C:\Data'
Invoke-Command -ComputerName hmi1 -ScriptBlock { Get-ChildItem $folder }   # EXPECT SH-PSV-11
"limit is $limt"                                              # EXPECT SH-PSV-12
$item = Get-Item C:\Data\today.csv
"file $item.Length bytes"                                     # EXPECT SH-PSV-13
$item.Length
if ($item.Name -contains 'today') { 'yes' }                   # EXPECT SH-PSV-14
$flag = 'False'
if ($flag) { 'on' }                                           # EXPECT SH-PSV-15
$value = [double]::Parse($typed)                              # EXPECT SH-PSV-16
[int]$free = (Get-PSDrive C).Free + $item.Directory.Root.TotalFreeSpace.Size   # EXPECT SH-PSV-17
$rows = @()
foreach ($file in Get-ChildItem C:\Data) {
    $rows += $file.Name                                       # EXPECT SH-PSV-18
}
switch (Read-Host 'Command') {                                # EXPECT SH-PSV-19
    'start' { 'starts' }
    'stop' { 'stops' }
}
function Remove-Report([string]$Report) {                     # EXPECT SH-PSV-20 SH-PSR-16
    Remove-Item "C:\Reports\$Report"
}
Remove-Report $Limit
$error = 5                                                    # EXPECT SH-PSV-22
"$value $free $rows $error"
$text = $value -gt 5 ? 'a' : 'b'                              # EXPECT SH-PSO-03
$text
$place = Join-Path [System.IO.Path]::GetTempPath() 'a.txt'     # EXPECT SH-PSV-23
$place
