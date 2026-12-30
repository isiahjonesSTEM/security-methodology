# Sample with planted defects, one label for each. It is read by the tests and is never run.
param([string]$Root, [string]$Line)                          # EXPECT SH-PSV-20
$ErrorActionPreference = 'Stop'
Remove-Item "$Root\cache" -Recurse -Force                     # EXPECT SH-PSF-01
Get-Content C:\Data\list.txt | Sort-Object | Set-Content C:\Data\list.txt   # EXPECT SH-PSF-02
Set-Content C:\Data\settings.json '{ }'                       # EXPECT SH-PSF-03
@{ a = @{ b = @{ c = @{ d = 1 } } } } | ConvertTo-Json        # EXPECT SH-PSF-04
Get-Date -Format o | Out-File "$env:TEMP\stamp.log" -Encoding utf8   # EXPECT SH-PSF-06
Get-Service $Line | Export-Csv C:\Data\services.csv -Encoding UTF8   # EXPECT SH-PSF-07
Get-EventLog -LogName System | Where-Object Source -EQ Disk   # EXPECT SH-PSF-08 SH-PSO-02
Get-Process | Format-Table Name | Export-Clixml C:\Data\p.xml   # EXPECT SH-PSF-09
Get-ChildItem C:\Backup | Where-Object { $_.LastWriteTime -lt (Get-Date).AddDays(-30) } | Remove-Item   # EXPECT SH-PSF-10
