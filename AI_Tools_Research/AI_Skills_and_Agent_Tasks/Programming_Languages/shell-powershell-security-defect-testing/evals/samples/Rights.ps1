# Sample with planted defects, one label for each. It is read by the tests and is never run.
#Requires -RunAsAdministrator
param([string]$AdminPassword)                                 # EXPECT SH-PSR-03
Set-ExecutionPolicy Bypass -Scope LocalMachine                # EXPECT SH-PSR-01
$secret = ConvertTo-SecureString 'tank4711level' -AsPlainText -Force   # EXPECT SH-PSR-02
$key = 1..16
$secret | ConvertFrom-SecureString -Key $key | Set-Content C:\Pump\pw.txt   # EXPECT SH-PSR-04
Set-Item WSMan:\localhost\Client\TrustedHosts -Value '*'      # EXPECT SH-PSR-05
$who = New-ScheduledTaskPrincipal -UserId SYSTEM -RunLevel Highest   # EXPECT SH-PSR-07
$what = New-ScheduledTaskAction -Execute powershell.exe -Argument '-File C:\Scripts\poll.ps1'
Register-ScheduledTask -TaskName Poll -Principal $who -Action $what
Set-MpPreference -DisableRealtimeMonitoring $true             # EXPECT SH-PSR-08
icacls C:\Pump /grant Everyone:F                              # EXPECT SH-PSR-09
Write-Host "password: $AdminPassword"                         # EXPECT SH-PSR-11
Install-Module PumpTools                                      # EXPECT SH-PSR-12
if ($LASTEXITCODE) { throw 'icacls' }
