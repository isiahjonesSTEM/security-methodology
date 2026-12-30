# Sample with planted defects, one label for each. It is read by the tests and is never run.
powershell -Version 2 -File C:\Pump\old.ps1                   # EXPECT SH-PSO-01
if ($LASTEXITCODE) { throw 'old' }
curl https://hmi1.example/state -UseBasicParsing -OutFile C:\Data\state.txt   # EXPECT SH-PSO-04
$package = 'https://tools.example/PowerShell-7.4.6-win-x64.msi'   # EXPECT SH-PSO-05
"Füllstand $package"                                          # EXPECT SH-PSO-07
wmic os get caption                                           # EXPECT SH-BAT-21
