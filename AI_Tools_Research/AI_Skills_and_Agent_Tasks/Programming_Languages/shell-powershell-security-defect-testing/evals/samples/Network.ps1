# Sample with planted defects, one label for each. It is read by the tests and is never run.
$ErrorActionPreference = 'Stop'
[Net.ServicePointManager]::ServerCertificateValidationCallback = { $true }   # EXPECT SH-PSN-01
[Net.ServicePointManager]::SecurityProtocol = 'Tls'           # EXPECT SH-PSN-02
Invoke-RestMethod http://hmi1.example/state                   # EXPECT SH-PSN-03
Invoke-WebRequest https://tools.example/agent.exe -UseBasicParsing -OutFile C:\Pump\agent.exe   # EXPECT SH-PSN-04
Start-Process C:\Pump\agent.exe -Wait
Invoke-WebRequest https://hmi1.example/page                   # EXPECT SH-PSN-06
echo y | plink -batch plant@hmi1 uptime                       # EXPECT SH-PSN-07
Set-NetFirewallProfile -Profile Domain -Enabled False         # EXPECT SH-PSN-08 SH-PSR-15
while ($true) {
    Invoke-RestMethod https://hmi1.example/state              # EXPECT SH-PSN-05
    Start-Sleep 5
}
