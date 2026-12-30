# Sample with planted defects; the first line is one of them (see the tests). It is never run.
Stop-Service PumpAgent
Copy-Item C:\Data\agent.dll C:\Pump\agent.dll
Set-ItemProperty HKCU:\Software\Pump -Name Level -Value 5
sqlcmd -S hist1 -E -i C:\Pump\update.sql                      # EXPECT SH-PSE-04
Start-Service PumpAgent
