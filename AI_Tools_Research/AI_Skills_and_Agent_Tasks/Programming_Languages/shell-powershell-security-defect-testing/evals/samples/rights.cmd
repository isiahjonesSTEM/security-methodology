@echo off
setlocal enabledelayedexpansion
rem Sample with planted defects, one label for each. It is read by the tests and is never run by the task scheduler.
rem EXPECT-NEXT SH-BAT-16 SH-BAT-04
net use P: \\hist1\data tank4711level /user:plant
rem EXPECT-NEXT SH-BAT-17
schtasks /create /tn Poll /tr C:\Scripts\poll.cmd /sc minute /ru SYSTEM
rem EXPECT-NEXT SH-BAT-18
pumpctl.exe /start
rem EXPECT-NEXT SH-BAT-19
netsh advfirewall set allprofiles state off
rem EXPECT-NEXT SH-BAT-20
certutil -urlcache -f https://tools.example/agent.exe C:\Pump\agent.exe
C:\Pump\agent.exe /install
rem EXPECT-NEXT SH-BAT-21
wmic os get caption
start "" C:\Pump\agent.exe
rem EXPECT-NEXT SH-BAT-26
timeout /t 10 /nobreak
C:\Pump\ask.exe
rem EXPECT-NEXT SH-BAT-29
for %%f in (C:\Reports\*.txt) do copy "%%f" D:\Keep
rem EXPECT-NEXT SH-BAT-30
net share reports=C:\Reports /grant:everyone,full
