@echo off
rem Sample with planted defects, one label for each. Nightly copy, started by a task. It is never run here.
copy C:\Plant\today.csv D:\Keep\today.csv
rem EXPECT-NEXT SH-BAT-24
pause
rem EXPECT-NEXT SH-BAT-06
exit /b 0
