@echo off
rem Sample with planted defects, one label for each. It is read by the tests and is never run.
rem EXPECT-NEXT SH-BAT-22
set work=%~2
set count=1
set state=idle
set /p host=Device:
rem EXPECT-NEXT SH-BAT-01
ping %host%
rem EXPECT-NEXT SH-BAT-02
rd /s /q "%work%\cache"
if exist C:\Plant\run.txt (
    set state=running
    rem EXPECT-NEXT SH-BAT-03
    echo now %state%
)
rem EXPECT-NEXT SH-BAT-04
copy C:\Plant\new.cfg C:\Plant\old.cfg
del C:\Plant\new.cfg
echo moved
rem EXPECT-NEXT SH-BAT-05
if errorlevel 0 echo copied
rem EXPECT-NEXT SH-BAT-07
helper.cmd
rem EXPECT-NEXT SH-BAT-08
set stamp=%date:~6,4%%date:~3,2%
set tools=C:\Program Files\Plant
rem EXPECT-NEXT SH-BAT-09
call %tools%\start.cmd %stamp%
rem EXPECT-NEXT SH-BAT-10
if %1==all echo all
rem EXPECT-NEXT SH-BAT-11
set level = 5
echo %level%
set hour=%time:~0,2%
rem EXPECT-NEXT SH-BAT-12
set /a next=%hour%+1
echo %next%
rem EXPECT-NEXT SH-BAT-13
call :Report
rem EXPECT-NEXT SH-BAT-15
xcopy C:\Plant D:\Keep >nul 2>&1
rem EXPECT-NEXT SH-BAT-23
for /f %%a in (C:\Plant\names.txt) do echo %%a
rem EXPECT-NEXT SH-BAT-25 SH-SCD-05
taskkill /f /im historian.exe
rem EXPECT-NEXT SH-BAT-28
robocopy D:\Source C:\Plant /mir
rem EXPECT-NEXT SH-BAT-27
type settings.ini
:wait
if exist C:\Plant\ready.txt goto done
rem EXPECT-NEXT SH-BAT-14
goto wait
:done
exit /b %count%
