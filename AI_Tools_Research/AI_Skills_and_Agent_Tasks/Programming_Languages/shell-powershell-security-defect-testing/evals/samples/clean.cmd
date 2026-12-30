@echo off
setlocal
rem Copies the reports to the archive. Owner: controls team, version 3.
rem Correct code that looks like the planted defects. Nothing here is reported.
cd /d "%~dp0" || exit /b 1
set "archive=D:\Archive"
if not exist "%archive%\" (
    echo The archive is missing 1>&2
    exit /b 2
)
set "work="
if not "%~1"=="" set "work=%~1"
if not defined work exit /b 3
echo %work%| findstr /r /x "[a-z][a-z0-9]*" >nul || exit /b 4
copy /y "C:\Reports\%work%.csv" "%archive%\%work%.csv"
if errorlevel 1 exit /b 5
set /a tries=0
:again
set /a tries+=1
if %tries% gtr 10 exit /b 6
if not exist "%archive%\ready.txt" (
    "%SystemRoot%\System32\timeout.exe" /t 5 /nobreak >nul
    goto again
)
call :Report "%work%"
if errorlevel 1 exit /b 7
exit /b 0

:Report
echo report %~1
exit /b 0
