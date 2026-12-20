@echo off
rem ReadOnlyEnum v4 launcher for Windows: double-click to open the web interface.
rem Keep this file in the same folder as ReadOnlyEnumv4.py.
setlocal
title ReadOnlyEnum v4
cd /d "%~dp0"
if not exist "ReadOnlyEnumv4.py" goto nofile

set "PY="
py -3 -c "import sys; sys.exit(0 if sys.version_info >= (3, 8) else 1)" >nul 2>nul
if %errorlevel%==0 (
    set "PY=py -3"
    goto run
)
python -c "import sys; sys.exit(0 if sys.version_info >= (3, 8) else 1)" >nul 2>nul
if %errorlevel%==0 (
    set "PY=python"
    goto run
)
echo.
echo  ReadOnlyEnum needs Python 3.8 or later, and it was not found on this computer.
echo  1. Download Python from https://www.python.org/downloads/
echo  2. Run the installer and tick "Add python.exe to PATH".
echo  3. Double-click this launcher again.
echo.
pause
exit /b 1

:nofile
echo.
echo  ReadOnlyEnumv4.py was not found next to this launcher.
echo  Put ReadOnlyEnum_Windows.bat and ReadOnlyEnumv4.py in the same folder, then try again.
echo.
pause
exit /b 1

:run
echo.
echo  Starting ReadOnlyEnum. Your browser opens the web interface.
echo  Keep this window open while you use ReadOnlyEnum. Close it to stop.
echo  Your work is saved automatically in the ReadOnlyEnum_Results folder next to this launcher.
echo.
%PY% "ReadOnlyEnumv4.py" %*
echo.
echo  ReadOnlyEnum has stopped.
pause
