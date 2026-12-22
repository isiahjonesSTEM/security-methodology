@echo off
rem OTRiskGRC launcher for Windows: double-click to open the web interface.
rem Keep this file in the same folder as OTRiskGRC.py.
setlocal
title OTRiskGRC
cd /d "%~dp0"
if not exist "OTRiskGRC.py" goto nofile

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
echo  OTRiskGRC needs Python, and Python 3.8 or later was not found on this computer. Install the latest Python.
echo  1. Download Python from https://www.python.org/downloads/
echo  2. Run the installer and tick "Add python.exe to PATH".
echo  3. Double-click this launcher again.
echo.
pause
exit /b 1

:nofile
echo.
echo  OTRiskGRC.py was not found next to this launcher.
echo  Put OTRiskGRC_Windows.bat and OTRiskGRC.py in the same folder, then try again.
echo.
pause
exit /b 1

:run
echo.
echo  Starting OTRiskGRC. Your browser opens the web interface.
echo  Keep this window open while you use OTRiskGRC. Close it to stop.
echo  Every project is saved in the OTRiskGRC database next to this launcher. Keep OTRiskGRC.py, the launchers and the database together.
echo.
%PY% "OTRiskGRC.py" %*
echo.
echo  OTRiskGRC has stopped.
pause
