@echo off
rem Prefer the active PATH environment (including Anaconda/Conda or venv).
python -c "import sys; sys.exit(sys.version_info < (3, 10))" >nul 2>&1
if errorlevel 1 goto usepy
python "%~dp0usbwatch.py" %*
exit /b %errorlevel%
:usepy
py -3 -c "import sys; sys.exit(sys.version_info < (3, 10))" >nul 2>&1
if errorlevel 1 goto nopython
py -3 "%~dp0usbwatch.py" %*
exit /b %errorlevel%
:nopython
echo USBWatch requires Python 3.10 or newer. Activate a Python environment or install Python. 1>&2
exit /b 1
