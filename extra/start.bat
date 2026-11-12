@echo off
rem Aegis Vault - one-command setup and launch for Windows 10/11.
rem
rem   start.bat              install dependencies, then run the app (development build)
rem   start.bat --build      install dependencies, then build the installer (.exe, NSIS)
rem   start.bat --deps-only  only install dependencies
rem   start.bat --demo       run with a throw-away vault (never touches your real vault)
rem
rem The work is done by password-manager\scripts\start-windows.ps1; this wrapper
rem only starts it with a process-local execution policy (nothing is changed
rem system-wide). Linux/macOS: use ./start.sh instead.
setlocal
set "SCRIPT=%~dp0password-manager\scripts\start-windows.ps1"
if not exist "%SCRIPT%" (
  echo Could not find "%SCRIPT%".
  exit /b 1
)
powershell.exe -NoLogo -NoProfile -ExecutionPolicy Bypass -File "%SCRIPT%" %*
set "CODE=%ERRORLEVEL%"
if not "%CODE%"=="0" (
  echo.
  echo Aegis Vault setup stopped with error code %CODE%. See the messages above.
  pause
)
exit /b %CODE%
