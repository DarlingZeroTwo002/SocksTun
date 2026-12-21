@echo off
setlocal
powershell.exe -NoLogo -NoProfile -ExecutionPolicy Bypass -File "%~dp0harden-browsers.ps1" %*
exit /b %ERRORLEVEL%
