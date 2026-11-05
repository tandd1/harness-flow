@echo off
setlocal enabledelayedexpansion

:: Resolve root
set "REPO_ROOT=%~dp0"
cd /d "%REPO_ROOT%"

:: Forward to PowerShell wrapper
powershell -NoProfile -ExecutionPolicy Bypass -File "%REPO_ROOT%harness.ps1" %*
exit /b %ERRORLEVEL%
