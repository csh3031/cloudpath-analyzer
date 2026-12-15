@echo off
setlocal
cd /d "%~dp0"
wsl.exe --cd "%CD%" --exec sh ./START_DOCKER.sh %*
if errorlevel 1 pause
endlocal
