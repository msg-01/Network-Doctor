@echo off
title Network Doctor - PC test
cd /d "%~dp0"
echo.
echo  Network Doctor - PC test. Nothing is installed and nothing is sent anywhere.
echo  Please wait, this takes about 1 to 3 minutes...
echo.
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0Network-Doctor-PC-Test.ps1"
echo.
pause
