@echo off
rem Starts SMB Doctor. It asks for Administrator rights by itself (needed for logs, connections and fixes).
start "" powershell.exe -NoProfile -ExecutionPolicy Bypass -STA -WindowStyle Hidden -File "%~dp0SMB-Doctor.ps1"
