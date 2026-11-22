@echo off
rem Double-click to start SMB Doctor on Windows. It asks for administrator rights itself.
set ARCH=amd64
if /I "%PROCESSOR_ARCHITECTURE%"=="ARM64" set ARCH=arm64
"%~dp0bin\smbdoctor-windows-%ARCH%.exe"
if errorlevel 1 pause
