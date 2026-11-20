# SMB Doctor 1.0.0 (PowerShell, Windows only)

The first version: the tools written while finding out, by hand, why a phone could not open a shared folder on a Windows PC.

| File | What it is |
|---|---|
| `SMB-Diagnose.ps1` | A read-only diagnostic. It writes a report to the Desktop. This is the script that found the real cause on the author's PC (a Public network, a security-software rule that denied file sharing, a changed address, and firewall block logging switched off). |
| `SMB-Doctor.ps1` + `Start-SMB-Doctor.bat` | A Windows PowerShell window application (WinForms) with five tabs, fixes and a report. Start it with `Start-SMB-Doctor.bat` (it asks for administrator rights). |
| `SMB-Doctor.Tests.ps1` | 63 tests of the logic half of `SMB-Doctor.ps1`. |

**Status:** superseded. From version 2.0.0 the project is one Go program for Windows, macOS and Linux. The logic half of `SMB-Doctor.ps1`
lives on as `internal/platform/winlib.ps1` in the later versions. The window application of this version was never run on a real Windows machine; `SMB-Diagnose.ps1` was.
Kept here so the history is complete.
