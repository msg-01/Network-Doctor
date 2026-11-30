# Changelog

## 3.0.2
- **Folders page: "Add this computer on your phone".** The old `smb://IP/folder` copy button did not fit Samsung "My Files", whose form asks for type, address, port, user name, password and display name (no folder). The page now shows exactly those fields with Copy buttons: type `SMB (v2/v3)`, the PC's Wi-Fi address (best first, with the network name), port `445`, the Windows account to sign in with, the password hint, a display name, the folders the phone will list, and plain-language warnings (for example a blocked network). `smb://` and `\\IP\folder` addresses stay under "Other apps and computers" (names with spaces are encoded).
- **Activity page (Windows):** the Security log is read one day at a time and machine/anonymous logons are dropped before counting, so a busy day can no longer push the real logons of other days out of the list (before: 0 of 62 real logons shown in a busy-log test).
- **Windows collector:** about 770 lines of the old stand-alone PowerShell tool (findings, fix plans, a WinForms window) that the Go program never called were removed from `winlib.ps1`; its hidden write of `last-network.json` into ProgramData is gone. The unchanged functions are byte-identical to before.
- New `/api/phonecard`; new tests: phone card (core + web + page), `winlib_test.ps1` (PowerShell 5.1 and 7 in CI, and from `go test` when PowerShell is installed).

## 3.0.1
Fixes from a full audit of 3.0.0 (24 issues: 7 high, 13 medium, 4 low).
- Stability: asking to quit twice (two tabs, a double click, Quit after Unlock) no longer crashes the program; a double click on "Start the test" no longer starts two tests; a second launch opens the page of the copy that is already running instead of starting another invisible one.
- Windows firewall auditing that an interrupted phone test left switched on is put back the next time the program starts.
- Windows: the PowerShell helper scripts now live in a new, randomly named folder that only SYSTEM and Administrators can change (they run with administrator rights); temporary files get unguessable names.
- Device names, "This is mine" marks and the Live / alert switches are kept in `prefs.json` next to `actions.log`, so they survive restarts (the page's address changes at every start, so the browser could not keep them).
- "This computer's address changed" now stays visible across checks and phone tests (7 days, or until a phone test succeeds) instead of disappearing after the next check.
- The phone test's answer is no longer lost when the 10 minute timer ends the test.
- "Not running with administrator rights" no longer hides real problems or claims "all clear"; the result offers **Unlock full access**. A failed PowerShell run is no longer reported as "not administrator" or "no problems".
- Linux: "Unlock full access" works on systems with `fs.protected_regular` (Ubuntu, Debian, Fedora); only one permission prompt at a time.
- Linux/macOS: after "Unlock full access" the sign-in entry, logs and preferences go to your own account, not root's.
- Phone test: connections from iPhones and Macs (ECN flags) are counted by the tcpdump method; this computer's own outgoing requests are no longer shown as a device.
- macOS: "nobody connected" is no longer shown as an error.
- Share wizard: commands survive apostrophes and spaces in names; the network name is no longer hard-coded to Wi-Fi.
- Devices page no longer flashes and closes open sections every 8 seconds; cancelled permission prompts and out-of-date pages give plain messages; advice points to the real page names; the firewall-fix preview describes what will really be done; the folder preview says when it cuts a long list; the left menu, dialogs and switches work from the keyboard.
- Project: CI on Windows, macOS and Linux (format, vet, cross-build, tests, race detector, PowerShell parse), automatic releases from a version tag, weekly security scans, and `.gitship.json` so the separate gitship tool can set up GitHub and publish releases (see `docs/RELEASING.md`).

## 3.0.0
- New interface: seven simple pages (Check, Test with phone, Devices, Activity, Folders, Share safely, Settings), light theme, works on phones' screen sizes too.
- One program for Windows, macOS and Linux - no installer, no dependencies.
- "Open when I sign in" option (Windows: elevated sign-in task, macOS: LaunchAgent, Linux: autostart entry).
- "Unlock full access" button (system password prompt) when started without administrator rights.
- Device nicknames and "This is mine" marks; alerts only for devices you have not marked.
- Copy-paste addresses for the phone (`smb://ip/share`).
- Guided phone test: shows whether the phone's request arrived, was accepted or was blocked.
- Detects security software (AVG/Avast style) that denies file sharing.
