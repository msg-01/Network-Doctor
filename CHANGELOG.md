# Changelog

## 3.2.0
**SMB Doctor is now called Network Doctor.** What it checks and fixes is unchanged.
- New name everywhere: the page, the program and its downloads (`Network-Doctor.exe`, `Network-Doctor-3.2.0-...`), the website and the README.
- **Nothing is lost when you update.** The settings folder (device names, your marks, the log, an unfinished phone test) is moved to the new name on the first start, and "Open at sign-in" keeps working: the old entry is replaced by the new one (on Windows the first time the program runs with full access).
- Quit a running SMB Doctor (its Quit button) before you start Network Doctor for the first time.
- Versions up to 3.1.0 keep their old name in the history and on the Releases page.
- **macOS: the program starts again on macOS 26.** Downloads of 3.1.0 and earlier were built with Go 1.22, whose Mac programs lack a part macOS 26 requires ("missing LC_UUID load command"), so they do not start there. 3.2.0 is built with Go 1.26. It needs macOS 12 or later.
- Linux (Samba) open-file paths are now written with "/" also when the code runs elsewhere (found by the first Windows test run).

## 3.1.0
**Phone-side checks.** Many connection failures happen before the computer sees anything, so the program now tells you what to check on the phone and the router.
- **"If it still does not connect, check on the phone"** - a short list under the phone card on the Folders page, and under the answer of the phone test: connection type (SMB, not FTP), the address on the same Wi-Fi as the phone, Wi-Fi instead of mobile data (VPN, "switch to mobile data", client isolation, guest Wi-Fi), port 445, the user name and password (with the real account names; a Microsoft account needs its own password and not the PIN; anonymous only works with Guest), the folders the phone should list, and an address that changed since the phone was set up.
- The points the facts or the test point at are marked **look here**: several addresses, a phone in a different network, nothing arrived, a Microsoft or Guest account, no shared folder, a changed address. When the phone test shows that nothing reached the computer, or that the connection was accepted, the list opens by itself.
- The phone test's result now carries a `kind` (`silent`, `blocked`, `accepted`, `mixed`, `unanswered`) so the page never has to guess from the wording.
- The list describes the fields of the form, never menu paths, because menus differ between phone versions.
- **For testers and contributors:** `tools/pc-test-kit` (a read-only script for a real Windows PC), grouped release notes in `release-notes/` (the release workflow uses them), issue forms, a code of conduct, and `scripts/set-repo-address.*`.

## 3.0.4
A new look and clearer words. No change to what the program checks or fixes.
- **The path:** the Check page now shows the five stages a phone's request passes - Network, Firewall, Sharing service, Sign-in, Folder - and marks the one where it stops. Stages after it are dashed ("never reached"). Select a stage to jump to its details. While a check runs the stages light up one by one. Phone-width screens show the path top to bottom.
- **All clear:** when nothing is wrong the page says so and offers the next two steps (phone test, what to type on the phone).
- **New identity:** a light header with the seven pages as tabs instead of the dark sidebar, flat cards with thin lines, pine-teal instead of indigo, and the type family Atkinson Hyperlegible (made for easy reading) served from the program itself - the page still loads nothing from the internet. New logo: a folder with a pulse line.
- **Devices:** a summary line on top (how many are connected, how many signed in without a password, how many are not marked as yours yet, the newest connection) and clearer words on the cards ("Signed in without a password", "Marked as yours", "Which folders can mike open?").
- **Phone card:** it is now one form that mirrors the Samsung "My Files" screen field by field - Type, Address, Port, User name, Password, Display name - with the best address marked "use this one", problems that would stop the phone in a red band on top, and tips below.
- **Website and README:** a one-page website for GitHub Pages (`docs/index.html`, set up in `docs/RELEASING.md`), a new README picture, refreshed screenshots including the all-clear and "needs full access" states.
- Text contrast is at least 4.5:1 everywhere (checked); animations respect "reduce motion".

## 3.0.3
Fixes from a full audit of 3.0.2 (22 issues) and from a test run on a real Windows 10 PC (2026-12-17). Every fix has a regression test.
- **Phone test (Windows):** it now checks that Windows really accepted the firewall-audit change. Before, a refused change (no administrator rights, or a policy) still looked like success and ended with the false answer "nothing reached this machine". The test page now asks for **Unlock full access** instead, and a failed restore keeps the safety note so the next start tries again. Any PowerShell failure now arrives as a plain message.
- **Audit setting read correctly:** `auditpol /get /r` has no number column on real Windows (confirmed on a real PC), so 3.0.2 always read "off" - the Check page said "blocked connections are not being recorded" even after you turned logging on, and every test switched an existing audit setting off. The number is now read from `auditpol /backup`, which works in every Windows language.
- **Limited mode (Windows):** Devices, Activity and "Alert me" no longer say "nobody is connected" when they were not allowed to look (confirmed: `Get-SmbSession` is denied without administrator rights). They show a "Needs full access" card with the Unlock button.
- **Phone card:** it no longer tells you to sign in as a program's helper account (a real PC listed `CodexSandboxOffline` first); your own account comes first. Accounts with no password are not offered (Windows refuses them over the network) and the card says why. Microsoft-account users are told to use the Microsoft password, not the PIN.
- **Folders page:** the label "Private" was shown for a folder that Everyone could read. Labels now say who can really open it: "Everyone can open it", "Any account on this computer", "Only the accounts listed", or "Permissions not fully read".
- **Headline:** when PowerShell fails completely the result says "The check could not run" instead of blaming the network.
- **Speed (Windows):** "Alert me" no longer reads a day of the login log every 10 seconds (the page never used it); device names are read at most every 5 minutes and in the background (a 7-day read took 7 s on a real PC); the Folders page reuses a check younger than a minute (a full check took 10-20 s).
- **Open at sign-in:** the stored copy is replaced when you run a newer version, so an update is really used at the next sign-in; a failed setup no longer leaves a stray copy.
- **Linux:** closing the password prompt now unlocks the button immediately and says so.
- **Smaller things:** address-change advice is not shown to a computer that only joined another network; VPN, tunnel and Bluetooth adapters are not offered as phone addresses; printers are not listed as folders; Activity says when it shows only the newest 300 rows; the folder preview sorts like Explorer; a phone test that was running survives a page reload; device nicknames survive a missing MAC address; the menu keeps readable names for screen readers on narrow windows; grey text is darker (contrast 5.0:1); the Share-safely "copy all steps" no longer contains a line with a placeholder; the release workflow runs its scripts with `bash`.
- New: `PC-Test-Kit` (a script that checks a real Windows PC and zips the answers).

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
