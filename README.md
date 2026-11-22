# SMB Doctor 2.0

Finds out **why a shared folder can't be opened** from a phone or another computer, tells you the
most likely cause, offers the fix, and shows **who is connected and what they can reach**.
One program for **Windows, macOS and Linux**. Its window is a page in your web browser; nothing to install.

## Start it
| System | How |
|---|---|
| Windows 10/11 | double-click `Start-SMB-Doctor-Windows.bat` and approve the Windows prompt |
| macOS | double-click `Start-SMB-Doctor-macOS.command` (enter your password) |
| Linux / Raspberry Pi | `./start-linux.sh` |

It prints an address (`http://127.0.0.1:<port>/?t=...`) and opens it. Leave the window open; use **Quit** in the page to stop.
Administrator/root rights are needed for the connection list, logs, firewall and fixes. Without them it still runs, with fewer checks.

## What it does
- **Diagnose** - ranked findings with the most likely root cause on top. Enter your phone's IP for a sharper answer.
  Detects: service off, no/missing shares, firewall blocking, security software (AVG/Avast style) denying file sharing,
  network seen as new/Public, changed IP address, refused logins with the reason, device on the wrong network,
  Samba users without a Samba password, SELinux/`hosts allow`/interface binding, guest access, shares open too wide.
- **Guided test** - press Start, open the share on the phone, press Stop. It watches live whether the phone's request
  *arrived*, was *accepted* or *blocked*, and explains what that means.
- **Connected now** - every connected device (name, address, user, protocol), the files they have open, and an estimate of
  what the selected person can reach (share permission x folder permission). Disconnect button. Optional alerts for new devices.
- **Who connected (history)** - successful and refused logins over the last 1-30 days.
- **Shares & exposure** - each share with its permissions, warnings, and a preview of what is inside.
- **Share a folder safely** - shows the exact steps for *this* system to share one folder with one named user. It only shows them.

## What works where
| | Windows | Linux (Samba) | macOS |
|---|---|---|---|
| Diagnose, root cause | yes | yes | yes (basic) |
| Third-party firewall detection | yes | - | - |
| Guided test | Security-log audit | built-in packet capture | tcpdump |
| Connected devices + open files | yes | yes (Samba 4.13+) | devices only |
| Per-user access estimate | yes | yes | not yet |
| Login history | yes | needs Samba `auth_audit` logging (the tool tells you) | not yet |
| One-click fixes | service, firewall rule, network profile, Guest, block logging | service, ufw/firewalld | block-all firewall |

## Safe by design
- Listens on `127.0.0.1` only; every request needs a random token; wrong `Host`/`Origin` is refused.
- Read-only unless you press a Fix button, confirm the exact commands, and it logs them (`actions.log` in the tool's config folder).
- The guided test on Windows turns firewall auditing on temporarily and restores the previous setting when it stops (also after a crash, on the next start).
- Unsigned: Windows SmartScreen, macOS Gatekeeper or an antivirus may warn. Build it from `source/` if you prefer.

## Honest limits
Developed and tested on Linux against a real Samba server (unit tests plus live tests and a browser-interface test).
The Windows and macOS collectors compile and are unit-tested with fixtures, but were not run on real Windows/macOS machines while building.
If a check misbehaves there, **Save/Copy report** and send it - the error shows inline.
The access estimate is an estimate (domain groups, ACL edge cases and parent-folder rules are not resolved).

## Build and test
```
cd source
go test ./...                                                # unit tests
SMBDOCTOR_INTEGRATION=1 go test ./internal/platform -run Integration   # needs root + a local Samba (Linux)
CGO_ENABLED=0 go build -trimpath -ldflags "-s -w" -o smbdoctor ./cmd/smbdoctor
GOOS=windows GOARCH=amd64 go build -o smbdoctor.exe ./cmd/smbdoctor     # cross-compile
```

## Structure (dependencies point down)
`model` (shared data) <- `core` (pure rules, no I/O) <- `platform` (one collector per OS: Windows via embedded PowerShell,
Linux via /proc + Samba tools, macOS via system tools) <- `app` (use cases) <- `web` (local server + page) <- `cmd`.
Rules never call the OS; collectors never decide anything.
