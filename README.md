<div align="center">

<img src="docs/assets/logo.svg" width="72" alt="Network Doctor logo">

# Network Doctor

**Your phone can't open the shared folder? Find out why in one click.**

Network Doctor checks your computer, shows the stage where the connection from your phone breaks, and fixes it.
Free and open source. Windows · macOS · Linux. Nothing to install.

<sub>Called <b>SMB Doctor</b> up to version 3.1.0. Your settings carry over.</sub>

[![CI](https://github.com/msg-01/Network-Doctor/actions/workflows/ci.yml/badge.svg)](https://github.com/msg-01/Network-Doctor/actions/workflows/ci.yml)
[![Latest release](https://img.shields.io/github/v/release/msg-01/Network-Doctor?display_name=tag&sort=semver)](https://github.com/msg-01/Network-Doctor/releases/latest)
[![License: MIT](https://img.shields.io/badge/license-MIT-0f3a47.svg)](LICENSE)
![Platforms](https://img.shields.io/badge/platforms-Windows%20%7C%20macOS%20%7C%20Linux-0f3a47)
![Go](https://img.shields.io/badge/built%20with-Go%201.26-0f3a47)

[**Download**](https://github.com/msg-01/Network-Doctor/releases/latest) ·
[Website](https://msg-01.github.io/Network-Doctor/) ·
[Changelog](CHANGELOG.md) ·
[Report a problem](https://github.com/msg-01/Network-Doctor/issues/new/choose)

![Your phone can't open the shared folder? One click shows where the connection breaks.](docs/screenshots/hero.png)

</div>

## Contents
[Why](#why) · [Download and start](#download-and-start) · [How to use it](#how-to-use-it) · [What you get](#what-you-get) · [What it can find](#what-it-can-find) · [Privacy and safety](#privacy-and-safety) · [Supported systems and status](#supported-systems-and-status) · [Frequently asked questions](#frequently-asked-questions) · [Build from source](#build-from-source) · [Architecture](#architecture) · [Roadmap](#roadmap) · [Contributing](#contributing) · [License](#license)

## Why

File sharing breaks for boring reasons: a firewall, an antivirus that quietly blocks it, a computer that was given a new
address, a wrong password, a network that Windows decided is "Public". Finding the one that applies means reading
firewall rules, event logs and network settings.

Network Doctor does that for you. It looks at every stage a phone's request has to pass - **network, firewall, sharing
service, sign-in, folder** - marks the stage where it stops, explains the **most likely cause in plain words**, and offers a
button that fixes it, after showing you exactly what it will do. It also shows **who is connected right now, what they can
reach, and who tried to get in**, and gives you the exact values to type on your phone.

## Download and start

Get the file for your system from the **[latest release](https://github.com/msg-01/Network-Doctor/releases/latest)**
(each release lists every file and a `SHA256SUMS.txt` to verify them).

| System | File | What to do |
|---|---|---|
| **Windows 10 / 11** | `Network-Doctor-<version>-windows-amd64.zip` (ARM: `windows-arm64`) | Unzip, double-click **`Network-Doctor.exe`**, click **Yes** on the Windows prompt. |
| **macOS** (12 Monterey or later) | `…-macos-apple-silicon.zip` (Intel: `macos-intel`) | Unzip, double-click **`Start Network Doctor.command`** (first time: right-click, Open), type your Mac password. |
| **Linux, Raspberry Pi** | `…-linux-amd64.tar.gz` (ARM: `linux-arm64`) | Extract, run **`./start.sh`**, enter your password. |

Your browser opens by itself. Press **Check my shared folder**.

> **"Windows protected your PC"?** The program is not code-signed yet, so Windows shows a blue box. Click **More info**,
> then **Run anyway**. You can read every line of the source here, check the SHA-256 sum, or build it yourself.

To have it ready whenever you start your computer: **Settings → Open Network Doctor when I sign in.**

## How to use it

1. **Check.** Press *Check my shared folder*. In under a minute you see the path, the most likely cause, and a fix button.
2. **Fix.** Press *Show me what to do*. Every change is shown before it is made, and your system asks for permission.
3. **Try your phone.** Press *Test with my phone*: it watches live whether the phone's connection arrives, and explains what happened.
   If it did not arrive, a short list tells you what to check on the phone and the router.
4. **Set up the phone.** The *Folders* page shows the form for your phone field by field - type, address, port, user name,
   password, display name - in the same order as the form on a Samsung phone.

## What you get

| | |
|---|---|
| **Check** - the path from phone to folder, the stage where it breaks, one answer, one fix button | ![](docs/screenshots/2-results.png) |
| **All clear** - when nothing here is wrong it says so, and what to do next | ![](docs/screenshots/11-all-clear.png) |
| **Test with phone** - live view of the phone's connection, an answer in plain words, and a "check on the phone" list | ![](docs/screenshots/4-phone-test-answer.png) |
| **Check on the phone** - what to look at on the phone and router, with the points your facts suggest marked "look here" | ![](docs/screenshots/13-phone-checklist.png) |
| **Devices** - who is connected now, what they can open, files they have open; name devices, mark yours, disconnect | ![](docs/screenshots/5-devices.png) |
| **Activity** - who signed in or was refused, and why | ![](docs/screenshots/6-activity.png) |
| **Folders** - what you share, who can open it, warnings, and the form to fill in on your phone | ![](docs/screenshots/7-folders.png) |
| **Share safely** - the exact steps to share one folder with one named person | ![](docs/screenshots/8-share-safely.png) |
| **Settings** - start at sign-in, alerts for new devices | ![](docs/screenshots/9-settings.png) |

*Screenshots use demo data.* The page also works on narrow screens (the path turns vertical):
<br><img src="docs/screenshots/10-mobile.png" width="260" alt="The results page at phone width">

## What it can find

- File-sharing service off · no shared folders · shared folder missing · nothing listening on port 445
- **Firewall blocking file sharing** - Windows Firewall, `ufw`, `firewalld`, `nftables`/`iptables`, macOS "block all"
- **Security software that denies file sharing** (AVG, Avast and similar) - the cause that is hardest to find by hand
- Network treated as **Public** · the computer's **address changed** since last time (the usual "it worked yesterday")
- A device on a different network or Wi-Fi than the computer
- **Refused sign-ins with the reason** - wrong password, unknown user, locked, blank password, policy
- Accounts a phone cannot use: no password, or a Microsoft account that needs its own password and not the PIN
- Guest access, and shares that are open wider than they need to be (Everyone / any account / only named accounts)
- Linux/Samba: users without a Samba password, `hosts allow`, bound interfaces, SELinux labels

## Privacy and safety

- It listens only on `127.0.0.1` (your own computer). Every request needs a random token and a matching host name; other
  programs and web pages are refused. The page loads no font, script or image from the internet.
- **Nothing is sent anywhere.** No account, no telemetry.
- It changes nothing unless you press a fix button **and** confirm the exact commands shown. Every change is written to
  `actions.log` (Settings shows where).
- The phone test on Windows turns on firewall auditing temporarily and puts the previous setting back exactly - also after a
  crash, because the next start restores it. If Windows refuses the change, the test says so instead of guessing.
- On Windows the helper scripts run from a folder that only SYSTEM and Administrators can change.
- Without administrator rights the program stays in *limited mode* and says what it cannot see, instead of showing an empty list.

Security problems: see [SECURITY.md](SECURITY.md).

## Supported systems and status

Network Doctor runs on the computer that **shares** the folder. The phone or other computer is the device it helps.

| | Windows 10 / 11 | Linux (Samba) | macOS |
|---|---|---|---|
| Check and most likely cause | ✅ | ✅ | ✅ basic |
| Security-software detection | ✅ | – | – |
| Phone test | audit log | built-in packet capture | `tcpdump` |
| Connected devices and open files | ✅ | ✅ (Samba 4.13+) | devices only |
| What each person can reach | ✅ | ✅ | not yet |
| Activity history | ✅ | needs Samba `auth_audit` logging (the tool tells you) | not yet |
| One-click fixes | service, firewall rule, network type, Guest | service, ufw / firewalld | block-all |

**How well tested is each system?**
- **Linux:** tested against a real Samba server - unit tests, live tests, packet capture, and a full click-through of the page in CI-style runs.
- **Windows:** the PowerShell collector has been run on a real Windows 10 PC (read-only checks, connected devices, sign-in history, the
  audit-setting round trip), and its logic has unit and fake-`auditpol` tests. The complete click-through on Windows is still being verified.
- **macOS:** the test suite runs on GitHub's macOS machines on every change (as it does on Windows and Linux). The app itself has not yet been tried by a person on a real Mac.

If something misbehaves, please [open an issue](https://github.com/msg-01/Network-Doctor/issues/new/choose) and paste the
report (Check page → *Download report*). It is the most helpful thing you can do.

## Frequently asked questions

**The browser did not open.** Start Network Doctor again - if it is already running it just opens its page. Or open
`last-address.txt` in the settings folder (Windows: `%AppData%\NetworkDoctor`) and paste the address into your browser. Device names
and marks are kept in `prefs.json` in the same folder.

**It says "Limited mode".** It was started without administrator rights, so it cannot see connected devices or the sign-in
history. Press **Unlock full access**; your system asks for permission.

**My antivirus blocks Network Doctor.** It is unsigned and reads network settings, which security programs are wary of. Allow it, or build it from source.

**Can I run it on a phone?** No. It runs on the computer that shares the folder. Your phone is the device it helps.

**Windows says my user name does not work on the phone.** If you sign in to Windows with a Microsoft account, use that
account's password (or its e-mail address and password) on the phone. The Windows PIN does not work over the network.

**It found nothing, but the phone still cannot connect.** Run **Test with my phone**. If nothing reaches the computer, the cause is on the
phone or the router; the list under the answer says what to check (mobile data, VPN, guest Wi-Fi, client isolation).

## Build from source

Needs [Go](https://go.dev) 1.26 or newer. Nothing else - there are no packages to install.

```bash
go run ./cmd/networkdoctor        # run it
go test ./...                 # tests (the ones that need PowerShell or Samba skip themselves)
go vet ./...                  # also with GOOS=windows and GOOS=darwin
bash scripts/build.sh 3.1.0   # all downloads into dist/ (Windows, macOS, Linux; x64 and ARM)
```

## Architecture

```
model (shared data) <- core (pure rules, no I/O) <- platform (one collector per OS) <- app (use cases) <- web (local server + one HTML page) <- cmd
```

Rules never touch the operating system; collectors never decide anything. The page is one HTML file with no build step and
no libraries. Design notes (colours, type, the "path" component): [docs/DESIGN.md](docs/DESIGN.md). How to release:
[docs/RELEASING.md](docs/RELEASING.md).

## Roadmap

Planned, in order: **what changed since it last worked** (a comparison with the last time it worked) · **fix and prove**
("try your phone now, I'll watch") · an opt-in **self-heal watch** with a banner and a "Fix it" button · applying the
**Share safely** steps for you, with undo · desktop notifications. Ideas and votes are welcome as issues.

## Contributing

Bug reports with a pasted report are the most useful contribution, especially from Windows and macOS - on Windows, `tools/pc-test-kit` collects everything in one double-click. See
[CONTRIBUTING.md](CONTRIBUTING.md) for where things go, [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md), and [SUPPORT.md](SUPPORT.md) if you need help.

## License

[MIT](LICENSE) - free to use, change and share. The type family Atkinson Hyperlegible is used under the SIL Open Font
License ([`internal/web/static/fonts/OFL.txt`](internal/web/static/fonts/OFL.txt)).
