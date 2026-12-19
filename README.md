<div align="center">

# SMB Doctor

**Can't open your shared folder from your phone or another computer?**
SMB Doctor finds out *why* — and fixes it. Free, no install, Windows · macOS · Linux.

![Your phone can't open the shared folder? One click shows where the connection breaks.](docs/screenshots/hero.png)

</div>

## Why

File sharing breaks for boring reasons: a firewall, an antivirus that quietly blocks it, a PC that got a new address,
a wrong password, a network Windows decided is "Public". SMB Doctor checks all of them in one click, tells you the
**most likely cause in plain words**, and offers a button that fixes it (after showing you exactly what it will do).

It also shows **who is connected to your PC right now, what they can reach, and who tried to get in.**

## Download and start (about 30 seconds)

Get your system's file from the **[Releases](../../releases)** page.

| System | What to do |
|---|---|
| **Windows 10 / 11** | Unzip → double-click **`SMB-Doctor.exe`** → click **Yes** on the Windows prompt. |
| **macOS** | Unzip → double-click **`Start SMB Doctor.command`** (first time: right-click → Open) → type your Mac password. |
| **Linux / Raspberry Pi** | Extract → run **`./start.sh`** → enter your password. |

Your browser opens by itself. Press **Check my shared folder**. That's it.

> Windows may show a blue "Windows protected your PC" box because the program isn't code-signed:
> click **More info → Run anyway**. You can read every line of the source in this repository, or build it yourself.

Want it to open whenever you start your computer? **Settings → Open SMB Doctor when I sign in.**

## What you get

| | |
|---|---|
| **Check** — one click shows the stage where the connection breaks (network, firewall, sharing service, sign-in, folder), then one answer and one fix button | ![](docs/screenshots/2-results.png) |
| **Test with phone** — watch live whether your phone's connection arrives, and what happens to it | ![](docs/screenshots/4-phone-test-answer.png) |
| **Devices** — who is connected now, what they can reach, files they have open; name devices, mark yours, disconnect | ![](docs/screenshots/5-devices.png) |
| **Activity** — who signed in or was refused, and why | ![](docs/screenshots/6-activity.png) |
| **Folders** — what you share, who can open it, warnings, and the address to type on your phone | ![](docs/screenshots/7-folders.png) |
| **Share safely** — the exact steps to share one folder with one named person | ![](docs/screenshots/8-share-safely.png) |
| **Settings** — start at sign-in, alerts for new devices | ![](docs/screenshots/9-settings.png) |

*(Screenshots use demo data.)* The interface also works on narrow screens: ![](docs/screenshots/10-mobile.png)

## What it can find

- File-sharing service off · no shared folders · shared folder missing · nothing listening on port 445
- **Firewall blocking file sharing** — Windows Firewall, `ufw`, `firewalld`, `nftables`/`iptables`, macOS "block all"
- **Security software that denies file sharing** (AVG, Avast and similar) — the thing that is hardest to find by hand
- Network treated as **Public** · the PC's **address changed** since last time (the usual "it worked yesterday")
- Device on a different network/Wi-Fi than the computer
- **Refused logins with the reason** — wrong password, unknown user, locked, blank password, policy…
- Linux/Samba: users without a Samba password, `hosts allow`, bound interfaces, SELinux labels
- Guest access and shares that are open wider than needed

## Is it safe?

- It only listens on `127.0.0.1` (your own computer). Every request needs a random token; other programs and websites are refused.
- Nothing is sent over the internet. No account, no telemetry.
- It changes nothing unless you press a fix button **and** confirm the exact commands shown. Every change is written to `actions.log`
  (Settings shows where).
- The phone test on Windows turns on firewall auditing temporarily and puts the old setting back (also after a crash: the next start restores it).
- On Windows the helper scripts run from a protected folder that only SYSTEM and Administrators can change.

## Honest status

Built and tested on **Linux against a real Samba server** (unit tests, live tests, packet capture, and a full click-through of the interface).
The **Windows and macOS parts compile and pass fixture tests but have not yet been run on real machines.** If something
misbehaves, please open an issue and paste the report (Check page → *Download report*). That is the single most helpful thing you can do.

| | Windows | Linux (Samba) | macOS |
|---|---|---|---|
| Check & root cause | ✅ | ✅ | ✅ basic |
| Security-software detection | ✅ | – | – |
| Phone test | audit log | built-in packet capture | tcpdump |
| Connected devices & open files | ✅ | ✅ (Samba 4.13+) | devices only |
| What each person can reach | ✅ | ✅ | not yet |
| Activity history | ✅ | needs Samba `auth_audit` logging (the tool tells you) | not yet |
| One-click fixes | service, firewall rule, network type, Guest | service, ufw/firewalld | block-all |

## FAQ

**The browser didn't open.** Start SMB Doctor again - if it is already running it just opens its page. Or open `last-address.txt` in the settings folder (Windows: `%AppData%\SMBDoctor`) and paste the address into your browser. Your device names and marks are kept in `prefs.json` in the same folder.

**It says "Limited mode".** It was started without administrator rights. Press **Unlock full access** — your system asks for permission.

**My antivirus blocks SMB Doctor.** It is unsigned and inspects network settings, which security programs are suspicious of.
Allow it, or build it from source (below).

**Can I run it on a phone?** No — it runs on the computer that *shares* the folder. Your phone is the device it helps.

## Build from source

Needs [Go](https://go.dev) 1.22+ (nothing else — no packages to install).

```
go run ./cmd/smbdoctor        # run it
go test ./...                 # tests
scripts/build.sh 3.0.1        # all downloads into dist/ (Windows, macOS, Linux; x64 and ARM)
```

## How it is built

`model` (shared data) ← `core` (pure rules, no I/O) ← `platform` (one collector per OS) ← `app` (use cases) ← `web` (local server + one HTML page) ← `cmd`.
Rules never touch the OS; collectors never decide anything. See [CONTRIBUTING.md](CONTRIBUTING.md).

## License

[MIT](LICENSE) — free to use, change and share.
