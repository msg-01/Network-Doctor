# Security

Network Doctor runs with administrator rights on the person's computer, so a flaw in how it elevates, what it runs
or what it exposes on the local web page matters.

**Please report a vulnerability privately**: on GitHub open the *Security* tab and choose *Report a vulnerability*.
Do not open a public issue for it. You will get an answer within a few days.

What the program already does: the page only listens on 127.0.0.1, every request needs a random token and a
matching host, the helper scripts are written to a folder only SYSTEM and Administrators can change, and nothing is
sent over the network.

## Supported versions
Only the latest release receives fixes.

## What is in scope
The local web page and its API, how the program asks for administrator rights, the helper scripts and what they run,
the files it writes (`prefs.json`, `actions.log`, the saved address), and the sign-in entry it creates.
Reports about the missing code signature are known: the program is not signed yet.
