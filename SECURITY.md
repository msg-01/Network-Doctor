# Security

SMB Doctor runs with administrator rights on the person's computer, so a flaw in how it elevates, what it runs
or what it exposes on the local web page matters.

**Please report a vulnerability privately**: on GitHub open the *Security* tab and choose *Report a vulnerability*.
Do not open a public issue for it. You will get an answer within a few days.

What the program already does: the page only listens on 127.0.0.1, every request needs a random token and a
matching host, the helper scripts are written to a folder only SYSTEM and Administrators can change, and nothing is
sent over the network.
