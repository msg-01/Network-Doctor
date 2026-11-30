package core

import (
	"regexp"
	"strings"
)

// LogonAdvice turns a normalised failure reason into what the person should do.
func LogonAdvice(reason string) string {
	r := strings.ToLower(reason)
	switch {
	case strings.Contains(r, "does not exist"):
		return "The username typed in the app is not an account on this machine. Use the exact account name."
	case strings.Contains(r, "wrong password") || strings.Contains(r, "rejected"):
		return "The device reached this machine but the username or password was refused. Re-enter them in the app. On Windows with a Microsoft account use the account's email and its online password (not the PIN), or create a separate local user just for file sharing. On Linux the user also needs a Samba password (smbpasswd -a <user>)."
	case strings.Contains(r, "blank password") || strings.Contains(r, "restriction"):
		return "The OS refuses network logins for an account with an empty password. Give the account a password."
	case strings.Contains(r, "disabled"):
		return "The account used by the device is disabled. Enable it or use a different account."
	case strings.Contains(r, "locked"):
		return "The account is locked after too many wrong passwords. Wait for the lockout to expire or unlock it, then retry."
	case strings.Contains(r, "not allowed"):
		return "A policy does not let this user log in over the network. Add the user to the allowed list for network logon."
	}
	return "Check the username and password saved in the app."
}

var aviraLike = regexp.MustCompile(`(?i)avg|avast`)

// ThirdPartyAdvice explains how to make a security suite trust the network.
func ThirdPartyAdvice(providers []string, network string) string {
	p := strings.Join(providers, ", ")
	net := "your current network"
	if network != "" {
		net = "'" + network + "'"
	}
	if aviraLike.MatchString(p) {
		return "Open " + p + " and mark " + net + " as a trusted / Private network:\n" +
			"  - Newer versions: Menu > Settings > Protection (or Web & Email) > Enhanced Firewall > Networks > choose 'I trust this network'.\n" +
			"  - Older versions: Menu > Settings > Components > Firewall > Customize > Network profiles > change Public to Private.\n" +
			"Menu names differ between versions - look for the firewall's network / profile setting. Then try the device again."
	}
	return "Open the firewall settings of " + p + ", find the network profile / network type of " + net +
		" and set it to Private / Trusted / Home (or add an allow rule for file sharing: TCP port 445, from your local network). Then try the device again."
}
