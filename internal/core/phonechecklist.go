package core

import (
	"fmt"
	"strings"

	"networkdoctor/internal/model"
)

// PhoneChecklist is the plain-language list "if it still does not connect, check on the phone".
// Many failures happen before this computer sees anything, so the list is about the phone and the router.
// It describes the fields of the form, never menu paths (menus differ between phone versions).
// An item is Relevant when the facts point at it; the order never changes. clientIP is the phone's address when
// the person typed it in the phone test; v is the phone test's verdict (nil on the Folders page).
func PhoneChecklist(f model.Facts, clientIP string, v *model.Verdict) []model.CheckItem {
	var out []model.CheckItem
	add := func(title, detail string, relevant bool) {
		out = append(out, model.CheckItem{Title: title, Detail: detail, Relevant: relevant})
	}
	silent := v != nil && v.Kind == "silent"

	add("The connection type is SMB (v2/v3)",
		"In the list at the top of the form choose SMB. FTP and SFTP are different services; they will not find a shared folder.", false)

	// addresses: the same Wi-Fi as the phone
	var addrs []string
	for _, n := range f.Networks {
		if !n.Virtual && n.IPv4 != "" {
			a := n.IPv4
			if n.Profile != "" {
				a += " (" + n.Profile + ")"
			}
			addrs = append(addrs, a)
		}
	}
	addrDetail := "Type the address of this computer that is on the same Wi-Fi as the phone."
	switch {
	case len(addrs) > 1:
		addrDetail += " This computer has several: " + strings.Join(addrs, ", ") + ". Use the one on the phone's Wi-Fi."
	case len(addrs) == 1:
		addrDetail += " This computer's address is " + addrs[0] + "."
	}
	wrongNet := false
	if clientIP != "" {
		wrongNet = len(f.Networks) > 0
		for _, n := range f.Networks {
			if n.Virtual || n.IPv4 == "" {
				continue
			}
			p := n.Prefix
			if p <= 0 {
				p = 24
			}
			if InSubnet(clientIP, n.IPv4, p) {
				wrongNet = false
			}
		}
		if wrongNet {
			addrDetail += " The phone's own address (" + clientIP + ") is not in the same network as this computer, so the phone is on another Wi-Fi, a guest network or mobile data."
		}
	}
	add("The address is the one on the same Wi-Fi as the phone", addrDetail, len(addrs) > 1 || wrongNet)

	add("The phone is on Wi-Fi, not mobile data",
		"Turn mobile data off for a minute. Switch off any VPN and the phone's option that moves to mobile data when Wi-Fi is weak. If the router has client isolation, AP isolation or a guest network, turn that off for this Wi-Fi: it stops phones from seeing computers.",
		silent || wrongNet)

	add("The port is 445", "Leave the port at 445, the default.", false)

	// sign-in
	acc := "Use a user name and password of a Windows account on this computer. The account needs a password."
	if len(f.Accounts) > 0 {
		acc += " Accounts here: " + strings.Join(f.Accounts, ", ") + "."
	}
	signIn := false
	if len(f.MicrosoftAccounts) > 0 {
		acc += " '" + strings.Join(f.MicrosoftAccounts, "', '") + "' signs in with a Microsoft account: use that account's password (or its e-mail address and password), not the Windows PIN."
		signIn = true
	}
	if f.GuestEnabled {
		acc += " Signing in anonymously only works because the Guest account is on and a folder is open to everyone; that is not recommended."
		signIn = true
	}
	if v != nil && (v.Kind == "accepted" || v.Kind == "mixed") {
		signIn = true // the connection arrived: the login is the next thing to look at
	}
	add("The user name and password are right", acc, signIn)

	// folders
	if len(f.Shares) > 0 {
		var names []string
		for _, s := range f.Shares {
			names = append(names, s.Name)
		}
		add("After connecting, the phone lists the shared folders",
			fmt.Sprintf("Expected: %s. A folder that is missing is not shared with the account you signed in with.", strings.Join(names, ", ")), false)
	} else if f.SharesKnown {
		add("After connecting, the phone lists the shared folders",
			"No folder is shared on this computer, so the list will be empty. Share a folder first (see Share safely).", true)
	}

	for _, c := range f.NetChanges {
		if c.Kind == "IpChanged" {
			add("The address changed since the phone was set up",
				c.Text+" Edit the saved connection on the phone and type the new address.", true)
			break
		}
	}
	return out
}
