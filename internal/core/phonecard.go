package core

import (
	"sort"
	"strings"

	"networkdoctor/internal/model"
)

// SMBPort is the port every phone app uses for SMB file sharing.
const SMBPort = 445

// BuildPhoneCard works out what to type on the phone. findings are the result of Diagnose(f); fallbackIP and hostname
// are used when the facts do not know them.
func BuildPhoneCard(f model.Facts, findings []model.Finding, fallbackIP, hostname string) model.PhoneCard {
	c := model.PhoneCard{Type: "SMB (v2/v3)", Port: SMBPort, GuestOn: f.GuestEnabled, DisplayName: f.Hostname}
	if c.DisplayName == "" {
		c.DisplayName = hostname
	}

	var nets []model.Network
	for _, n := range f.Networks {
		if n.IPv4 != "" && !n.Virtual {
			nets = append(nets, n)
		}
	}
	sort.SliceStable(nets, func(i, j int) bool { return nets[i].Primary && !nets[j].Primary })
	for i, n := range nets {
		name := n.Profile
		if name == "" {
			name = n.Name
		}
		c.Addresses = append(c.Addresses, model.PhoneAddress{IP: n.IPv4, Network: name, Category: n.Category, Best: i == 0})
	}
	if len(c.Addresses) == 0 && fallbackIP != "" {
		c.Addresses = []model.PhoneAddress{{IP: fallbackIP, Network: "this computer", Best: true}}
	}

	// accounts Windows refuses over the network (no password) must not be offered: say so instead
	blank := map[string]bool{}
	for _, x := range findings {
		if strings.HasPrefix(x.ID, "blank-") {
			blank[strings.TrimPrefix(x.ID, "blank-")] = true
		}
	}
	for _, a := range f.Accounts {
		if blank[a] {
			c.Warnings = append(c.Warnings, "'"+a+"' has no password - Windows does not allow that over the network. Give it a password first.")
			continue
		}
		c.Accounts = append(c.Accounts, a)
	}
	// the person using this computer first, the rest in alphabetical order (case does not matter)
	sort.SliceStable(c.Accounts, func(i, j int) bool {
		ci, cj := c.Accounts[i] == f.CurrentAccount, c.Accounts[j] == f.CurrentAccount
		if ci != cj {
			return ci
		}
		return strings.ToLower(c.Accounts[i]) < strings.ToLower(c.Accounts[j])
	})
	for _, a := range c.Accounts {
		for _, m := range f.MicrosoftAccounts {
			if a == m {
				c.Notes = append(c.Notes, "'"+a+"' signs in with a Microsoft account: on the phone use the Microsoft account password (or e-mail address and password). The Windows PIN does not work over the network.")
				break
			}
		}
	}
	for _, s := range f.Shares {
		if s.Exists {
			c.Shares = append(c.Shares, s.Name)
		}
	}
	if len(c.Accounts) == 0 && !f.GuestEnabled && len(f.Accounts) > 0 {
		c.Warnings = append(c.Warnings, "No account can sign in from a phone yet: every account is missing a password.")
	}
	c.Checklist = PhoneChecklist(f, "", nil)
	for _, x := range findings {
		if x.Severity == model.SevFail && len(c.Warnings) < 3 {
			c.Warnings = append(c.Warnings, x.Title)
		}
	}
	return c
}
