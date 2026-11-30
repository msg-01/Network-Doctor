package core

import (
	"sort"

	"smbdoctor/internal/model"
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

	c.Accounts = append(c.Accounts, f.Accounts...)
	sort.Strings(c.Accounts)
	for _, s := range f.Shares {
		if s.Exists {
			c.Shares = append(c.Shares, s.Name)
		}
	}
	for _, x := range findings {
		if x.Severity == model.SevFail && len(c.Warnings) < 3 {
			c.Warnings = append(c.Warnings, x.Title)
		}
	}
	return c
}
