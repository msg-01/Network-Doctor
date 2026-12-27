package core

import (
	"strings"
	"testing"

	"networkdoctor/internal/model"
)

func baseFacts() model.Facts {
	return model.Facts{OS: "windows", Privileged: true, SharesKnown: true,
		Networks: []model.Network{{Name: "Wi-Fi", IPv4: "192.168.1.5", Prefix: 24, Profile: "Home", Primary: true}},
		Shares:   []model.Share{{Name: "Docs"}, {Name: "Photos"}},
		Accounts: []string{"alex"},
	}
}

func rel(items []model.CheckItem) map[string]bool {
	m := map[string]bool{}
	for _, i := range items {
		m[i.Title] = i.Relevant
	}
	return m
}

func TestChecklistOrderAndCalmDefaults(t *testing.T) {
	items := PhoneChecklist(baseFacts(), "", nil)
	var titles []string
	for _, i := range items {
		titles = append(titles, i.Title)
		if i.Relevant {
			t.Errorf("with ordinary facts nothing may be highlighted, but %q is", i.Title)
		}
		if i.Detail == "" {
			t.Errorf("%q has no explanation", i.Title)
		}
	}
	want := []string{"The connection type is SMB (v2/v3)", "The address is the one on the same Wi-Fi as the phone", "The phone is on Wi-Fi, not mobile data", "The port is 445", "The user name and password are right", "After connecting, the phone lists the shared folders"}
	if strings.Join(titles, "|") != strings.Join(want, "|") {
		t.Fatalf("order changed:\n got %v\nwant %v", titles, want)
	}
}

func TestChecklistHighlightsWhatTheFactsPointAt(t *testing.T) {
	// two real addresses
	f := baseFacts()
	f.Networks = append(f.Networks, model.Network{Name: "Ethernet", IPv4: "192.168.1.14", Prefix: 24, Profile: "Home 2"})
	if !rel(PhoneChecklist(f, "", nil))["The address is the one on the same Wi-Fi as the phone"] {
		t.Error("several addresses must highlight the address item")
	}
	// a phone in another network
	it := PhoneChecklist(baseFacts(), "10.54.52.111", nil)
	r := rel(it)
	if !r["The address is the one on the same Wi-Fi as the phone"] || !r["The phone is on Wi-Fi, not mobile data"] {
		t.Errorf("a phone in another network must highlight address and Wi-Fi: %v", r)
	}
	if !strings.Contains(it[1].Detail, "10.54.52.111") {
		t.Errorf("the phone's address must be named: %q", it[1].Detail)
	}
	// the phone is in the same network: calm
	if rel(PhoneChecklist(baseFacts(), "192.168.1.20", nil))["The address is the one on the same Wi-Fi as the phone"] {
		t.Error("a phone in the same network must not be flagged")
	}
	// nothing reached the computer
	if !rel(PhoneChecklist(baseFacts(), "", &model.Verdict{Kind: "silent"}))["The phone is on Wi-Fi, not mobile data"] {
		t.Error("a silent test must highlight Wi-Fi / mobile data")
	}
	// the connection arrived: look at the login
	if !rel(PhoneChecklist(baseFacts(), "", &model.Verdict{Kind: "accepted"}))["The user name and password are right"] {
		t.Error("an accepted connection must point at the login")
	}
}

func TestChecklistSignInAdviceUsesTheRealAccounts(t *testing.T) {
	f := baseFacts()
	f.MicrosoftAccounts = []string{"alex"}
	f.GuestEnabled = true
	var d string
	var relevant bool
	for _, i := range PhoneChecklist(f, "", nil) {
		if i.Title == "The user name and password are right" {
			d, relevant = i.Detail, i.Relevant
		}
	}
	for _, s := range []string{"alex", "Microsoft account", "PIN", "Guest"} {
		if !strings.Contains(d, s) {
			t.Errorf("sign-in advice must mention %q: %s", s, d)
		}
	}
	if !relevant {
		t.Error("a Microsoft account or Guest must highlight the sign-in item")
	}
}

func TestChecklistFoldersAndAddressChange(t *testing.T) {
	f := baseFacts()
	f.Shares = nil
	items := PhoneChecklist(f, "", nil)
	last := items[len(items)-1]
	if !last.Relevant || !strings.Contains(last.Detail, "No folder is shared") {
		t.Errorf("no shared folder must be said and highlighted: %+v", last)
	}
	f = baseFacts()
	f.NetChanges = []model.NetChange{{Kind: "IpChanged", Text: "This machine's address changed from 192.168.1.14 to 192.168.1.5."}}
	items = PhoneChecklist(f, "", nil)
	last = items[len(items)-1]
	if last.Title != "The address changed since the phone was set up" || !last.Relevant {
		t.Errorf("an address change must end the list, highlighted: %+v", last)
	}
	// a move to another network is not an address problem for a saved phone entry
	f.NetChanges = []model.NetChange{{Kind: "NetworkJoined", Text: "moved"}}
	for _, i := range PhoneChecklist(f, "", nil) {
		if i.Title == "The address changed since the phone was set up" {
			t.Error("a computer that only joined another network must not get the address-change item")
		}
	}
}

func TestVerdictKindsAreSet(t *testing.T) {
	for kind, res := range map[string]model.TraceResult{
		"silent":   {Running: false},
		"blocked":  {Sources: []model.TraceSource{{IP: "192.168.1.6", Attempts: 3, Blocked: 3}}},
		"accepted": {Sources: []model.TraceSource{{IP: "192.168.1.6", Attempts: 3, Answered: 3}}},
		"mixed":    {Sources: []model.TraceSource{{IP: "192.168.1.6", Attempts: 3, Answered: 1, Blocked: 2}}},
	} {
		if v := TraceVerdict(res, "", nil); v.Kind != kind {
			t.Errorf("verdict %q has kind %q", v.Title, v.Kind)
		}
	}
}
