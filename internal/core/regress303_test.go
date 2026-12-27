package core

import (
	"strings"
	"testing"

	"networkdoctor/internal/model"
)

// 3.0.3 M1: when nothing could be read, the headline must say so - not blame the network.
func TestHeadlineWhenTheCollectorFailsCompletely(t *testing.T) {
	f := model.Facts{OS: "windows", Privileged: true, Errors: []string{"powershell: exit status 1: access denied"}}
	r := RootCause(Diagnose(f))
	// (the program is called Network Doctor, so look for the accusation, not for the word)
	if strings.Contains(strings.ToLower(r.Text), "network connection") || (r.Finding != nil && r.Finding.ID == "net-none") {
		t.Fatalf("the headline blames the network: %q", r.Text)
	}
	if !strings.Contains(r.Text, "could not run") || r.Finding == nil || r.Finding.ID != "collector" {
		t.Fatalf("expected 'the check could not run', got %q (%+v)", r.Text, r.Finding)
	}
}

// 3.0.3 L8: a laptop that joined another network is not told to reserve an address.
func TestMovedComputerIsNotAnAddressProblem(t *testing.T) {
	prev := []model.Network{{Name: "Wi-Fi", IPv4: "192.168.1.5", Prefix: 24, Primary: true}}
	cur := []model.Network{{Name: "Wi-Fi", IPv4: "10.0.0.7", Prefix: 24, Primary: true}}
	n := CompareNetworks(prev, cur)
	if len(n) != 1 || n[0].Kind != "NetworkJoined" {
		t.Fatalf("a different network must be reported as a move: %+v", n)
	}
	f := model.Facts{OS: "windows", Privileged: true, Networks: cur, NetChanges: n}
	for _, x := range Diagnose(f) {
		if x.ID == "ip-changed" {
			t.Fatal("a moved computer must not get the 'new address, reserve it' advice")
		}
	}
	// the same network with a new address IS the real problem
	n = CompareNetworks(prev, []model.Network{{Name: "Wi-Fi", IPv4: "192.168.1.14", Prefix: 24, Primary: true}})
	if len(n) != 1 || n[0].Kind != "IpChanged" {
		t.Fatalf("a new address in the same network must still be reported: %+v", n)
	}
}

// 3.0.3: the person using the computer comes first, then the rest without regard to capital letters.
func TestPhoneCardAccountOrder(t *testing.T) {
	f := model.Facts{OS: "windows", Accounts: []string{"Zed", "anna", "Bob"}, CurrentAccount: "Zed"}
	c := BuildPhoneCard(f, nil, "", "PC")
	if strings.Join(c.Accounts, ",") != "Zed,anna,Bob" {
		t.Fatalf("order = %v", c.Accounts)
	}
}
