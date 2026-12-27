package core

import (
	"reflect"
	"testing"

	"networkdoctor/internal/model"
)

func TestPhoneCardHasEverythingTheFormAsks(t *testing.T) {
	f := model.Facts{Hostname: "DESKTOP-1", GuestEnabled: false, Accounts: []string{"sara", "mike"},
		Networks: []model.Network{
			{Name: "vEthernet", IPv4: "172.20.0.1", Virtual: true},
			{Name: "Ethernet", IPv4: "192.168.1.14", Profile: "Home", Category: "Private", Primary: false},
			{Name: "Wi-Fi", IPv4: "192.168.1.5", Profile: "MSG_TE-Data", Category: "Private", Primary: true},
			{Name: "Loopback", IPv4: ""},
		},
		Shares: []model.Share{{Name: "Docs", Exists: true}, {Name: "Gone", Exists: false}, {Name: "Public", Exists: true}}}
	findings := []model.Finding{{Severity: model.SevFail, Title: "The security software blocks file sharing"}, {Severity: model.SevWarn, Title: "ignored"}}
	c := BuildPhoneCard(f, findings, "10.0.0.9", "other-name")
	if c.Type != "SMB (v2/v3)" || c.Port != 445 || c.DisplayName != "DESKTOP-1" {
		t.Errorf("type/port/name wrong: %+v", c)
	}
	if len(c.Addresses) != 2 || c.Addresses[0].IP != "192.168.1.5" || !c.Addresses[0].Best || c.Addresses[0].Network != "MSG_TE-Data" || c.Addresses[1].Best {
		t.Errorf("the real Wi-Fi address must come first and virtual adapters must be left out: %+v", c.Addresses)
	}
	if !reflect.DeepEqual(c.Accounts, []string{"mike", "sara"}) {
		t.Errorf("accounts: %v", c.Accounts)
	}
	if !reflect.DeepEqual(c.Shares, []string{"Docs", "Public"}) {
		t.Errorf("only shares that exist: %v", c.Shares)
	}
	if !reflect.DeepEqual(c.Warnings, []string{"The security software blocks file sharing"}) {
		t.Errorf("only problems (not warnings) stop the phone: %v", c.Warnings)
	}
}

func TestPhoneCardFallsBackWhenNothingIsKnown(t *testing.T) {
	c := BuildPhoneCard(model.Facts{}, nil, "10.0.0.9", "my-pc")
	if len(c.Addresses) != 1 || c.Addresses[0].IP != "10.0.0.9" || c.DisplayName != "my-pc" {
		t.Errorf("fallback: %+v", c)
	}
}
