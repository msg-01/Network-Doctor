package core

import (
	"testing"

	"networkdoctor/internal/model"
)

// Regression tests for the v3.0.1 audit (see docs/AUDIT-v3.0.0.md). They fail on v3.0.0.

func limitedFacts() model.Facts {
	return model.Facts{OS: "linux", Privileged: false, SharesKnown: true,
		ServiceRunning: model.Bool(true), Listening: model.Bool(true),
		Shares:   []model.Share{{Name: "Docs", Path: "/srv/docs", Exists: true}},
		Networks: []model.Network{{Name: "eth0", IPv4: "192.168.1.14", Prefix: 24, Gateway: "192.168.1.1", Primary: true}}}
}

func TestLimitedModeNoticeNeverHidesARealWarning(t *testing.T) {
	f := limitedFacts()
	f.NetChanges = []model.NetChange{{Kind: "IpChanged", Text: "This computer's address changed from 192.168.1.5 to 192.168.1.14"}}
	r := RootCause(Diagnose(f))
	if r.Finding == nil || r.Finding.ID == "admin" {
		t.Errorf("the headline must be the address change, got %+v", r.Finding)
	}
}

func TestHealthyLimitedMachineIsNotCalledAllClear(t *testing.T) {
	fs := Diagnose(limitedFacts())
	if find(fs, "allok") != nil {
		t.Error("'No problems found' was claimed although the logs could not be read")
	}
	r := RootCause(fs)
	if r.Level != model.SevInfo || r.Finding == nil || r.Finding.ID != "admin" {
		t.Errorf("want an info headline about limited access, got level=%s finding=%+v", r.Level, r.Finding)
	}
}

func TestCollectorFailureIsNotCalledAllClear(t *testing.T) {
	f := limitedFacts()
	f.Privileged = true
	f.Errors = []string{"powershell: blocked by policy"}
	fs := Diagnose(f)
	if find(fs, "allok") != nil {
		t.Error("'No problems found' was claimed although a check failed")
	}
	if r := RootCause(fs); r.Level == model.SevOK {
		t.Errorf("a failed check must not give an all-clear headline: %+v", r)
	}
}
