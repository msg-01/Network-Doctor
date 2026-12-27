package core

import (
	"strings"
	"testing"
	"time"

	"networkdoctor/internal/model"
)

func net1(cat string, allowed *bool) model.Network {
	return model.Network{Name: "Wi-Fi", IPv4: "192.168.1.5", Prefix: 24, Gateway: "192.168.1.1", Category: cat, Profile: "Home", Primary: true, SMBAllowed: allowed}
}

func healthy() model.Facts {
	return model.Facts{
		OS: "windows", Privileged: true,
		Networks:       []model.Network{net1("Private", model.Bool(true))},
		ServiceRunning: model.Bool(true), Listening: model.Bool(true), SharesKnown: true,
		Shares: []model.Share{{Name: "Docs", Path: "D:\\Docs", Exists: true}},
	}
}

func find(fs []model.Finding, id string) *model.Finding {
	for i := range fs {
		if fs[i].ID == id {
			return &fs[i]
		}
	}
	return nil
}

func TestHealthyMachineIsAllClear(t *testing.T) {
	fs := Diagnose(healthy())
	if rc := RootCause(fs); rc.Level != model.SevOK {
		t.Fatalf("want OK, got %+v", rc)
	}
}

func TestSecuritySuiteBlockingIsTheRootCause(t *testing.T) { // the AVG case from the real incident
	f := healthy()
	f.Networks = []model.Network{{Name: "Wi-Fi", IPv4: "192.168.1.5", Prefix: 24, Category: "Public", Profile: "MSG_TE-Data 2", Primary: true, SMBAllowed: model.Bool(true)}}
	f.ThirdPartyDeny = []model.DenyRule{{Provider: "AVG", Name: `"Windows Networking In Public" rule, result=Deny`}}
	f.Blocked = []model.BlockEvent{{Time: time.Now(), Source: "192.168.1.6"}, {Time: time.Now(), Source: "192.168.1.6"}}
	f.SecuritySoftware = []string{"AVG Antivirus"}
	fs := Diagnose(f)
	rc := RootCause(fs)
	if rc.Level != model.SevFail || rc.Finding.ID != "thirdparty" {
		t.Fatalf("root cause = %+v", rc)
	}
	if !strings.Contains(rc.Finding.FixText, "Enhanced Firewall") {
		t.Fatalf("advice should name the AVG setting: %s", rc.Finding.FixText)
	}
	if b := find(fs, "blocked"); b == nil || !strings.Contains(b.Detail, "192.168.1.6") {
		t.Fatalf("blocked device missing: %+v", b)
	}
	if find(fs, "public-Wi-Fi") == nil {
		t.Fatal("should offer the Private switch")
	}
}

func TestStoppedServiceComesFirst(t *testing.T) {
	f := healthy()
	f.ServiceRunning, f.Listening = model.Bool(false), model.Bool(false)
	rc := RootCause(Diagnose(f))
	if rc.Finding.ID != "server" || rc.Finding.FixID != "start-server" {
		t.Fatalf("%+v", rc)
	}
}

func TestFirewallWithoutRule(t *testing.T) {
	f := healthy()
	f.Networks = []model.Network{net1("Public", model.Bool(false))}
	rc := RootCause(Diagnose(f))
	if rc.Finding.ID != "fw-Wi-Fi" || rc.Finding.FixArg != "Public" || rc.Finding.FixID != "allow-smb-firewall" {
		t.Fatalf("%+v", rc.Finding)
	}
}

func TestDeviceOnOtherSubnet(t *testing.T) {
	f := healthy()
	f.ClientIP = "10.0.0.7"
	if rc := RootCause(Diagnose(f)); rc.Finding.ID != "client-subnet" {
		t.Fatalf("%+v", rc)
	}
	f.ClientIP = "192.168.1.6"
	fs := Diagnose(f)
	if find(fs, "client-silent") == nil {
		t.Fatal("silent device should be reported")
	}
	if RootCause(fs).Level != model.SevOK {
		t.Fatal("a silent device alone is not a failure on this machine")
	}
}

func TestRefusedLogin(t *testing.T) {
	f := healthy()
	f.Logons = []model.LogonEvent{{Time: time.Now(), Result: "FAILED", User: `PC\mike`, From: "192.168.1.6", Reason: "wrong password"}}
	rc := RootCause(Diagnose(f))
	if rc.Finding.ID != "logon-fail" || !strings.Contains(rc.Finding.FixText, "password") {
		t.Fatalf("%+v", rc.Finding)
	}
}

func TestOlderRefusalFollowedBySuccessIsOnlyAWarning(t *testing.T) {
	f := healthy()
	f.Logons = []model.LogonEvent{
		{Time: time.Now().Add(-time.Hour), Result: "FAILED", User: "a", From: "1.1.1.1", Reason: "wrong password"},
		{Time: time.Now(), Result: "Success", User: "a", From: "1.1.1.1"},
	}
	if fd := find(Diagnose(f), "logon-fail"); fd == nil || fd.Severity != model.SevWarn {
		t.Fatalf("%+v", fd)
	}
}

func TestNotPrivilegedAndAuditHint(t *testing.T) {
	f := healthy()
	f.Privileged = false
	if find(Diagnose(f), "admin") == nil {
		t.Fatal("must warn when not privileged")
	}
	f = healthy()
	f.BlockLogging = model.Bool(false)
	if fd := find(Diagnose(f), "audit-off"); fd == nil || fd.FixID != "enable-block-logging" {
		t.Fatalf("%+v", fd)
	}
}

func TestCollectorFailureIsNotMistakenForNoShares(t *testing.T) {
	f := healthy()
	f.SharesKnown, f.Shares = false, nil
	f.Errors = []string{"shares: access denied"}
	fs := Diagnose(f)
	if find(fs, "noshares") != nil {
		t.Fatal("unknown must not be reported as none")
	}
	if find(fs, "collector") == nil {
		t.Fatal("the failed check should be listed")
	}
}

func TestRisksAndPlatformFindingsPassThrough(t *testing.T) {
	r := Risks(model.Share{Path: "/", WholeDrive: true, OpenToEveryone: true, EveryoneCanWrite: true, GuestAccess: true}, false)
	if len(r) != 4 {
		t.Fatalf("risks = %v", r)
	}
	f := healthy()
	f.PlatformFindings = []model.Finding{{ID: "x", Severity: model.SevFail, Title: "from the collector", Priority: 1}}
	if rc := RootCause(Diagnose(f)); rc.Finding.ID != "x" {
		t.Fatalf("%+v", rc)
	}
}

func TestNetworkHelpers(t *testing.T) {
	if !InSubnet("192.168.1.6", "192.168.1.5", 24) || InSubnet("192.168.2.6", "192.168.1.5", 24) || !InSubnet("192.168.2.6", "192.168.1.5", 16) {
		t.Fatal("InSubnet")
	}
	if !IsPrivateMAC("A2-BB-CC-DD-EE-FF") || !IsPrivateMAC("da:11:22:33:44:55") || IsPrivateMAC("3C-52-82-11-22-33") {
		t.Fatal("IsPrivateMAC")
	}
	if !IsLoopback("127.0.0.1") || IsLoopback("192.168.1.1") {
		t.Fatal("IsLoopback")
	}
	n := CompareNetworks(
		[]model.Network{{IPv4: "192.168.1.14", Profile: "MSG_TE-Data"}},
		[]model.Network{{IPv4: "192.168.1.5", Profile: "MSG_TE-Data 2"}})
	if len(n) != 2 || n[0].Kind != "IpChanged" || n[1].Kind != "ProfileRenamed" {
		t.Fatalf("%+v", n)
	}
	if len(CompareNetworks(nil, []model.Network{{IPv4: "1.1.1.1"}})) != 0 {
		t.Fatal("no previous snapshot, no notes")
	}
}

func TestTraceVerdicts(t *testing.T) {
	facts := &model.Facts{Networks: []model.Network{{IPv4: "192.168.1.5", Primary: true, Profile: "Home"}}}
	cases := []struct {
		name  string
		res   model.TraceResult
		level string
		title string
	}{
		{"nothing", model.TraceResult{}, model.SevWarn, "Nothing reached"},
		{"only loopback", model.TraceResult{Sources: []model.TraceSource{{IP: "127.0.0.1", Attempts: 3, Answered: 3}}}, model.SevWarn, "Nothing reached"},
		{"accepted", model.TraceResult{Sources: []model.TraceSource{{IP: "192.168.1.6", Attempts: 3, Answered: 2}}}, model.SevOK, "accepted"},
		{"blocked", model.TraceResult{Sources: []model.TraceSource{{IP: "192.168.1.6", Attempts: 3, Blocked: 3}}}, model.SevFail, "blocked"},
		{"mixed", model.TraceResult{Sources: []model.TraceSource{{IP: "192.168.1.6", Attempts: 4, Answered: 1, Blocked: 3}}}, model.SevWarn, "Some attempts"},
		{"no reply", model.TraceResult{Sources: []model.TraceSource{{IP: "192.168.1.6", Attempts: 3}}}, model.SevFail, "never answered"},
	}
	for _, c := range cases {
		v := TraceVerdict(c.res, "192.168.1.6", facts)
		if v.Level != c.level || !strings.Contains(v.Title, c.title) {
			t.Errorf("%s: %+v", c.name, v)
		}
	}
	// another device answered but not the one we asked about
	v := TraceVerdict(model.TraceResult{Sources: []model.TraceSource{{IP: "192.168.1.9", Attempts: 1, Answered: 1}}}, "192.168.1.6", facts)
	if v.Level != model.SevWarn || !strings.Contains(v.Text, "192.168.1.9") || !strings.Contains(v.Next, "192.168.1.5") {
		t.Errorf("%+v", v)
	}
	// blocked + third-party deny names the culprit
	f2 := &model.Facts{ThirdPartyDeny: []model.DenyRule{{Provider: "AVG"}}, Networks: facts.Networks}
	v = TraceVerdict(model.TraceResult{Sources: []model.TraceSource{{IP: "192.168.1.6", Attempts: 2, Blocked: 2}}}, "", f2)
	if !strings.Contains(v.Next, "AVG") {
		t.Errorf("culprit not named: %+v", v)
	}
}
