package platform

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"testing"

	"networkdoctor/internal/core"
	"networkdoctor/internal/model"
	"networkdoctor/internal/osx"
)

// cannedRunner answers every PowerShell call with fixed output.
type cannedRunner struct {
	out string
	err error
}

func (c cannedRunner) Run(context.Context, string, ...string) ([]byte, error) {
	return []byte(c.out), c.err
}
func (cannedRunner) Has(string) bool { return true }

func psWith(t *testing.T, r Runner) *Windows {
	t.Helper()
	root := t.TempDir()
	_ = os.MkdirAll(filepath.Join(root, "Temp"), 0o755)
	t.Setenv("SystemRoot", root)
	old := osx.IsAdmin
	osx.IsAdmin = func() bool { return false }
	t.Cleanup(func() { osx.IsAdmin = old })
	w := NewWindows(r)
	t.Cleanup(w.Close)
	return w
}

// 3.0.3 H1: a failure inside the PowerShell driver arrives as {"error":"..."} and must become a plain error.
func TestDriverErrorBecomesAnError(t *testing.T) {
	w := psWith(t, cannedRunner{out: `{"error":"Windows refused to change the firewall audit setting: Access is denied"}`, err: errors.New("exit status 1")})
	_, err := w.ps(context.Background(), "trace-start")
	if err == nil || !strings.Contains(err.Error(), "refused to change") {
		t.Fatalf("the driver's error was lost: %v", err)
	}
	// "needs full access" is its own kind of error: the page shows an Unlock card instead of a red message
	w = psWith(t, cannedRunner{out: `{"error":"Seeing who is connected needs full access (administrator rights)."}`, err: errors.New("exit status 1")})
	if _, _, err := w.Sessions(context.Background()); !errors.Is(err, model.ErrNeedsFullAccess) {
		t.Fatalf("limited mode must report ErrNeedsFullAccess, got %v", err)
	}
	if _, err := w.StartTrace(context.Background()); !errors.Is(err, model.ErrNeedsFullAccess) && err == nil {
		t.Fatalf("starting the test without rights must fail, got %v", err)
	}
}

// 3.0.3 H1: if the audit setting cannot be put back, the safety note must stay for the next start.
func TestFailedRestoreKeepsTheNote(t *testing.T) {
	d := t.TempDir()
	t.Setenv("HOME", d)
	t.Setenv("XDG_CONFIG_HOME", d)
	t.Setenv("APPDATA", d)
	w := psWith(t, cannedRunner{out: `{"error":"The firewall audit setting could not be put back to its previous value."}`, err: errors.New("exit status 1")})
	_ = os.WriteFile(w.pendingPath(), []byte(`{"original":2}`), 0o644)
	w.Recover(context.Background())
	if _, err := os.Stat(w.pendingPath()); err != nil {
		t.Fatal("the note was deleted although the restore failed")
	}
}

// 3.0.3 H1/H2 with real PowerShell and a fake auditpol that behaves like Windows (6-column /get /r, /backup with a
// "Setting Value" column). Needs pwsh + bash, so it runs on Linux/macOS CI only.
func fakeAuditEnv(t *testing.T, failSet bool, failAll bool) (pwsh, driver, lib string, env []string, state string) {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("uses a bash fake of auditpol")
	}
	pwsh, err := exec.LookPath("pwsh")
	if err != nil {
		t.Skip("pwsh is not installed")
	}
	if _, err := exec.LookPath("bash"); err != nil {
		t.Skip("bash is not installed")
	}
	dir := t.TempDir()
	state = filepath.Join(dir, "state")
	_ = os.WriteFile(state, []byte("0"), 0o644)
	script := `#!/bin/bash
S="` + state + `"
G='{0CCE9226-69AE-11D9-BED3-505054503030}'
v=$(cat "$S")
txt(){ case $1 in 0) echo "No Auditing";; 1) echo "Success";; 2) echo "Failure";; 3) echo "Success and Failure";; esac; }
` + map[bool]string{true: `echo "Error 0x00000522 occurred: A required privilege is not held by the client." >&2; exit 1`, false: ``}[failAll] + `
case "$1" in
 /get) echo "Machine Name,Policy Target,Subcategory,Subcategory GUID,Inclusion Setting,Exclusion Setting"; echo; echo "PC,System,Filtering Platform Connection,$G,$(txt $v),";;
 /backup) f="${2#/file:}"; { echo "Machine Name,Policy Target,Subcategory,Subcategory GUID,Inclusion Setting,Exclusion Setting,Setting Value"; echo ",System,Filtering Platform Connection,$G,$(txt $v),,$v"; } > "$f";;
 /set) ` + map[bool]string{true: `echo "Error 0x00000005 Access is denied" >&2; exit 1`, false: `n=0; [[ "$*" == *"/success:enable"* ]] && n=$((n+1)); [[ "$*" == *"/failure:enable"* ]] && n=$((n+2)); echo $n > "$S"`}[failSet] + `;;
esac
`
	_ = os.WriteFile(filepath.Join(dir, "auditpol"), []byte(script), 0o755)
	sys := filepath.Join(dir, "sys")
	_ = os.MkdirAll(filepath.Join(sys, "Temp"), 0o755)
	// the library as the driver loads it, with the administrator check switched off (this is not Windows)
	wrapper := filepath.Join(dir, "lib.ps1")
	abs, _ := filepath.Abs("winlib.ps1")
	_ = os.WriteFile(wrapper, []byte(". '"+abs+"'\nfunction Assert-Admin { }\n"), 0o644)
	drv, _ := filepath.Abs("windriver.ps1")
	env = append(os.Environ(), "PATH="+dir+string(os.PathListSeparator)+os.Getenv("PATH"), "SystemRoot="+sys)
	return pwsh, drv, wrapper, env, state
}

func runDriver(t *testing.T, pwsh, drv, lib string, env []string, action string, a1 string) (string, error) {
	t.Helper()
	args := []string{"-NoProfile", "-NonInteractive", "-File", drv, "-Lib", lib, "-Action", action}
	if a1 != "" {
		args = append(args, "-A1", a1)
	}
	c := exec.Command(pwsh, args...)
	c.Env = env
	out, err := c.Output()
	return strings.TrimSpace(string(out)), err
}

func TestAuditTraceStartStopWorksAndRestoresExactly(t *testing.T) {
	pwsh, drv, lib, env, state := fakeAuditEnv(t, false, false)
	_ = os.WriteFile(state, []byte("2"), 0o644) // the PC had "failure" auditing on before the test
	out, err := runDriver(t, pwsh, drv, lib, env, "trace-start", "")
	if err != nil || !strings.Contains(out, `"original":2`) {
		t.Fatalf("start: %v %s", err, out)
	}
	if b, _ := os.ReadFile(state); strings.TrimSpace(string(b)) != "3" {
		t.Fatalf("auditing was not switched on: %s", b)
	}
	out, err = runDriver(t, pwsh, drv, lib, env, "trace-stop", "2")
	if err != nil || !strings.Contains(out, `"ok":true`) {
		t.Fatalf("stop: %v %s", err, out)
	}
	if b, _ := os.ReadFile(state); strings.TrimSpace(string(b)) != "2" {
		t.Fatalf("the previous setting (2) was not put back exactly: %s", b)
	}
}

func TestAuditTraceRefusedIsReportedNotHidden(t *testing.T) {
	for _, tc := range []struct {
		name          string
		failSet, fail bool
		want          string
	}{
		{"nothing works (no rights)", false, true, "Could not read the current firewall audit setting"},
		{"cannot change (policy)", true, false, "refused to change"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			pwsh, drv, lib, env, _ := fakeAuditEnv(t, tc.failSet, tc.fail)
			out, err := runDriver(t, pwsh, drv, lib, env, "trace-start", "")
			if err == nil {
				t.Fatalf("BUG: start reported success although Windows refused: %s", out)
			}
			if !strings.Contains(out, `"error"`) || !strings.Contains(out, tc.want) {
				t.Fatalf("expected an error containing %q, got %s", tc.want, out)
			}
		})
	}
	pwsh, drv, lib, env, _ := fakeAuditEnv(t, true, false)
	out, err := runDriver(t, pwsh, drv, lib, env, "trace-stop", "0")
	if err == nil || strings.Contains(out, `"ok":true`) {
		t.Fatalf("BUG: stop reported success although the restore was refused: %s", out)
	}
}

func TestAuditStateIsReadFromTheNumericBackupColumn(t *testing.T) {
	pwsh, _, lib, env, state := fakeAuditEnv(t, false, false)
	for v, want := range map[string]string{"0": "False", "1": "False", "2": "True", "3": "True"} {
		_ = os.WriteFile(state, []byte(v), 0o644)
		c := exec.Command(pwsh, "-NoProfile", "-NonInteractive", "-Command", ". '"+lib+"'; Get-FirewallAuditEnabled")
		c.Env = env
		out, err := c.Output()
		if err != nil || strings.TrimSpace(string(out)) != want {
			t.Errorf("state %s: block logging reported %q (want %s), err %v", v, out, want, err)
		}
	}
}

// 3.0.3 M2 / M11, using the shape of a real PC: helper accounts of a program, a Microsoft account, a Guest account.
func realPCFacts() winFacts {
	wf := winFacts{IsAdmin: true,
		Networks: list[winNet]{{Name: "Wi-Fi", IPv4: "192.168.1.5", Prefix: 24, Gateway: "192.168.1.1", HasGateway: true, Category: "Public", Profile: "Home"}},
		Accounts: list[winAccount]{
			{Name: "Administrator", Enabled: false, PasswordRequired: true, SID: "S-1-5-21-1-2-3-500"},
			{Name: "CodexSandboxOffline", Enabled: true, PasswordRequired: true, SID: "S-1-5-21-1-2-3-1001", Source: "Local"},
			{Name: "CodexSandboxOnline", Enabled: true, PasswordRequired: true, SID: "S-1-5-21-1-2-3-1002", Source: "Local"},
			{Name: "Guest", Enabled: true, PasswordRequired: false, SID: "S-1-5-21-1-2-3-501"},
			{Name: "alex", Enabled: true, PasswordRequired: true, SID: "S-1-5-21-1-2-3-1003", Source: "MicrosoftAccount", Current: true},
		},
		Shares: list[winShare]{{Name: "Docs", Path: `C:\Docs`, Exists: true}},
	}
	wf.ServerRunning = model.Bool(true)
	wf.Listening = model.Bool(true)
	return wf
}

func TestPhoneCardOffersThePersonNotAProgramsHelperAccounts(t *testing.T) {
	f := mapWinFacts(realPCFacts(), "")
	card := core.BuildPhoneCard(f, core.Diagnose(f), "", "PC")
	if len(card.Accounts) != 1 || card.Accounts[0] != "alex" {
		t.Fatalf("the card must offer the person's own account only, got %v", card.Accounts)
	}
	if len(card.Notes) == 0 || !strings.Contains(card.Notes[0], "Microsoft account") {
		t.Fatalf("a Microsoft-account user must be told to use the Microsoft password, notes=%v", card.Notes)
	}
}

func TestPhoneCardDoesNotOfferAnAccountWithoutPassword(t *testing.T) {
	wf := realPCFacts()
	wf.Accounts = list[winAccount]{{Name: "mike", Enabled: true, PasswordRequired: false, SID: "S-1-5-21-1-2-3-1001", Current: true}}
	wf.Policy.LimitBlank = new(int)
	*wf.Policy.LimitBlank = 1
	f := mapWinFacts(wf, "")
	card := core.BuildPhoneCard(f, core.Diagnose(f), "", "PC")
	if len(card.Accounts) != 0 {
		t.Fatalf("BUG: offered %v although Windows refuses a blank password over the network", card.Accounts)
	}
	joined := strings.Join(card.Warnings, " ")
	if !strings.Contains(joined, "'mike' has no password") {
		t.Fatalf("the card must say why: %v", card.Warnings)
	}
}

// 3.0.3 L1: VPN / tunnel adapters are recognised by the PowerShell rule.
func TestVirtualAdapterRuleKnowsVpnAdapters(t *testing.T) {
	m := regexp.MustCompile(`\$c\.InterfaceDescription -match '([^']+)'`).FindStringSubmatch(string(winLibPS))
	if m == nil {
		t.Fatal("the virtual-adapter rule was not found in winlib.ps1")
	}
	rule := regexp.MustCompile("(?i)" + m[1])
	for _, d := range []string{"VMware Virtual Ethernet Adapter", "Tailscale Tunnel", "WireGuard Tunnel", "Wintun Userspace Tunnel", "ZeroTier Virtual Port",
		"Cisco AnyConnect Secure Mobility Client Virtual Miniport Adapter", "NordLynx Tunnel", "Bluetooth Device (Personal Area Network)"} {
		if !rule.MatchString(d) {
			t.Errorf("%q must count as a virtual adapter", d)
		}
	}
	for _, d := range []string{"Intel(R) Wi-Fi 6 AX201 160MHz", "Realtek PCIe GbE Family Controller", "Qualcomm Atheros QCA9377 Wireless Network Adapter"} {
		if rule.MatchString(d) {
			t.Errorf("%q is a real adapter and must not be hidden", d)
		}
	}
}

// 3.0.3 M3: who can open a share, said honestly.
func TestShareReachLabels(t *testing.T) {
	ntfs := func(sid string, mask int64) list[winACE] { return list[winACE]{{SID: sid, Type: "Allow", Mask: mask}} }
	const read, full int64 = 1179785, 2032127
	cases := []struct {
		name string
		ws   winShare
		want string
	}{
		{"everyone full", winShare{Name: "A", Path: `D:\A`, Exists: true, ShareAces: list[winACE]{{SID: "S-1-1-0", Name: "Everyone", Type: "Allow", Right: "Full"}}, NtfsAces: ntfs("S-1-1-0", full)}, "everyone"},
		{"everyone at share, Users on folder", winShare{Name: "B", Path: `D:\B`, Exists: true, ShareAces: list[winACE]{{SID: "S-1-1-0", Name: "Everyone", Type: "Allow", Right: "Read"}}, NtfsAces: ntfs("S-1-5-32-545", read)}, "accounts"},
		{"one named account", winShare{Name: "C", Path: `D:\C`, Exists: true, ShareAces: list[winACE]{{SID: "S-1-5-21-1-2-3-1001", Name: "mike", Type: "Allow", Right: "Change"}}, NtfsAces: ntfs("S-1-5-21-1-2-3-1001", full)}, "listed"},
		{"folder permissions unreadable", winShare{Name: "D", Path: `D:\D`, Exists: true, ShareAces: list[winACE]{{SID: "S-1-1-0", Name: "Everyone", Type: "Allow", Right: "Read"}}}, "unknown"},
	}
	for _, c := range cases {
		if got := buildWinShare(c.ws).Reach; got != c.want {
			t.Errorf("%s: reach = %q, want %q", c.name, got, c.want)
		}
	}
}
