package platform

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"networkdoctor/internal/osx"
)

// Regression tests for the v3.0.1 audit (see docs/AUDIT-v3.0.0.md). They fail on v3.0.0.

func TestTcpdumpCountsConnectionsWithECNFlags(t *testing.T) {
	a := newTraceAgg("t")
	// iPhones and Macs add the ECN bits to their SYN, tcpdump prints Flags [SEW] / [S.E]
	a.feedTcpdumpLine("12:00:01.000000 IP 192.168.1.20.51000 > 192.168.1.14.445: Flags [SEW], seq 1, win 65535, length 0")
	a.feedTcpdumpLine("12:00:01.000100 IP 192.168.1.14.445 > 192.168.1.20.51000: Flags [S.E], seq 9, ack 2, win 65535, length 0")
	a.feedTcpdumpLine("12:00:02.000000 IP 192.168.1.21.51000 > 192.168.1.14.445: Flags [S], seq 1, win 65535, length 0")
	r := a.Snapshot()
	if len(r.Sources) != 2 {
		t.Fatalf("want 2 sources (.20 and .21), got %+v", r.Sources)
	}
	for _, s := range r.Sources {
		if s.IP == "192.168.1.20" && (s.Attempts != 1 || s.Answered != 1) {
			t.Errorf("ECN connection miscounted: %+v", s)
		}
	}
}

func TestCaptureIgnoresThisMachinesOwnRequests(t *testing.T) {
	a := newTraceAgg("t")
	a.own["192.168.1.14"] = true
	a.feedPacket(packet{src: "192.168.1.14", dst: "192.168.1.50", srcPort: 50000, dstPort: 445, flags: 0x02})
	if r := a.Snapshot(); len(r.Sources) != 0 {
		t.Errorf("our own outgoing request is shown as a device: %+v", r.Sources)
	}
}

type errRunner struct{}

func (errRunner) Run(context.Context, string, ...string) ([]byte, error) {
	return nil, errors.New("powershell.exe: blocked by policy")
}
func (errRunner) Has(string) bool { return true }

func TestFailedPowerShellKeepsTheRealPrivilege(t *testing.T) {
	old := osx.IsAdmin
	osx.IsAdmin = func() bool { return true }
	defer func() { osx.IsAdmin = old }()
	f := NewWindows(errRunner{}).Facts(context.Background(), "")
	if !f.Privileged || len(f.Errors) == 0 {
		t.Errorf("an administrator must stay one when PowerShell fails: privileged=%v errors=%v", f.Privileged, f.Errors)
	}
}

func TestWizardCommandsSurviveApostrophesAndSpaces(t *testing.T) {
	win := strings.Join((&Windows{}).WizardPlan("Docs", `C:\Users\Mike's Files`, "ph'one").Commands, "\n")
	for _, want := range []string{`'C:\Users\Mike''s Files'`, `'ph''one'`} {
		if !strings.Contains(win, want) {
			t.Errorf("windows plan lacks %s:\n%s", want, win)
		}
	}
	if strings.Contains(win, "'Wi-Fi'") {
		t.Error("windows plan still hard-codes the network name Wi-Fi")
	}
	lin := strings.Join((&Linux{}).WizardPlan("My Docs", "/srv/My Docs", "phone").Commands, "\n")
	if !strings.Contains(lin, "'/srv/My Docs'") {
		t.Errorf("linux plan does not quote the folder:\n%s", lin)
	}
	if !strings.Contains(lin, "smbpasswd -a phone") {
		t.Errorf("a plain user name should stay unquoted:\n%s", lin)
	}
	if odd := strings.Join((&Linux{}).WizardPlan("Docs", "/srv/Mike's", "phone").Commands, "\n"); !strings.Contains(odd, `'/srv/Mike'\''s'`) {
		t.Errorf("an apostrophe must be escaped:\n%s", odd)
	}
}

type recRunner struct {
	calls  [][]string
	dirWas []string
}

func (r *recRunner) Run(_ context.Context, name string, args ...string) ([]byte, error) {
	r.calls = append(r.calls, append([]string{name}, args...))
	if name == "icacls" {
		es, _ := os.ReadDir(args[0])
		for _, e := range es {
			r.dirWas = append(r.dirWas, e.Name())
		}
	}
	return []byte("{}"), nil
}
func (r *recRunner) Has(string) bool { return true }

func TestHelperScriptsAreLockedBeforeTheyAreWritten(t *testing.T) {
	root := t.TempDir()
	_ = os.MkdirAll(filepath.Join(root, "Temp"), 0o755)
	t.Setenv("SystemRoot", root)
	old := osx.IsAdmin
	osx.IsAdmin = func() bool { return true }
	defer func() { osx.IsAdmin = old }()
	r := &recRunner{}
	w := NewWindows(r)
	if _, err := w.ps(context.Background(), "facts"); err != nil {
		t.Fatal(err)
	}
	ic := strings.Join(r.calls[0], " ")
	if r.calls[0][0] != "icacls" || !strings.Contains(ic, "S-1-5-32-544") || !strings.Contains(ic, "/inheritance:r") {
		t.Fatalf("the folder is not locked to SYSTEM and Administrators first: %v", r.calls[0])
	}
	if len(r.dirWas) != 0 {
		t.Fatalf("scripts were written before the folder was locked: %v", r.dirWas)
	}
	if !strings.HasPrefix(w.dir, filepath.Join(root, "Temp")) || !strings.HasPrefix(filepath.Base(w.dir), "networkdoctor-ps-") {
		t.Fatalf("unexpected script folder %s", w.dir)
	}
	if _, err := os.Stat(filepath.Join(w.dir, "windriver.ps1")); err != nil {
		t.Fatal(err)
	}
	w.Close()
	if _, err := os.Stat(w.dir); err == nil {
		t.Error("the scripts were not removed on Close")
	}
}

func TestRecoverPutsAuditingBackWhenTheProgramStarts(t *testing.T) {
	d := t.TempDir()
	t.Setenv("HOME", d)
	t.Setenv("XDG_CONFIG_HOME", d)
	t.Setenv("APPDATA", d)
	old := osx.IsAdmin
	osx.IsAdmin = func() bool { return false } // the helper scripts then go to a plain temp folder
	defer func() { osx.IsAdmin = old }()

	// a test was cut short: the note says auditing was 2 (failures only) before it
	r := &recRunner{}
	w := NewWindows(r)
	_ = os.WriteFile(w.pendingPath(), []byte(`{"original":2}`), 0o644)
	w.Recover(context.Background())
	restored := false
	for _, c := range r.calls {
		j := strings.Join(c, " ")
		if strings.Contains(j, "trace-stop") && c[len(c)-1] == "2" {
			restored = true
		}
	}
	if !restored {
		t.Errorf("auditing was not put back to its previous setting: %v", r.calls)
	}
	if _, err := os.Stat(w.pendingPath()); err == nil {
		t.Error("the note must be removed once auditing is restored")
	}
	w.Close()

	// PowerShell cannot run right now (for example not an administrator): keep the note for the next start
	w2 := NewWindows(errRunner{})
	_ = os.WriteFile(w2.pendingPath(), []byte(`{"original":2}`), 0o644)
	w2.Recover(context.Background())
	if _, err := os.Stat(w2.pendingPath()); err != nil {
		t.Error("the note was removed although nothing was restored")
	}
}
