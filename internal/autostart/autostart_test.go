package autostart

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestGeneratedEntries(t *testing.T) {
	a := schtasksCreate(`C:\ProgramData\NetworkDoctor\networkdoctor.exe`)
	joined := strings.Join(a, " ")
	if !strings.Contains(joined, "ONLOGON") || !strings.Contains(joined, "HIGHEST") || !strings.Contains(a[len(a)-1], `" -elevated -autostart`) {
		t.Fatalf("%v", a)
	}
	if p := plist("/x/networkdoctor"); !strings.Contains(p, "<key>RunAtLoad</key><true/>") || !strings.Contains(p, "<string>/x/networkdoctor</string>") {
		t.Fatal(p)
	}
	if d := desktopEntry("/home/a b/networkdoctor"); !strings.Contains(d, `Exec="/home/a b/networkdoctor" -autostart`) {
		t.Fatal(d)
	}
}

// Real install/uninstall on Linux, into a throw-away home folder.
func TestLinuxInstallAndRemove(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("linux only")
	}
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("SUDO_USER", "")
	if Enabled() {
		t.Fatal("must start disabled")
	}
	if err := Enable(); err != nil {
		t.Fatal(err)
	}
	if !Enabled() {
		t.Fatal("should be enabled")
	}
	entry := filepath.Join(home, ".config", "autostart", "networkdoctor.desktop")
	b, err := os.ReadFile(entry)
	if err != nil || !strings.Contains(string(b), filepath.Join(home, ".local", "share", "NetworkDoctor", "networkdoctor")) {
		t.Fatalf("%v %s", err, b)
	}
	if fi, err := os.Stat(filepath.Join(home, ".local", "share", "NetworkDoctor", "networkdoctor")); err != nil || fi.Mode()&0o100 == 0 {
		t.Fatal("copied program must be executable")
	}
	if err := Disable(); err != nil || Enabled() {
		t.Fatalf("disable: %v enabled=%v", err, Enabled())
	}
	if err := Disable(); err != nil {
		t.Fatalf("disabling twice must be harmless: %v", err)
	}
}
