package autostart

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// 3.2.0: "open at sign-in" switched on under the old name keeps working under the new one.
func TestSignInEntrySurvivesTheRename(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("uses the Linux autostart folder")
	}
	d := t.TempDir()
	t.Setenv("HOME", d)
	t.Setenv("XDG_CONFIG_HOME", d)
	copies, entry := oldPaths()
	for p, body := range map[string]string{copies[0]: "old program", entry: "[Desktop Entry]\nExec=\"" + copies[0] + "\" -autostart\n"} {
		_ = os.MkdirAll(filepath.Dir(p), 0o755)
		_ = os.WriteFile(p, []byte(body), 0o755)
	}
	if !Enabled() {
		t.Fatal("an entry under the old name counts as switched on")
	}
	ok, err := Migrate()
	if err != nil || !ok {
		t.Fatalf("migrate: %v %v", ok, err)
	}
	dest, newEntry, _, _ := paths()
	b, err := os.ReadFile(newEntry)
	if err != nil || !strings.Contains(string(b), dest) || !strings.Contains(string(b), "Network Doctor") {
		t.Fatalf("new entry: %v %s", err, b)
	}
	for _, p := range []string{entry, copies[0]} {
		if _, err := os.Stat(p); !os.IsNotExist(err) {
			t.Errorf("%s should have been removed", p)
		}
	}
	if ok, _ := Migrate(); ok {
		t.Fatal("there is nothing left to move")
	}
	if err := Disable(); err != nil || Enabled() {
		t.Fatalf("switching it off must work: %v", err)
	}
}
