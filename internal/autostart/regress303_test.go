package autostart

import (
	"os"
	"runtime"
	"testing"
)

// 3.0.3 M9: the sign-in copy follows the program that is running now.
func TestRefreshReplacesAnOldSignInCopy(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("uses the Linux autostart folder")
	}
	d := t.TempDir()
	t.Setenv("HOME", d)
	t.Setenv("XDG_CONFIG_HOME", d)
	t.Setenv("APPDATA", d)
	if ok, err := Refresh(); ok || err != nil {
		t.Fatalf("with sign-in start off nothing may happen: %v %v", ok, err)
	}
	if err := Enable(); err != nil {
		t.Fatal(err)
	}
	defer Disable()
	dest, _, _, _ := paths()
	// an old version is stored
	if err := os.WriteFile(dest, []byte("old version"), 0o755); err != nil {
		t.Fatal(err)
	}
	ok, err := Refresh()
	if err != nil || !ok {
		t.Fatalf("the old copy must be replaced: %v %v", ok, err)
	}
	mine, _ := os.Executable()
	a, _ := os.ReadFile(mine)
	b, _ := os.ReadFile(dest)
	if string(a) != string(b) {
		t.Fatal("the stored copy is not the running program")
	}
	if ok, _ := Refresh(); ok {
		t.Fatal("identical copies must not be rewritten")
	}
}
