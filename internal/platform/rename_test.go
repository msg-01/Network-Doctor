package platform

import (
	"os"
	"path/filepath"
	"testing"
)

// 3.2.0: the settings folder of the old name is moved once, with everything in it.
func TestSettingsSurviveTheRename(t *testing.T) {
	base := t.TempDir()
	old := filepath.Join(base, "SMBDoctor")
	_ = os.MkdirAll(old, 0o755)
	_ = os.WriteFile(filepath.Join(old, "prefs.json"), []byte(`{"devices":{"aa":"Mom's phone"}}`), 0o644)
	_ = os.WriteFile(filepath.Join(old, "trace-pending.json"), []byte(`{"original":2}`), 0o644)
	d := moveOldStateDir(base)
	if filepath.Base(d) != "NetworkDoctor" {
		t.Fatalf("folder = %s", d)
	}
	for _, f := range []string{"prefs.json", "trace-pending.json"} {
		if _, err := os.Stat(filepath.Join(d, f)); err != nil {
			t.Errorf("%s was lost in the rename", f)
		}
	}
	if _, err := os.Stat(old); !os.IsNotExist(err) {
		t.Error("the old folder should be gone")
	}
	// a second start changes nothing, and a new folder is never overwritten by an old one
	_ = os.MkdirAll(old, 0o755)
	_ = os.WriteFile(filepath.Join(old, "prefs.json"), []byte("{}"), 0o644)
	if moveOldStateDir(base) != d {
		t.Fatal("must keep using the new folder")
	}
	if b, _ := os.ReadFile(filepath.Join(d, "prefs.json")); string(b) == "{}" {
		t.Fatal("new settings were overwritten by old ones")
	}
}
