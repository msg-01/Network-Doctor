package web

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"networkdoctor/internal/app"
	"networkdoctor/internal/osx"
)

// 3.0.3 M8 (Linux): the person closes the password prompt (pkexec exits 126). The button must work again at once.
func TestClosedPasswordPromptUnlocksTheButton(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("pkexec is Linux only")
	}
	dir := t.TempDir()
	_ = os.WriteFile(filepath.Join(dir, "pkexec"), []byte("#!/bin/sh\nsleep 0.3\nexit 126\n"), 0o755)
	t.Setenv("PATH", dir+":"+os.Getenv("PATH"))
	old := osx.IsAdmin
	osx.IsAdmin = func() bool { return false }
	t.Cleanup(func() { osx.IsAdmin = old })

	s := New(app.New(fake{}), "test")
	if err := s.elevate(); err != nil {
		t.Fatalf("first click failed: %v", err)
	}
	deadline := time.Now().Add(3 * time.Second)
	for s.elevating.Load() && time.Now().Before(deadline) {
		time.Sleep(50 * time.Millisecond)
	}
	if s.elevating.Load() {
		t.Fatal("BUG: the closed prompt still blocks a new attempt")
	}
	if err := s.elevate(); err != nil {
		t.Fatalf("the second click must work after the prompt was closed: %v", err)
	}
}

// 3.0.4: the page's font and logo are served from the program itself (the page may not load anything from the internet),
// and the content-security policy still allows them.
func TestFontsAndLogoAreServedLocally(t *testing.T) {
	_, base := start(t)
	for path, want := range map[string]string{"/fonts/atkinson-400.woff2": "wOF2", "/fonts/atkinson-700.woff2": "wOF2", "/logo.svg": "<svg", "/fonts/OFL.txt": "SIL OPEN FONT LICENSE"} {
		c, b := do(t, "GET", base+path, nil, "")
		if c != 200 || !strings.Contains(b, want) {
			t.Errorf("%s: status %d, expected to contain %q", path, c, want)
		}
	}
	// nothing on the page may point to another site
	_, page := do(t, "GET", base+"/", nil, "")
	for _, bad := range []string{"https://fonts.", "https://cdn", "http://cdn", "googleapis"} {
		if strings.Contains(page, bad) {
			t.Errorf("the page refers to an outside address (%q)", bad)
		}
	}
}

// 3.1.0: the phone card endpoint carries the "check on the phone" list.
func TestPhoneCardEndpointHasTheChecklist(t *testing.T) {
	s, base := start(t)
	c, b := do(t, "GET", base+"/api/phonecard", map[string]string{"X-Token": s.token}, "")
	if c != 200 || !strings.Contains(b, `"checklist":[{`) || !strings.Contains(b, "same Wi-Fi as the phone") {
		t.Fatalf("status %d, body %.300s", c, b)
	}
}
