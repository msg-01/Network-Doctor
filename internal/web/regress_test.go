package web

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"networkdoctor/internal/osx"
)

// Regression tests for the v3.0.1 audit (see docs/AUDIT-v3.0.0.md). They fail on v3.0.0.

func isolate(t *testing.T) {
	d := t.TempDir()
	t.Setenv("HOME", d)
	t.Setenv("XDG_CONFIG_HOME", d)
	t.Setenv("APPDATA", d)
}

func TestAskingToQuitTwiceDoesNotCrash(t *testing.T) {
	s, base := start(t)
	h := map[string]string{"X-Token": s.token, "Content-Type": "application/json"}
	do(t, "POST", base+"/api/quit", h, "{}")
	time.Sleep(20 * time.Millisecond)
	do(t, "POST", base+"/api/quit", h, "{}") // a second tab, a double click, Unlock + Quit
	time.Sleep(500 * time.Millisecond)       // v3.0.0 died here with "close of closed channel"
}

func TestPreferencesAreKeptOnTheComputer(t *testing.T) {
	isolate(t)
	s, base := start(t)
	h := map[string]string{"X-Token": s.token, "Content-Type": "application/json"}
	if code, _ := do(t, "POST", base+"/api/prefs", h, `{"watch":true,"devices":{"aa":{"name":"Mom phone","mine":true}}}`); code != 200 {
		t.Fatalf("save failed: %d", code)
	}
	// a new run on another port reads the same file
	s2, base2 := start(t)
	h2 := map[string]string{"X-Token": s2.token}
	code, body := do(t, "GET", base2+"/api/prefs", h2, "")
	if code != 200 || !strings.Contains(body, "Mom phone") || !strings.Contains(body, `"watch":true`) {
		t.Errorf("preferences not kept: %d %s", code, body)
	}
	if code, _ := do(t, "GET", base2+"/api/prefs", nil, ""); code != 403 {
		t.Errorf("preferences must need the token, got %d", code)
	}
}

func TestSettingsWithoutAnAnswerDoNotSwitchAutostartOff(t *testing.T) {
	isolate(t)
	s, base := start(t)
	h := map[string]string{"X-Token": s.token, "Content-Type": "application/json"}
	if code, _ := do(t, "POST", base+"/api/settings", h, `{}`); code != 400 && code != 500 {
		t.Errorf("an empty settings call must be refused, got %d", code)
	}
}

func TestUnlockUsesAPrivateFolderAndOnlyOnePrompt(t *testing.T) {
	s, base := start(t)
	oa, oe, oo := osx.IsAdmin, osx.Elevate, osx.OpenBrowser
	t.Cleanup(func() { osx.IsAdmin, osx.Elevate, osx.OpenBrowser = oa, oe, oo })
	osx.IsAdmin = func() bool { return false }
	osx.OpenBrowser = func(string) {}
	type seen struct {
		perm    os.FileMode
		existed bool
	}
	got := make(chan seen, 1)
	release := make(chan struct{})
	osx.Elevate = func(exe string, args ...string) error { // the system's permission prompt: open until answered
		for i, a := range args {
			if a == "-handoff" {
				h := args[i+1]
				fi, _ := os.Stat(filepath.Dir(h))
				_, ferr := os.Stat(h)
				got <- seen{fi.Mode().Perm(), ferr == nil}
				<-release
				_ = os.WriteFile(h, []byte("http://127.0.0.1:55555/?t=abc"), 0o644)
			}
		}
		return nil
	}
	tok := map[string]string{"X-Token": s.token}
	first := make(chan int, 1)
	go func() { c, _ := do(t, "POST", base+"/api/elevate", tok, "{}"); first <- c }()
	var g seen
	select {
	case g = <-got:
	case <-time.After(5 * time.Second):
		t.Fatal("the permission prompt was never started")
	}
	if g.existed {
		t.Error("the handoff file must not exist yet: the elevated copy creates it (root may not open a user's file in /tmp)")
	}
	if runtime.GOOS != "windows" && g.perm != 0o700 {
		t.Errorf("the handoff folder must be private, got %v", g.perm)
	}
	if c, b := do(t, "POST", base+"/api/elevate", tok, "{}"); c != 500 || !strings.Contains(b, "already open") {
		t.Errorf("a second click while the prompt is open must be refused: %d %s", c, b)
	}
	close(release)
	if c := <-first; c != 200 {
		t.Errorf("first request: %d", c)
	}
	select {
	case <-s.Quit:
	case <-time.After(5 * time.Second):
		t.Error("the old copy should close itself once the new one is ready")
	}
}

func TestPhoneCardTellsWhatToTypeOnThePhone(t *testing.T) {
	isolate(t)
	s, base := start(t)
	code, body := do(t, "GET", base+"/api/phonecard", map[string]string{"X-Token": s.token}, "")
	if code != 200 {
		t.Fatalf("phonecard: %d %s", code, body)
	}
	for _, want := range []string{`"type":"SMB (v2/v3)"`, `"port":445`, `"addresses":[`, `"accounts":[`, `"shares":[`, `"warnings":[`, `"displayName":`} {
		if !strings.Contains(body, want) {
			t.Errorf("missing %s in %s", want, body)
		}
	}
	if code, _ := do(t, "GET", base+"/api/phonecard", nil, ""); code != 403 {
		t.Errorf("the phone card must need the token, got %d", code)
	}
}
