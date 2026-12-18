package web

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	"smbdoctor/internal/app"
	"smbdoctor/internal/osx"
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
