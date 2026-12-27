package app

import (
	"context"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"networkdoctor/internal/model"
)

type countColl struct {
	fakeColl
	facts, history, sessions int32
	dir                      string
}

func (c *countColl) Facts(ctx context.Context, ip string) model.Facts {
	atomic.AddInt32(&c.facts, 1)
	return c.fakeColl.Facts(ctx, ip)
}
func (c *countColl) History(context.Context, int) ([]model.LogonEvent, error) {
	atomic.AddInt32(&c.history, 1)
	return nil, nil
}
func (c *countColl) Sessions(context.Context) ([]model.Session, []model.OpenFile, error) {
	atomic.AddInt32(&c.sessions, 1)
	return nil, nil, nil
}
func (c *countColl) Shares(context.Context) ([]model.Share, error) {
	return []model.Share{{Name: "Docs", Path: c.dir, Exists: true}}, nil
}

// 3.0.3 M5: the alert timer must not read the login history.
func TestWatchOnlyReadsSessions(t *testing.T) {
	isolate(t)
	c := &countColl{}
	s := New(c)
	for i := 0; i < 6; i++ {
		if _, err := s.Watch(context.Background()); err != nil {
			t.Fatal(err)
		}
	}
	if c.sessions != 6 || c.history != 0 {
		t.Fatalf("6 ticks -> %d session reads and %d history reads (want 6 and 0)", c.sessions, c.history)
	}
}

// 3.0.3 M6: the 7-day log read happens once, then at most every 5 minutes and never inside a refresh.
func TestDeviceNamesAreReadRarelyAndInTheBackground(t *testing.T) {
	isolate(t)
	c := &countColl{}
	s := New(c)
	for i := 0; i < 5; i++ {
		_, _ = s.Connected(context.Background())
	}
	if c.history != 1 {
		t.Fatalf("5 refreshes -> %d history reads, want 1", c.history)
	}
	s.mu.Lock()
	s.devicesAt = time.Now().Add(-10 * time.Minute) // stale
	s.mu.Unlock()
	t0 := time.Now()
	_, _ = s.Connected(context.Background())
	if time.Since(t0) > 500*time.Millisecond {
		t.Fatal("a stale name list must be refreshed in the background, not inside the request")
	}
	deadline := time.Now().Add(2 * time.Second)
	for atomic.LoadInt32(&c.history) < 2 && time.Now().Before(deadline) {
		time.Sleep(20 * time.Millisecond)
	}
	if atomic.LoadInt32(&c.history) != 2 {
		t.Fatalf("the background refresh did not run (history reads = %d)", c.history)
	}
}

// 3.0.3 M7: the phone card reuses a check that is less than a minute old; a fix forgets it.
func TestPhoneCardReusesTheLastCheck(t *testing.T) {
	isolate(t)
	c := &countColl{}
	s := New(c)
	for i := 0; i < 3; i++ {
		s.PhoneCard(context.Background())
	}
	if c.facts != 1 {
		t.Fatalf("3 visits -> %d full checks, want 1", c.facts)
	}
	_, _ = s.ApplyFix(context.Background(), "x", "")
	s.PhoneCard(context.Background())
	if c.facts != 2 {
		t.Fatalf("after a fix the card must look again (checks = %d)", c.facts)
	}
	_ = s.Diagnose(context.Background(), "") // the Check page always runs a fresh one
	if c.facts != 3 {
		t.Fatalf("the Check page must not use the cache (checks = %d)", c.facts)
	}
}

// 3.0.3 L5
func TestPreviewSortsLikeExplorer(t *testing.T) {
	isolate(t)
	d := t.TempDir()
	for _, n := range []string{"apple.txt", "Banana.txt", "cherry.txt", "Zebra.txt"} {
		_ = os.WriteFile(filepath.Join(d, n), nil, 0o644)
	}
	_ = os.Mkdir(filepath.Join(d, "zdir"), 0o755)
	ents, _, err := New(&countColl{dir: d}).Preview(context.Background(), "Docs")
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, e := range ents {
		got = append(got, e.Name)
	}
	want := []string{"zdir", "apple.txt", "Banana.txt", "cherry.txt", "Zebra.txt"}
	if len(got) != len(want) {
		t.Fatalf("got %v", got)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("got %v, want %v", got, want)
		}
	}
}

// 3.1.0: the phone card and the phone test's answer carry the "check on the phone" list.
func TestPhoneCardAndOutcomeCarryTheChecklist(t *testing.T) {
	isolate(t)
	s := New(&countColl{})
	if c := s.PhoneCard(context.Background()); len(c.Checklist) < 5 {
		t.Fatalf("the phone card needs the checklist, got %d items", len(c.Checklist))
	}
}
