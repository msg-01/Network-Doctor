package app

import (
	"context"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"networkdoctor/internal/model"
	"networkdoctor/internal/platform"
)

// Regression tests for the v3.0.1 audit (see docs/AUDIT-v3.0.0.md). They fail on v3.0.0.

type fakeTrace struct{ c *fakeColl }

func (t *fakeTrace) Snapshot() model.TraceResult { return model.TraceResult{Running: true} }
func (t *fakeTrace) Stop() model.TraceResult {
	atomic.AddInt32(&t.c.stops, 1)
	return model.TraceResult{}
}

type fakeColl struct {
	starts, stops int32
	nets          []model.Network
}

func (f *fakeColl) OS() string { return "fake" }
func (f *fakeColl) Facts(context.Context, string) model.Facts {
	return model.Facts{OS: "fake", Privileged: true, Networks: f.nets, SharesKnown: true, ServiceRunning: model.Bool(true)}
}
func (f *fakeColl) Sessions(context.Context) ([]model.Session, []model.OpenFile, error) {
	return nil, nil, nil
}
func (f *fakeColl) History(context.Context, int) ([]model.LogonEvent, error) { return nil, nil }
func (f *fakeColl) Shares(context.Context) ([]model.Share, error)            { return nil, nil }
func (f *fakeColl) Access(context.Context, string) ([]model.ShareAccess, string, error) {
	return nil, "", nil
}
func (f *fakeColl) Disconnect(context.Context, string) error                 { return nil }
func (f *fakeColl) PlanFix(string, string) (model.FixPlan, bool)             { return model.FixPlan{}, false }
func (f *fakeColl) ApplyFix(context.Context, string, string) (string, error) { return "", nil }
func (f *fakeColl) StartTrace(context.Context) (platform.Trace, error) {
	atomic.AddInt32(&f.starts, 1)
	time.Sleep(150 * time.Millisecond) // like a real PowerShell call
	return &fakeTrace{c: f}, nil
}
func (f *fakeColl) WizardPlan(string, string, string) model.FixPlan { return model.FixPlan{} }

func isolate(t *testing.T) {
	d := t.TempDir()
	t.Setenv("HOME", d)
	t.Setenv("XDG_CONFIG_HOME", d)
	t.Setenv("APPDATA", d)
}

func TestDoubleStartDoesNotLeakATest(t *testing.T) {
	isolate(t)
	c := &fakeColl{}
	s := New(c)
	var wg sync.WaitGroup
	for i := 0; i < 2; i++ { // a double click on "Start the test"
		wg.Add(1)
		go func() { defer wg.Done(); _, _ = s.StartTrace("") }()
	}
	wg.Wait()
	_, _ = s.StopTrace(context.Background())
	if c.starts != c.stops {
		t.Errorf("%d tests started but only %d stopped", c.starts, c.stops)
	}
}

func TestAutoStoppedTestStillGivesItsAnswer(t *testing.T) {
	isolate(t)
	s := New(&fakeColl{})
	_, _ = s.StartTrace("")
	s.mu.Lock()
	tr := s.trace
	s.mu.Unlock()
	s.autoStop(tr) // what the 10 minute timer does
	if _, err := s.StopTrace(context.Background()); err != nil {
		t.Errorf("the answer was lost: %v", err)
	}
}

func TestAddressChangeIsNotForgottenByTheNextCheck(t *testing.T) {
	isolate(t)
	net := func(ip string) []model.Network {
		return []model.Network{{Name: "eth0", IPv4: ip, Prefix: 24, Gateway: "192.168.1.1", Primary: true}}
	}
	c := &fakeColl{nets: net("192.168.1.5")}
	s := New(c)
	_ = s.Diagnose(context.Background(), "") // baseline
	c.nets = net("192.168.1.14")             // the PC got a new address
	r1 := s.Diagnose(context.Background(), "")
	r2 := s.Diagnose(context.Background(), "") // "Check again", or the phone test
	if len(r1.Facts.NetChanges) == 0 {
		t.Fatal("the first check must see the change")
	}
	if len(r2.Facts.NetChanges) == 0 {
		t.Error("the warning vanished although the phone still has the old address")
	}
}
