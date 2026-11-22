// Package app orchestrates collectors and core rules into the operations the UI offers.
package app

import (
	"context"
	"fmt"
	"os"
	"sort"
	"sync"
	"time"

	"smbdoctor/internal/core"
	"smbdoctor/internal/model"
	"smbdoctor/internal/platform"
)

type Service struct {
	C platform.Collector

	heavy sync.Mutex // one diagnosis / test-stop at a time

	mu          sync.Mutex
	trace       platform.Trace
	traceClient string
	traceTimer  *time.Timer
	devices     map[string]string
	devicesAt   time.Time
	guestOn     bool
}

// orEmpty makes sure JSON gets [] instead of null for empty lists.
func orEmpty[T any](s []T) []T {
	if s == nil {
		return []T{}
	}
	return s
}

func New(c platform.Collector) *Service { return &Service{C: c, devices: map[string]string{}} }

type DiagnoseResult struct {
	Facts    model.Facts     `json:"facts"`
	Findings []model.Finding `json:"findings"`
	Root     model.RootCause `json:"root"`
}

func (s *Service) Diagnose(ctx context.Context, clientIP string) DiagnoseResult {
	s.heavy.Lock()
	defer s.heavy.Unlock()
	f := s.C.Facts(ctx, clientIP)
	var prim []model.Network
	for _, n := range f.Networks {
		if n.Primary {
			prim = append(prim, n)
		}
	}
	f.NetChanges = core.CompareNetworks(platform.LoadLastNetworks(), prim)
	platform.SaveNetworks(f.Networks)
	s.mu.Lock()
	s.guestOn = f.GuestEnabled
	s.mu.Unlock()
	for i := range f.Shares {
		f.Shares[i].Risks = core.Risks(f.Shares[i], f.GuestEnabled)
	}
	fs := core.Diagnose(f)
	return DiagnoseResult{Facts: f, Findings: fs, Root: core.RootCause(fs)}
}

func (s *Service) Shares(ctx context.Context) ([]model.Share, error) {
	sh, err := s.C.Shares(ctx)
	s.mu.Lock()
	g := s.guestOn
	s.mu.Unlock()
	for i := range sh {
		sh[i].Risks = orEmpty(core.Risks(sh[i], g))
		sh[i].Perms = orEmpty(sh[i].Perms)
	}
	return orEmpty(sh), err
}

// deviceNames maps client IP -> device name, learned from the login history (cached for a minute).
func (s *Service) deviceNames(ctx context.Context) map[string]string {
	s.mu.Lock()
	if time.Since(s.devicesAt) < time.Minute {
		d := s.devices
		s.mu.Unlock()
		return d
	}
	s.mu.Unlock()
	d := map[string]string{}
	if ev, err := s.C.History(ctx, 7); err == nil {
		for _, e := range ev {
			if e.Result == "Success" && e.Device != "" && d[e.From] == "" {
				d[e.From] = e.Device
			}
		}
	}
	s.mu.Lock()
	s.devices, s.devicesAt = d, time.Now()
	s.mu.Unlock()
	return d
}

type Connected struct {
	Sessions []model.Session  `json:"sessions"`
	Files    []model.OpenFile `json:"files"`
}

func (s *Service) Connected(ctx context.Context) (Connected, error) {
	ss, files, err := s.C.Sessions(ctx)
	if err != nil {
		return Connected{}, err
	}
	names := s.deviceNames(ctx)
	for i := range ss {
		if ss[i].Device == "" {
			ss[i].Device = names[ss[i].Client]
		}
	}
	return Connected{Sessions: orEmpty(ss), Files: orEmpty(files)}, nil
}

type AccessResult struct {
	Rows []model.ShareAccess `json:"rows"`
	Note string              `json:"note"`
}

func (s *Service) Access(ctx context.Context, user string) (AccessResult, error) {
	rows, note, err := s.C.Access(ctx, user)
	return AccessResult{Rows: orEmpty(rows), Note: note}, err
}

func (s *Service) History(ctx context.Context, days int) ([]model.LogonEvent, error) {
	if days < 1 {
		days = 1
	}
	if days > 30 {
		days = 30
	}
	ev, err := s.C.History(ctx, days)
	return orEmpty(ev), err
}

func (s *Service) Disconnect(ctx context.Context, id string) error { return s.C.Disconnect(ctx, id) }

func (s *Service) PlanFix(id, arg string) (model.FixPlan, bool) { return s.C.PlanFix(id, arg) }

func (s *Service) ApplyFix(ctx context.Context, id, arg string) (string, error) {
	return s.C.ApplyFix(ctx, id, arg)
}

func (s *Service) Wizard(name, path, user string) model.FixPlan {
	return s.C.WizardPlan(name, path, user)
}

type Entry struct {
	Name string `json:"name"`
	Dir  bool   `json:"dir"`
}

// Preview lists the top level of a shared folder - what a person with access would see.
// Only folders that are actually shared can be listed.
func (s *Service) Preview(ctx context.Context, share string) ([]Entry, string, error) {
	shares, err := s.C.Shares(ctx)
	if err != nil {
		return nil, "", err
	}
	for _, sh := range shares {
		if sh.Name != share {
			continue
		}
		ents, err := os.ReadDir(sh.Path)
		if err != nil {
			return nil, sh.Path, err
		}
		var out []Entry
		for i, e := range ents {
			if i >= 300 {
				break
			}
			out = append(out, Entry{Name: e.Name(), Dir: e.IsDir()})
		}
		sort.Slice(out, func(i, j int) bool {
			if out[i].Dir != out[j].Dir {
				return out[i].Dir
			}
			return out[i].Name < out[j].Name
		})
		return out, sh.Path, nil
	}
	return nil, "", fmt.Errorf("'%s' is not a shared folder", share)
}

// ---------- guided test ----------

func (s *Service) StartTrace(clientIP string) (model.TraceResult, error) {
	s.mu.Lock()
	old := s.trace
	s.trace = nil
	if s.traceTimer != nil {
		s.traceTimer.Stop()
	}
	s.mu.Unlock()
	if old != nil {
		old.Stop()
	}
	t, err := s.C.StartTrace(context.Background())
	if err != nil {
		return model.TraceResult{}, err
	}
	s.mu.Lock()
	s.trace, s.traceClient = t, clientIP
	s.traceTimer = time.AfterFunc(10*time.Minute, func() { s.autoStop(t) })
	s.mu.Unlock()
	return t.Snapshot(), nil
}

func (s *Service) autoStop(t platform.Trace) {
	s.mu.Lock()
	cur := s.trace
	if cur == t {
		s.trace = nil
	}
	s.mu.Unlock()
	if cur == t {
		t.Stop()
	}
}

func (s *Service) TraceStatus() (model.TraceResult, bool) {
	s.mu.Lock()
	t := s.trace
	s.mu.Unlock()
	if t == nil {
		return model.TraceResult{}, false
	}
	return t.Snapshot(), true
}

type TraceOutcome struct {
	Result  model.TraceResult `json:"result"`
	Verdict model.Verdict     `json:"verdict"`
	Diagnos DiagnoseResult    `json:"diagnosis"`
}

func (s *Service) StopTrace(ctx context.Context) (TraceOutcome, error) {
	s.mu.Lock()
	t, client := s.trace, s.traceClient
	s.trace = nil
	if s.traceTimer != nil {
		s.traceTimer.Stop()
	}
	s.mu.Unlock()
	if t == nil {
		return TraceOutcome{}, fmt.Errorf("no test is running")
	}
	res := t.Stop()
	d := s.Diagnose(ctx, client)
	return TraceOutcome{Result: res, Verdict: core.TraceVerdict(res, client, &d.Facts), Diagnos: d}, nil
}

// Shutdown makes sure a running test is stopped (so OS settings it changed are restored).
func (s *Service) Shutdown() {
	s.mu.Lock()
	t := s.trace
	s.trace = nil
	s.mu.Unlock()
	if t != nil {
		t.Stop()
	}
}

// ---------- watch ----------

type WatchState struct {
	Sessions []model.Session    `json:"sessions"`
	Refused  []model.LogonEvent `json:"refused"` // refused logins in the last 15 minutes
}

func (s *Service) Watch(ctx context.Context) (WatchState, error) {
	ss, _, err := s.C.Sessions(ctx)
	if err != nil {
		return WatchState{}, err
	}
	w := WatchState{Sessions: orEmpty(ss), Refused: []model.LogonEvent{}}
	if ev, err := s.C.History(ctx, 1); err == nil {
		cut := time.Now().Add(-15 * time.Minute)
		for _, e := range ev {
			if e.Result == "FAILED" && e.Time.After(cut) {
				w.Refused = append(w.Refused, e)
			}
		}
	}
	return w, nil
}
