// Package app orchestrates collectors and core rules into the operations the UI offers.
package app

import (
	"context"
	"fmt"
	"net"
	"os"
	"sort"
	"strings"
	"sync"
	"time"

	"networkdoctor/internal/core"
	"networkdoctor/internal/model"
	"networkdoctor/internal/platform"
)

type Service struct {
	C platform.Collector

	heavy sync.Mutex // one diagnosis / test-stop at a time

	traceOp sync.Mutex // one test start / stop at a time (a double click must not start two tests)

	mu          sync.Mutex
	trace       platform.Trace
	traceClient string
	traceTimer  *time.Timer
	stopped     *model.TraceResult // what a test saw when the 10 minute timer ended it, until the person asks for the answer
	devices     map[string]string
	devicesAt   time.Time
	devicesBusy bool            // a background refresh of the device names is running
	diag        *DiagnoseResult // the last full check (no client address), reused for a minute by the phone card
	diagAt      time.Time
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
	if len(f.NetChanges) > 0 && platform.ChangeAge() > 7*24*time.Hour {
		f.NetChanges = nil // reported for a week: the new address is the normal one now
	}
	onlyMoved := len(f.NetChanges) > 0
	for _, c := range f.NetChanges {
		if c.Kind != "NetworkJoined" {
			onlyMoved = false
		}
	}
	// while an address change is being reported keep the old address as the baseline, or the next check would hide it;
	// a computer that was only moved to another network is shown once and then that network is the new normal
	if len(f.NetChanges) == 0 || onlyMoved {
		platform.SaveNetworks(f.Networks)
	}
	s.mu.Lock()
	s.guestOn = f.GuestEnabled
	s.mu.Unlock()
	for i := range f.Shares {
		f.Shares[i].Risks = core.Risks(f.Shares[i], f.GuestEnabled)
	}
	fs := core.Diagnose(f)
	res := DiagnoseResult{Facts: f, Findings: fs, Root: core.RootCause(fs)}
	if clientIP == "" {
		s.mu.Lock()
		s.diag, s.diagAt = &res, time.Now()
		s.mu.Unlock()
	}
	return res
}

// diagnoseCached is for screens that only need the recent state (the phone card): a full check on Windows takes
// 10-20 seconds, so a result younger than a minute is reused. The Check page always runs a fresh one.
func (s *Service) diagnoseCached(ctx context.Context) DiagnoseResult {
	s.mu.Lock()
	if s.diag != nil && time.Since(s.diagAt) < time.Minute {
		d := *s.diag
		s.mu.Unlock()
		return d
	}
	s.mu.Unlock()
	return s.Diagnose(ctx, "")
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
// deviceNames maps a client address to the computer name seen in the login log. Reading 7 days of the log is slow
// on Windows (7 seconds on a real PC), so the answer is kept for 5 minutes and refreshed in the background; it is
// refreshed sooner (at most every 30 seconds) only when a connected client has no name yet.
func (s *Service) deviceNames(ctx context.Context, clients []string) map[string]string {
	s.mu.Lock()
	cur, at := s.devices, s.devicesAt
	first := at.IsZero()
	age := time.Since(at)
	unknown := false
	for _, c := range clients {
		if cur[c] == "" {
			unknown = true
		}
	}
	stale := age >= 5*time.Minute || (unknown && age >= 30*time.Second)
	if !first && (!stale || s.devicesBusy) {
		s.mu.Unlock()
		return cur
	}
	s.devicesBusy = true
	s.mu.Unlock()
	load := func(ctx context.Context) {
		d := map[string]string{}
		if ev, err := s.C.History(ctx, 7); err == nil {
			for _, e := range ev {
				if e.Result == "Success" && e.Device != "" && d[e.From] == "" {
					d[e.From] = e.Device
				}
			}
		}
		s.mu.Lock()
		s.devices, s.devicesAt, s.devicesBusy = d, time.Now(), false
		s.mu.Unlock()
	}
	if first { // nothing to show yet: wait once
		load(ctx)
		s.mu.Lock()
		d := s.devices
		s.mu.Unlock()
		return d
	}
	go load(context.Background())
	return cur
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
	clients := make([]string, 0, len(ss))
	for _, x := range ss {
		clients = append(clients, x.Client)
	}
	names := s.deviceNames(ctx, clients)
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
	msg, err := s.C.ApplyFix(ctx, id, arg)
	s.mu.Lock()
	s.diag = nil // the computer changed: the next phone card must look again
	s.mu.Unlock()
	return msg, err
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
		out := make([]Entry, 0, len(ents))
		for _, e := range ents {
			out = append(out, Entry{Name: e.Name(), Dir: e.IsDir()})
		}
		sort.Slice(out, func(i, j int) bool {
			if out[i].Dir != out[j].Dir {
				return out[i].Dir
			}
			li, lj := strings.ToLower(out[i].Name), strings.ToLower(out[j].Name)
			if li != lj {
				return li < lj // like Explorer: capital letters do not sort first
			}
			return out[i].Name < out[j].Name
		})
		if len(out) > 300 { // folders come first, so the cut removes files, never folders - and it says so
			more := len(out) - 300
			out = append(out[:300], Entry{Name: fmt.Sprintf("... and %d more not shown", more)})
		}
		return out, sh.Path, nil
	}
	return nil, "", fmt.Errorf("'%s' is not a shared folder", share)
}

// ---------- guided test ----------

func (s *Service) StartTrace(clientIP string) (model.TraceResult, error) {
	s.traceOp.Lock()
	defer s.traceOp.Unlock()
	s.mu.Lock()
	old := s.trace
	s.trace, s.stopped = nil, nil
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
		res := t.Stop()
		s.mu.Lock()
		s.stopped = &res
		s.mu.Unlock()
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
	// Checklist is what to check on the phone itself; the points the facts and the verdict suggest are marked relevant
	Checklist []model.CheckItem `json:"checklist"`
}

func (s *Service) StopTrace(ctx context.Context) (TraceOutcome, error) {
	s.traceOp.Lock()
	defer s.traceOp.Unlock()
	s.mu.Lock()
	t, client, done := s.trace, s.traceClient, s.stopped
	s.trace, s.stopped = nil, nil
	if s.traceTimer != nil {
		s.traceTimer.Stop()
	}
	s.mu.Unlock()
	var res model.TraceResult
	switch {
	case t != nil:
		res = t.Stop()
	case done != nil: // the 10 minute timer already ended it: show what it saw
		res = *done
	default:
		return TraceOutcome{}, fmt.Errorf("no test is running")
	}
	d := s.Diagnose(ctx, client)
	v := core.TraceVerdict(res, client, &d.Facts)
	if v.Level == model.SevOK { // the device reached us, so its saved address is right: stop reporting the old change
		platform.SaveNetworks(d.Facts.Networks)
	}
	return TraceOutcome{Result: res, Verdict: v, Diagnos: d, Checklist: core.PhoneChecklist(d.Facts, client, &v)}, nil
}

// Recover undoes what a test that was cut short may have left behind (called once when the program starts).
func (s *Service) Recover() {
	if r, ok := s.C.(interface{ Recover(context.Context) }); ok {
		r.Recover(context.Background())
	}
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
	if c, ok := s.C.(interface{ Close() }); ok {
		c.Close() // removes the helper scripts of the Windows collector
	}
}

// ---------- watch ----------

type WatchState struct {
	Sessions []model.Session `json:"sessions"`
}

func (s *Service) Watch(ctx context.Context) (WatchState, error) {
	ss, _, err := s.C.Sessions(ctx) // one light read per tick; the login history is not needed for the alert
	if err != nil {
		return WatchState{}, err
	}
	return WatchState{Sessions: orEmpty(ss)}, nil
}
func (s *Service) PhoneCard(ctx context.Context) model.PhoneCard {
	d := s.diagnoseCached(ctx)
	w := s.Where()
	c := core.BuildPhoneCard(d.Facts, d.Findings, w["ip"], w["hostname"])
	if c.Addresses == nil {
		c.Addresses = []model.PhoneAddress{}
	}
	if c.Accounts == nil {
		c.Accounts = []string{}
	}
	if c.Notes == nil {
		c.Notes = []string{}
	}
	if c.Checklist == nil {
		c.Checklist = []model.CheckItem{}
	}
	if c.Shares == nil {
		c.Shares = []string{}
	}
	if c.Warnings == nil {
		c.Warnings = []string{}
	}
	return c
}

// Where returns this computer's name and its main address (the one a phone must type).
func (s *Service) Where() map[string]string {
	host, _ := os.Hostname()
	ip := ""
	if c, err := net.Dial("udp", "192.0.2.1:9"); err == nil { // no packet is sent; the OS just picks the outgoing address
		ip = c.LocalAddr().(*net.UDPAddr).IP.String()
		c.Close()
	}
	return map[string]string{"hostname": host, "ip": ip}
}
