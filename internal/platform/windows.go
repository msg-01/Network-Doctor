package platform

import (
	"bytes"
	"context"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"networkdoctor/internal/model"
	"networkdoctor/internal/osx"
)

//go:embed winlib.ps1
var winLibPS []byte

//go:embed windriver.ps1
var winDriverPS []byte

// Windows collects facts through PowerShell. The PowerShell side (winlib.ps1 + windriver.ps1) only
// gathers and prints JSON; everything that decides anything is Go code shared with the other systems.
type Windows struct {
	r      Runner
	once   sync.Once
	dir    string
	setErr error
}

func NewWindows(r Runner) *Windows { return &Windows{r: r} }

func (w *Windows) OS() string { return "windows" }

// scriptDir makes the folder for the PowerShell helper scripts. As administrator they run with full rights, so
// the folder must not be writable by other programs of the same person (that would be a way around the
// permission prompt): it is a new, randomly named folder that only SYSTEM and Administrators may use.
func (w *Windows) scriptDir() (string, error) {
	if !osx.IsAdmin() { // limited mode runs nothing with extra rights
		return os.MkdirTemp("", "networkdoctor-ps-")
	}
	root := os.Getenv("SystemRoot")
	if root == "" {
		return "", fmt.Errorf("cannot find the Windows folder")
	}
	d, err := os.MkdirTemp(filepath.Join(root, "Temp"), "networkdoctor-ps-")
	if err != nil {
		return "", err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	// *S-1-5-18 = SYSTEM, *S-1-5-32-544 = Administrators (these work on every language of Windows)
	if _, err := w.r.Run(ctx, "icacls", d, "/inheritance:r", "/grant:r", "*S-1-5-18:(OI)(CI)F", "*S-1-5-32-544:(OI)(CI)F"); err != nil {
		_ = os.RemoveAll(d)
		return "", fmt.Errorf("could not protect the folder for the helper scripts: %w", err)
	}
	return d, nil
}

// writeNew creates a file that must not exist yet, so a file planted beforehand is never reused.
func writeNew(path string, data []byte) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.Write(data); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}

// Close removes the helper scripts.
func (w *Windows) Close() {
	if w.dir != "" {
		_ = os.RemoveAll(w.dir)
	}
}

func (w *Windows) ps(ctx context.Context, action string, args ...string) ([]byte, error) {
	w.once.Do(func() {
		d, err := w.scriptDir()
		if err != nil {
			w.setErr = err
			return
		}
		w.dir = d
		if err := writeNew(filepath.Join(w.dir, "winlib.ps1"), winLibPS); err != nil {
			w.setErr = err
			return
		}
		w.setErr = writeNew(filepath.Join(w.dir, "windriver.ps1"), winDriverPS)
	})
	if w.setErr != nil {
		return nil, w.setErr
	}
	a := []string{"-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File", filepath.Join(w.dir, "windriver.ps1"),
		"-Lib", filepath.Join(w.dir, "winlib.ps1"), "-Action", action}
	for i, v := range args {
		a = append(a, "-A"+strconv.Itoa(i+1), v)
	}
	out, err := w.r.Run(ctx, "powershell.exe", a...)
	if i := bytes.IndexAny(out, "{["); i > 0 {
		out = out[i:]
	}
	if len(bytes.TrimSpace(out)) == 0 && err != nil {
		return nil, err
	}
	// the driver reports every failure as one json line {"error":"..."} (see windriver.ps1)
	var failed struct {
		Error string `json:"error"`
	}
	if json.Unmarshal(bytes.TrimSpace(out), &failed) == nil && failed.Error != "" {
		if strings.Contains(failed.Error, "needs full access") {
			return nil, model.ErrNeedsFullAccess
		}
		return nil, errors.New(failed.Error)
	}
	return out, nil
}

// ---------- JSON shapes written by windriver.ps1 ----------

// list reads a JSON array, a single object (what Windows PowerShell 5.1 writes for a one-item
// list) or null, so one shared folder or one session can never break the reader.
type list[T any] []T

func (l *list[T]) UnmarshalJSON(b []byte) error {
	b = bytes.TrimSpace(b)
	switch {
	case len(b) == 0 || string(b) == "null":
		*l = nil
	case b[0] == '[':
		var s []T
		if err := json.Unmarshal(b, &s); err != nil {
			return err
		}
		*l = s
	default:
		var one T
		if err := json.Unmarshal(b, &one); err != nil {
			return err
		}
		*l = list[T]{one}
	}
	return nil
}

type winWfp struct {
	Provider string `json:"provider"`
	Name     string `json:"name"`
}
type winBlocked struct {
	Time   string `json:"time"`
	Source string `json:"source"`
}
type winAccount struct {
	Name             string `json:"name"`
	Enabled          bool   `json:"enabled"`
	PasswordRequired bool   `json:"passwordRequired"`
	SID              string `json:"sid"`
	Source           string `json:"source"`  // Local, MicrosoftAccount, ...
	Current          bool   `json:"current"` // the account of the person using this computer
}
type winSession struct {
	ID        string `json:"id"`
	Client    string `json:"client"`
	User      string `json:"user"`
	MAC       string `json:"mac"`
	RandomMac bool   `json:"randomMac"`
	Dialect   string `json:"dialect"`
	Opens     int    `json:"opens"`
	Idle      int64  `json:"idle"`
	Connected int64  `json:"connected"`
}
type winEvent struct {
	ID     int    `json:"id"`
	Source string `json:"source"`
	Time   string `json:"time"`
}

type winNet struct {
	Name       string `json:"name"`
	IPv4       string `json:"ipv4"`
	Prefix     int    `json:"prefix"`
	Gateway    string `json:"gateway"`
	HasGateway bool   `json:"hasGateway"`
	Category   string `json:"category"`
	Profile    string `json:"profile"`
	Virtual    bool   `json:"virtual"`
}
type winShare struct {
	Name      string       `json:"name"`
	Path      string       `json:"path"`
	Exists    bool         `json:"exists"`
	ShareAces list[winACE] `json:"shareAces"`
	NtfsAces  list[winACE] `json:"ntfsAces"`
}
type winRule struct {
	Name    string `json:"name"`
	Enabled bool   `json:"enabled"`
	Profile string `json:"profile"`
	Action  string `json:"action"`
}
type winLogon struct {
	Time   string `json:"time"`
	Result string `json:"result"`
	User   string `json:"user"`
	From   string `json:"from"`
	Device string `json:"device"`
	Auth   string `json:"auth"`
	Reason string `json:"reason"`
}
type winFacts struct {
	IsAdmin       bool           `json:"isAdmin"`
	Networks      list[winNet]   `json:"networks"`
	ServerRunning *bool          `json:"serverRunning"`
	Listening     *bool          `json:"listening"`
	Shares        list[winShare] `json:"shares"`
	Smb           struct {
		SMB2 *bool `json:"smb2"`
		SMB1 *bool `json:"smb1"`
		Sign *bool `json:"sign"`
		Enc  *bool `json:"enc"`
	} `json:"smb"`
	FwRules    list[winRule]    `json:"fwRules"`
	FwProducts list[string]     `json:"fwProducts"`
	WfpDeny    list[winWfp]     `json:"wfpDeny"`
	Audit      *bool            `json:"audit"`
	Blocked    list[winBlocked] `json:"blocked"`
	Logons     list[winLogon]   `json:"logons"`
	Accounts   list[winAccount] `json:"accounts"`
	Policy     struct {
		ForceGuest *int `json:"forceGuest"`
		LimitBlank *int `json:"limitBlank"`
		NTLM       *int `json:"ntlm"`
	} `json:"policy"`
	Errors list[string] `json:"errors"`
}

// winToolAccount matches the helper accounts that programs create (found on a real PC: CodexSandboxOffline / Online).
var winToolAccount = regexp.MustCompile(`(?i)sandbox|^defaultuser|^wdagutility|^defaultaccount|^support_|^helpassistant|^iusr|^iwam|^aspnet`)

var (
	winDriveRoot = regexp.MustCompile(`^[A-Za-z]:\\?$`)
	winUsersRoot = regexp.MustCompile(`(?i)^[A-Za-z]:\\users\\?$`)
)

func winRuleCovers(r winRule, category string) bool {
	if !r.Enabled || r.Action != "Allow" {
		return false
	}
	cat := category
	if strings.Contains(cat, "Domain") {
		cat = "Domain"
	}
	return strings.Contains(r.Profile, "Any") || strings.Contains(r.Profile, "All") || (cat != "" && strings.Contains(r.Profile, cat))
}

func buildWinShare(ws winShare) model.Share {
	const everyone = "S-1-1-0"
	s := model.Share{Name: ws.Name, Path: ws.Path, Exists: ws.Exists,
		WholeDrive: winDriveRoot.MatchString(ws.Path), ProfilesRoot: winUsersRoot.MatchString(ws.Path)}
	const authUsers, usersGroup = "S-1-5-11", "S-1-5-32-545"
	everyoneShare, broadShare := 0, 0
	for _, a := range ws.ShareAces {
		s.Perms = append(s.Perms, fmt.Sprintf("Share: %s: %s %s", a.Name, a.Type, a.Right))
		if a.Type == "Allow" {
			l := map[string]int{"Full": 3, "Change": 2, "Read": 1}[a.Right]
			if strings.EqualFold(a.SID, everyone) && l > everyoneShare {
				everyoneShare = l
			}
			if (strings.EqualFold(a.SID, everyone) || strings.EqualFold(a.SID, authUsers) || strings.EqualFold(a.SID, usersGroup)) && l > broadShare {
				broadShare = l
			}
		}
	}
	for _, a := range ws.NtfsAces {
		if !a.InheritOnly {
			s.Perms = append(s.Perms, fmt.Sprintf("Folder: %s: %s %s", a.Name, a.Type, levelName(winLevelFromMask(a.Mask))))
		}
	}
	everyoneNtfs := winNtfsLevel(tokenSet([]string{everyone}), ws.NtfsAces)
	s.OpenToEveryone = everyoneShare >= 1 && everyoneNtfs >= 1
	s.EveryoneCanWrite = everyoneShare >= 2 && everyoneNtfs >= 2
	broadNtfs := winNtfsLevel(tokenSet([]string{everyone, authUsers, usersGroup}), ws.NtfsAces)
	switch {
	case s.OpenToEveryone:
		s.Reach = "everyone"
	case len(ws.NtfsAces) == 0 && ws.Exists:
		s.Reach = "unknown" // the folder permissions could not be read: do not claim it is private
	case broadShare >= 1 && broadNtfs >= 1:
		s.Reach = "accounts"
	default:
		s.Reach = "listed"
	}
	return s
}

func parseTime(s string) time.Time {
	t, _ := time.Parse(time.RFC3339Nano, s)
	return t
}

// mapWinFacts turns the PowerShell JSON into neutral facts (pure, unit-tested).
func mapWinFacts(wf winFacts, clientIP string) model.Facts {
	f := model.Facts{OS: "windows", ClientIP: clientIP, Privileged: wf.IsAdmin, ServiceName: "Server (LanmanServer)",
		ServiceRunning: wf.ServerRunning, Listening: wf.Listening, Errors: wf.Errors}
	failed := func(prefix string) bool {
		for _, e := range wf.Errors {
			if strings.HasPrefix(e, prefix+":") {
				return true
			}
		}
		return false
	}
	for _, n := range wf.Networks {
		mn := model.Network{Name: n.Name, IPv4: n.IPv4, Prefix: n.Prefix, Gateway: n.Gateway, Category: n.Category,
			Profile: n.Profile, Virtual: n.Virtual, Primary: !n.Virtual && n.HasGateway}
		if mn.Primary && len(wf.FwRules) > 0 {
			ok := false
			for _, r := range wf.FwRules {
				if winRuleCovers(r, n.Category) {
					ok = true
				}
			}
			mn.SMBAllowed = model.Bool(ok)
		}
		f.Networks = append(f.Networks, mn)
	}
	f.SharesKnown = !failed("shares")
	for _, s := range wf.Shares {
		f.Shares = append(f.Shares, buildWinShare(s))
	}
	for _, p := range wf.FwProducts {
		if !strings.Contains(strings.ToLower(p), "windows") && !strings.Contains(strings.ToLower(p), "microsoft") {
			f.SecuritySoftware = append(f.SecuritySoftware, p)
		}
	}
	for _, d := range wf.WfpDeny {
		f.ThirdPartyDeny = append(f.ThirdPartyDeny, model.DenyRule{Provider: d.Provider, Name: d.Name})
	}
	if wf.IsAdmin {
		f.BlockLogging = wf.Audit
	}
	for _, b := range wf.Blocked {
		f.Blocked = append(f.Blocked, model.BlockEvent{Time: parseTime(b.Time), Source: b.Source})
	}
	for _, l := range wf.Logons {
		f.Logons = append(f.Logons, model.LogonEvent{Time: parseTime(l.Time), Result: l.Result, User: l.User, From: l.From, Device: l.Device, Auth: l.Auth, Reason: l.Reason})
	}
	for _, a := range wf.Accounts {
		if strings.HasSuffix(a.SID, "-501") {
			if a.Enabled {
				f.GuestEnabled = true
			}
			continue
		}
		if !a.Enabled {
			continue
		}
		if a.Current {
			f.CurrentAccount = a.Name
		}
		if winToolAccount.MatchString(a.Name) && !a.Current {
			continue // a program's own helper account (for example a sandbox): never something to type on a phone
		}
		f.Accounts = append(f.Accounts, a.Name)
		if strings.EqualFold(a.Source, "MicrosoftAccount") {
			f.MicrosoftAccounts = append(f.MicrosoftAccounts, a.Name)
		}
	}

	// Windows-specific findings
	add := func(x model.Finding) { f.PlatformFindings = append(f.PlatformFindings, x) }
	if wf.Smb.SMB2 != nil && !*wf.Smb.SMB2 {
		add(mkf("smb2", model.SevFail, "SMB 2/3 is turned off", "Modern phones and PCs only speak SMB 2/3.", 11, "manual-guide",
			"Run in an administrator PowerShell: Set-SmbServerConfiguration -EnableSMB2Protocol $true -Force"))
	}
	if wf.Policy.ForceGuest != nil && *wf.Policy.ForceGuest == 1 {
		add(mkf("forceguest", model.SevWarn, "Sharing is in 'Guest only' mode", "Every network login is treated as Guest, so usernames and passwords are ignored.", 35, "manual-guide",
			"Local Security Policy > Local Policies > Security Options > 'Network access: Sharing and security model for local accounts' > Classic."))
	}
	if wf.Policy.NTLM != nil && *wf.Policy.NTLM == 2 {
		add(mkf("ntlm", model.SevFail, "Incoming NTLM logins are blocked by policy", "Phones and most non-domain devices log in with NTLM, so every attempt fails.", 28, "manual-guide",
			"Local Security Policy > Security Options > 'Network security: Restrict NTLM: Incoming NTLM traffic' > Allow all."))
	}
	if wf.Policy.LimitBlank == nil || *wf.Policy.LimitBlank != 0 {
		for _, a := range wf.Accounts {
			if a.Enabled && !a.PasswordRequired && !strings.HasSuffix(a.SID, "-501") {
				add(mkf("blank-"+a.Name, model.SevWarn, "Account '"+a.Name+"' may have no password", "Windows blocks network logins for accounts without a password.", 36, "manual-guide",
					"Give the account a password and use it in the app."))
			}
		}
	}
	if (wf.Smb.Sign != nil && *wf.Smb.Sign) || (wf.Smb.Enc != nil && *wf.Smb.Enc) {
		add(mkf("smb-strict", model.SevWarn, "The PC requires SMB signing or encryption", "Some phone apps cannot do this and fail to connect.", 45, "manual-guide",
			"Only relax this if the app cannot connect: Set-SmbServerConfiguration -RequireSecuritySignature $false -EncryptData $false -Force"))
	}
	if wf.Smb.SMB1 != nil && *wf.Smb.SMB1 {
		add(mkf("smb1", model.SevWarn, "The old, insecure SMB1 protocol is enabled", "Phones do not need it, and it has well-known security holes.", 56, "manual-guide",
			"Run: Set-SmbServerConfiguration -EnableSMB1Protocol $false -Force (unless an old device such as a scanner needs it)."))
	}
	return f
}

func (w *Windows) Facts(ctx context.Context, clientIP string) model.Facts {
	out, err := w.ps(ctx, "facts", clientIP)
	if err != nil {
		return model.Facts{OS: "windows", ClientIP: clientIP, Privileged: osx.IsAdmin(), Errors: []string{"powershell: " + err.Error()}}
	}
	var wf winFacts
	if err := json.Unmarshal(out, &wf); err != nil {
		return model.Facts{OS: "windows", ClientIP: clientIP, Privileged: osx.IsAdmin(), Errors: []string{"powershell: unreadable result: " + err.Error()}}
	}
	return mapWinFacts(wf, clientIP)
}

func (w *Windows) Shares(ctx context.Context) ([]model.Share, error) {
	out, err := w.ps(ctx, "shares")
	if err != nil {
		return nil, err
	}
	var r struct {
		Shares list[winShare] `json:"shares"`
	}
	if err := json.Unmarshal(out, &r); err != nil {
		return nil, err
	}
	var shares []model.Share
	for _, s := range r.Shares {
		shares = append(shares, buildWinShare(s))
	}
	return shares, nil
}

func (w *Windows) Sessions(ctx context.Context) ([]model.Session, []model.OpenFile, error) {
	out, err := w.ps(ctx, "sessions")
	if err != nil {
		return nil, nil, err
	}
	var r struct {
		Sessions list[winSession]     `json:"sessions"`
		Files    list[model.OpenFile] `json:"files"`
	}
	if err := json.Unmarshal(out, &r); err != nil {
		return nil, nil, err
	}
	var sessions []model.Session
	for _, s := range r.Sessions {
		ms := model.Session{ID: s.ID, Client: s.Client, User: s.User, MAC: s.MAC, Protocol: s.Dialect, Opens: s.Opens, IdleSec: s.Idle, ConnectedSec: s.Connected}
		switch {
		case strings.HasSuffix(strings.ToLower(s.User), `\guest`):
			ms.Kind = "GUEST - no password"
		case s.RandomMac:
			ms.Kind = "Phone/tablet-like (private MAC)"
		}
		sessions = append(sessions, ms)
	}
	return sessions, []model.OpenFile(r.Files), nil
}

func (w *Windows) History(ctx context.Context, days int) ([]model.LogonEvent, error) {
	out, err := w.ps(ctx, "history", strconv.Itoa(days))
	if err != nil {
		return nil, err
	}
	var r struct {
		Logons list[winLogon] `json:"logons"`
	}
	if err := json.Unmarshal(out, &r); err != nil {
		return nil, err
	}
	var ev []model.LogonEvent
	for _, l := range r.Logons {
		ev = append(ev, model.LogonEvent{Time: parseTime(l.Time), Result: l.Result, User: l.User, From: l.From, Device: l.Device, Auth: l.Auth, Reason: l.Reason})
	}
	sort.Slice(ev, func(i, j int) bool { return ev[i].Time.After(ev[j].Time) })
	return ev, nil
}

func (w *Windows) Access(ctx context.Context, user string) ([]model.ShareAccess, string, error) {
	out, err := w.ps(ctx, "access", user)
	if err != nil {
		return nil, "", err
	}
	var r struct {
		Tokens      list[string]   `json:"tokens"`
		Shares      list[winShare] `json:"shares"`
		AdminShares list[string]   `json:"adminShares"`
	}
	if err := json.Unmarshal(out, &r); err != nil {
		return nil, "", err
	}
	if len(r.Tokens) == 0 {
		return nil, "", fmt.Errorf("could not match '%s' to a Windows account on this PC", user)
	}
	tok := tokenSet(r.Tokens)
	var res []model.ShareAccess
	for _, s := range r.Shares {
		sl := winShareLevel(tok, s.ShareAces)
		nl := 0
		if s.Exists {
			nl = winNtfsLevel(tok, s.NtfsAces)
		}
		eff := sl
		if nl < eff {
			eff = nl
		}
		res = append(res, model.ShareAccess{Share: s.Name, Path: s.Path, SharePerm: levelName(sl), FolderPerm: levelName(nl), Effective: levelName(eff)})
	}
	if tok["S-1-5-32-544"] && len(r.AdminShares) > 0 {
		res = append(res, model.ShareAccess{Share: strings.Join(r.AdminShares, ", "), Path: "whole drives (hidden admin shares)", SharePerm: "Full", FolderPerm: "Full", Effective: "Full"})
	}
	return res, "Estimate from share and folder permissions and local groups. Domain groups and some inherited rules are not resolved.", nil
}

func (w *Windows) Disconnect(ctx context.Context, sessionID string) error {
	if _, err := w.ps(ctx, "disconnect", sessionID); err != nil {
		return err
	}
	ActionLog("DISCONNECT session " + sessionID)
	return nil
}

func (w *Windows) PlanFix(id, arg string) (model.FixPlan, bool) {
	switch id {
	case "start-server":
		return model.FixPlan{Title: "Start the file-sharing (Server) service",
			Commands: []string{"Set-Service LanmanServer -StartupType Automatic", "Start-Service LanmanServer"}}, true
	case "allow-smb-firewall":
		return model.FixPlan{Title: "Allow file sharing through Windows Firewall on " + arg + " networks",
			Commands: []string{
				"Enable-NetFirewallRule -Name <each 'File and Printer Sharing (SMB-In)' rule that already covers the " + arg + " profile>",
				"# only if no such rule exists: Set-NetFirewallRule -Name <the first SMB-In rule> -Profile <its profiles>," + arg + " -Enabled True",
			},
			Warning: "This opens TCP port 445 on " + arg + " networks. Prefer doing this only on a network you trust."}, true
	case "net-private":
		return model.FixPlan{Title: "Set the network '" + arg + "' to Private",
			Commands: []string{"Set-NetConnectionProfile -InterfaceAlias '" + arg + "' -NetworkCategory Private", "# then the 'File and Printer Sharing (SMB-In)' firewall rule is switched on for the Private profile, if it is off"},
			Warning:  "Only do this on a network you trust (home or office), never on public Wi-Fi. If you use AVG/Avast or similar, you may also need to mark the network as trusted inside that program."}, true
	case "enable-block-logging":
		return model.FixPlan{Title: "Record blocked connections in the Security log",
			Commands: []string{`auditpol /set /subcategory:"Filtering Platform Connection" /failure:enable`},
			Warning:  "Adds an entry to the Security event log each time the firewall blocks something. Undo later with the same command ending in /failure:disable."}, true
	case "disable-guest":
		return model.FixPlan{Title: "Turn off the Guest account",
			Commands: []string{`Get-LocalUser | Where-Object { $_.SID.Value -like "*-501" } | Disable-LocalUser`},
			Warning:  "If a device currently connects as Guest (no password), it will stop working. Set up a real username and password in that app first. Undo with Enable-LocalUser."}, true
	}
	return model.FixPlan{}, false
}

func (w *Windows) ApplyFix(ctx context.Context, id, arg string) (string, error) {
	plan, ok := w.PlanFix(id, arg)
	if !ok {
		return "", fmt.Errorf("there is no automatic fix for this - follow the written steps instead")
	}
	out, err := w.ps(ctx, "fix", id, arg)
	if err != nil {
		ActionLog("FIX FAIL " + id + ": " + err.Error())
		return "", err
	}
	var r struct {
		Message string `json:"message"`
	}
	if jerr := json.Unmarshal(out, &r); jerr != nil || r.Message == "" {
		ActionLog("FIX FAIL " + id + ": " + strings.TrimSpace(string(out)))
		return "", fmt.Errorf("the fix did not complete: %s", strings.TrimSpace(string(out)))
	}
	ActionLog("FIX OK   " + id + " | " + plan.Title + " | " + r.Message)
	return r.Message, nil
}

// ---------- guided test via the Security log ----------

type winTrace struct {
	w       *Windows
	start   string
	orig    int
	mu      sync.Mutex
	last    model.TraceResult
	busy    bool
	stopped bool
	began   time.Time
}

func (w *Windows) pendingPath() string { return filepath.Join(stateDir(), "trace-pending.json") }

// Recover puts the firewall audit setting back if an earlier test was cut short (crash, kill, power loss).
// It runs when the program starts, so a forgotten test cannot keep filling the Security log.
func (w *Windows) Recover(ctx context.Context) {
	b, err := os.ReadFile(w.pendingPath())
	if err != nil {
		return
	}
	var p struct {
		Original int `json:"original"`
	}
	if json.Unmarshal(b, &p) == nil {
		if _, err := w.ps(ctx, "trace-stop", strconv.Itoa(p.Original)); err != nil {
			return // not an administrator right now: keep the note and try again next time
		}
		ActionLog("RECOVERED: firewall auditing put back to its previous setting after an interrupted test")
	}
	_ = os.Remove(w.pendingPath())
}

func (w *Windows) StartTrace(ctx context.Context) (Trace, error) {
	w.Recover(ctx) // a crashed earlier test may have left auditing switched on: put it back first
	out, err := w.ps(ctx, "trace-start")
	if err != nil {
		if errors.Is(err, model.ErrNeedsFullAccess) {
			return nil, err
		}
		return nil, fmt.Errorf("could not start the test: %w", err)
	}
	var r struct {
		Original int    `json:"original"`
		Start    string `json:"start"`
	}
	if err := json.Unmarshal(out, &r); err != nil {
		return nil, fmt.Errorf("could not start the test: %v", err)
	}
	b, _ := json.Marshal(map[string]int{"original": r.Original})
	_ = os.WriteFile(w.pendingPath(), b, 0o644)
	ActionLog("TEST started: firewall auditing switched on temporarily (previous setting " + strconv.Itoa(r.Original) + ")")
	t := &winTrace{w: w, start: r.Start, orig: r.Original, began: time.Now()}
	t.last = model.TraceResult{Method: "Windows firewall audit log", Running: true, Started: t.began}
	return t, nil
}

func (t *winTrace) read() model.TraceResult {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	res := model.TraceResult{Method: "Windows firewall audit log", Started: t.began}
	out, err := t.w.ps(ctx, "trace-read", t.start)
	if err != nil {
		res.Note = "could not read the log: " + err.Error()
		return res
	}
	var r struct {
		Events list[winEvent] `json:"events"`
	}
	if err := json.Unmarshal(out, &r); err != nil {
		res.Note = "unreadable log result"
		return res
	}
	by := map[string]*model.TraceSource{}
	for _, e := range r.Events {
		s := by[e.Source]
		if s == nil {
			s = &model.TraceSource{IP: e.Source, First: parseTime(e.Time)}
			by[e.Source] = s
		}
		s.Attempts++
		if e.ID == 5156 {
			s.Answered++
		} else {
			s.Blocked++
		}
		if tt := parseTime(e.Time); tt.After(s.Last) {
			s.Last = tt
		}
	}
	for _, s := range by {
		res.Sources = append(res.Sources, *s)
	}
	sort.Slice(res.Sources, func(i, j int) bool { return res.Sources[i].Attempts > res.Sources[j].Attempts })
	return res
}

func (t *winTrace) Snapshot() model.TraceResult {
	t.mu.Lock()
	defer t.mu.Unlock()
	if !t.busy && !t.stopped {
		t.busy = true
		go func() {
			r := t.read()
			r.Running = true
			t.mu.Lock()
			t.last, t.busy = r, false
			t.mu.Unlock()
		}()
	}
	return t.last
}

func (t *winTrace) Stop() model.TraceResult {
	t.mu.Lock()
	if t.stopped {
		r := t.last
		t.mu.Unlock()
		return r
	}
	t.stopped = true
	t.mu.Unlock()
	res := t.read()
	res.Running = false
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	if _, err := t.w.ps(ctx, "trace-stop", strconv.Itoa(t.orig)); err != nil {
		res.Note = "warning: could not restore the firewall audit setting: " + err.Error()
	} else {
		_ = os.Remove(t.w.pendingPath())
		ActionLog("TEST finished: firewall auditing restored to its previous setting")
	}
	t.mu.Lock()
	t.last = res
	t.mu.Unlock()
	return res
}

// psq quotes text for a PowerShell single-quoted string (an apostrophe is written twice).
func psq(s string) string { return "'" + strings.ReplaceAll(s, "'", "''") + "'" }

func (w *Windows) WizardPlan(name, path, user string) model.FixPlan {
	if name == "" {
		name = "Shared"
	}
	if path == "" {
		path = `C:\Shared`
	}
	if user == "" {
		user = "smbshare"
	}
	return model.FixPlan{
		Title: "Share '" + path + "' as '" + name + "' for one user only (Windows)",
		Commands: []string{
			"New-LocalUser -Name " + psq(user) + " -Password (Read-Host -AsSecureString " + psq("Choose a password for "+user) + ") -PasswordNeverExpires -UserMayNotChangePassword",
			"New-Item -ItemType Directory -Force " + psq(path),
			"icacls " + psq(path) + " /grant " + psq(user+":(OI)(CI)M"),
			"New-SmbShare -Name " + psq(name) + " -Path " + psq(path) + " -ChangeAccess " + psq(user),
			"Revoke-SmbShareAccess -Name " + psq(name) + " -AccountName Everyone -Force",
			"Get-LocalUser | Where-Object { $_.SID.Value -like '*-501' } | Disable-LocalUser   # turn the Guest account off",
			"Get-NetConnectionProfile   # shows your networks and whether each is Public or Private",
			"Get-NetConnectionProfile | Where-Object { $_.NetworkCategory -eq 'Public' } | Set-NetConnectionProfile -NetworkCategory Private   # only if you trust every network listed as Public above",
		},
		Warning: "Run in an administrator PowerShell, line by line. Nothing here is run by this tool.",
	}
}
