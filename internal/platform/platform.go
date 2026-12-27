// Package platform contains one collector per operating system. Collectors do the I/O
// (run commands, read files) and hand back neutral model types; they contain no
// diagnosis policy - that lives in package core.
package platform

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"time"

	"networkdoctor/internal/model"
	"networkdoctor/internal/osx"
)

// Runner runs external commands. Real in production, a fake in the tests.
type Runner interface {
	Run(ctx context.Context, name string, args ...string) ([]byte, error)
	Has(name string) bool
}

type ExecRunner struct{}

func (ExecRunner) Has(name string) bool { _, err := exec.LookPath(name); return err == nil }

func (ExecRunner) Run(ctx context.Context, name string, args ...string) ([]byte, error) {
	cctx, cancel := context.WithTimeout(ctx, 90*time.Second)
	defer cancel()
	cmd := exec.CommandContext(cctx, name, args...)
	osx.Hide(cmd)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		return out, fmt.Errorf("%s: %v: %s", name, err, strings.TrimSpace(stderr.String()))
	}
	return out, nil
}

// Trace is a running guided test.
type Trace interface {
	Snapshot() model.TraceResult
	Stop() model.TraceResult
}

// Collector is what every operating system implements.
type Collector interface {
	OS() string
	Facts(ctx context.Context, clientIP string) model.Facts
	Sessions(ctx context.Context) ([]model.Session, []model.OpenFile, error)
	History(ctx context.Context, days int) ([]model.LogonEvent, error)
	Shares(ctx context.Context) ([]model.Share, error)
	Access(ctx context.Context, user string) ([]model.ShareAccess, string, error)
	Disconnect(ctx context.Context, sessionID string) error
	PlanFix(id, arg string) (model.FixPlan, bool)
	ApplyFix(ctx context.Context, id, arg string) (string, error)
	StartTrace(ctx context.Context) (Trace, error)
	WizardPlan(name, path, user string) model.FixPlan
}

// Detect returns the collector for the operating system we are running on.
func Detect() Collector {
	switch runtime.GOOS {
	case "windows":
		return NewWindows(ExecRunner{})
	case "darwin":
		return NewDarwin(ExecRunner{})
	default:
		return NewLinux(ExecRunner{})
	}
}

// ---------- shared helpers ----------

var virtualIface = regexp.MustCompile(`(?i)^(lo|docker|br-|veth|virbr|vmnet|vboxnet|tun|tap|wg|tailscale|zt|utun|awdl|llw|bridge|gif|stf|anpi|ap\d)`)

// localNetworks lists the machine's IPv4 networks using only the standard library.
// gateways maps interface name -> default gateway.
func localNetworks(gateways map[string]string) []model.Network {
	var out []model.Network
	ifs, _ := net.Interfaces()
	for _, ifc := range ifs {
		if ifc.Flags&net.FlagUp == 0 || ifc.Flags&net.FlagLoopback != 0 {
			continue
		}
		addrs, _ := ifc.Addrs()
		for _, a := range addrs {
			ipn, ok := a.(*net.IPNet)
			if !ok || ipn.IP.To4() == nil || ipn.IP.IsLinkLocalUnicast() {
				continue
			}
			ones, _ := ipn.Mask.Size()
			gw := gateways[ifc.Name]
			virtual := virtualIface.MatchString(ifc.Name)
			out = append(out, model.Network{Name: ifc.Name, IPv4: ipn.IP.String(), Prefix: ones, Gateway: gw,
				Virtual: virtual, Primary: !virtual && gw != ""})
			break
		}
	}
	return out
}

// oldStateName is the settings folder used before the program was renamed (version 3.1.0 and earlier).
const oldStateName = "SMBDoctor"

// moveOldStateDir returns the settings folder, moving the old one there the first time, so device names, marks,
// the saved address and any unfinished phone test survive the rename. If it cannot be moved it keeps being used.
func moveOldStateDir(base string) string {
	d, old := filepath.Join(base, "NetworkDoctor"), filepath.Join(base, oldStateName)
	if _, err := os.Stat(d); os.IsNotExist(err) {
		if st, err := os.Stat(old); err == nil && st.IsDir() {
			if os.Rename(old, d) != nil {
				return old
			}
		}
	}
	return d
}

// StateDir is where the tool keeps its small files (log, last network).
func StateDir() string { return stateDir() }

func stateDir() string {
	base, err := os.UserConfigDir()
	home, uid, gid := osx.RealUser()
	if uid >= 0 { // running as root for the person: keep their files in their own folder, not in root's
		base, err = filepath.Join(home, ".config"), nil
		if runtime.GOOS == "darwin" {
			base = filepath.Join(home, "Library", "Application Support")
		}
	}
	if err != nil || base == "" {
		base = os.TempDir()
	}
	d := moveOldStateDir(base)
	_ = os.MkdirAll(d, 0o755)
	if uid >= 0 {
		_ = os.Chown(d, uid, gid)
	}
	return d
}

// WriteState writes one of the tool's own small files, owned by the person even when this copy runs as root.
func WriteState(name string, data []byte, mode os.FileMode) error {
	p := filepath.Join(stateDir(), name)
	if err := os.WriteFile(p, data, mode); err != nil {
		return err
	}
	if _, uid, gid := osx.RealUser(); uid >= 0 {
		_ = os.Chown(p, uid, gid)
	}
	return nil
}

// LoadPrefs / SavePrefs keep the person's own choices (device names, "this is mine" marks, the Live and alert
// switches) in a file. The page's address changes at every start, so the browser itself cannot remember them.
func LoadPrefs() []byte {
	b, err := os.ReadFile(filepath.Join(stateDir(), "prefs.json"))
	if err != nil || !json.Valid(b) {
		return []byte("{}")
	}
	return b
}

func SavePrefs(b []byte) error {
	if !json.Valid(b) || len(b) > 256<<10 {
		return fmt.Errorf("preferences not saved: not valid or too large")
	}
	return WriteState("prefs.json", b, 0o644)
}

// ActionLog appends one line to the log of everything the tool changed.
func ActionLog(line string) {
	f, err := os.OpenFile(filepath.Join(stateDir(), "actions.log"), os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o644)
	if err != nil {
		return
	}
	defer f.Close()
	if _, uid, gid := osx.RealUser(); uid >= 0 {
		_ = f.Chown(uid, gid)
	}
	fmt.Fprintf(f, "%s %s\n", time.Now().Format("2006-01-02 15:04:05"), line)
}

// LoadLastNetworks / SaveNetworks remember the previous run's networks, so a changed address can be reported.
func LoadLastNetworks() []model.Network {
	b, err := os.ReadFile(filepath.Join(stateDir(), "last-network.json"))
	if err != nil {
		return nil
	}
	var n []model.Network
	_ = json.Unmarshal(b, &n)
	return n
}

// ChangeAge says how long a changed address has been reported; the first report starts the clock.
func ChangeAge() time.Duration {
	p := filepath.Join(stateDir(), "network-changed")
	fi, err := os.Stat(p)
	if err != nil {
		_ = WriteState("network-changed", nil, 0o644)
		return 0
	}
	return time.Since(fi.ModTime())
}

func SaveNetworks(nets []model.Network) {
	var p []model.Network
	for _, n := range nets {
		if n.Primary {
			p = append(p, model.Network{Name: n.Name, IPv4: n.IPv4, Profile: n.Profile, Primary: true})
		}
	}
	if len(p) == 0 {
		return
	}
	b, _ := json.Marshal(p)
	_ = WriteState("last-network.json", b, 0o644)
	_ = os.Remove(filepath.Join(stateDir(), "network-changed")) // the baseline is current again
}

var shSafe = regexp.MustCompile(`^[A-Za-z0-9_./:@%+=,-]+$`)

// shq quotes text for a POSIX shell. Plain names stay as they are; anything else is wrapped in single quotes
// and every apostrophe inside is closed, escaped and reopened.
func shq(s string) string {
	if shSafe.MatchString(s) {
		return s
	}
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

func primaryOnly(nets []model.Network) []model.Network {
	var p []model.Network
	for _, n := range nets {
		if n.Primary {
			p = append(p, n)
		}
	}
	return p
}

func splitList(s string) []string {
	f := strings.FieldsFunc(s, func(r rune) bool { return r == ',' || r == ' ' || r == '\t' })
	var out []string
	for _, x := range f {
		if x != "" {
			out = append(out, strings.Trim(x, `"'`))
		}
	}
	return out
}

func stripDomain(user string) string {
	if i := strings.LastIndexAny(user, `\/`); i >= 0 {
		return user[i+1:]
	}
	return user
}

func hostIP(hostname string) string { // "ipv4:127.0.0.1:58848" -> "127.0.0.1"
	h := hostname
	if i := strings.Index(h, ":"); i >= 0 && (strings.HasPrefix(h, "ipv4:") || strings.HasPrefix(h, "ipv6:")) {
		h = h[i+1:]
	}
	if strings.HasPrefix(hostname, "ipv6:") {
		if j := strings.LastIndex(h, ":"); j > 0 {
			return strings.Trim(h[:j], "[]")
		}
		return strings.Trim(h, "[]")
	}
	if j := strings.LastIndex(h, ":"); j > 0 {
		return h[:j]
	}
	return h
}

func levelName(l int) string {
	switch l {
	case 3:
		return "Full"
	case 2:
		return "Change"
	case 1:
		return "Read"
	}
	return "None"
}
