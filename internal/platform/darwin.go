package platform

import (
	"context"
	"fmt"
	"net/netip"
	"regexp"
	"strings"

	"networkdoctor/internal/model"
)

// Darwin collects facts about macOS "File Sharing" (SMB). It reads system state through
// the tools macOS ships with; what macOS does not expose (per-user sessions, login
// history) is reported as unavailable rather than guessed.
type Darwin struct{ r Runner }

func NewDarwin(r Runner) *Darwin { return &Darwin{r: r} }

func (d *Darwin) OS() string { return "macos" }

const socketfilterfw = "/usr/libexec/ApplicationFirewall/socketfilterfw"

type macShare struct {
	Name, Path string
	Guest      bool
}

// parseSharingList reads "sharing -l"; only shares that are switched on for SMB are returned.
func parseSharingList(text string) []macShare {
	var out []macShare
	var cur *macShare
	section := ""
	smbShared := false
	flush := func() {
		if cur != nil && smbShared {
			out = append(out, *cur)
		}
		cur, smbShared, section = nil, false, ""
	}
	for _, raw := range strings.Split(text, "\n") {
		if strings.TrimSpace(raw) == "" {
			continue
		}
		indented := strings.HasPrefix(raw, "\t") || strings.HasPrefix(raw, " ")
		line := strings.TrimSpace(raw)
		k, v := line, ""
		if i := strings.Index(line, ":"); i >= 0 {
			k, v = strings.TrimSpace(line[:i]), strings.TrimSpace(line[i+1:])
		}
		switch {
		case !indented && k == "name":
			flush()
			cur = &macShare{Name: v}
		case !indented && k == "path" && cur != nil:
			cur.Path = v
		case !indented && v == "{":
			section = k
		case line == "}":
			section = ""
		case indented && section == "smb" && cur != nil:
			switch k {
			case "shared":
				smbShared = v == "1"
			case "guest access":
				cur.Guest = v == "1"
			}
		}
	}
	flush()
	return out
}

var lsofRemote = regexp.MustCompile(`:445->([0-9a-fA-F:.\[\]]+):(\d+) \(ESTABLISHED\)`)
var macARP = regexp.MustCompile(`\((\d+\.\d+\.\d+\.\d+)\) at ([0-9a-fA-F:]+)`)

func parseLsofClients(out string) []string {
	seen := map[string]bool{}
	var ips []string
	for _, m := range lsofRemote.FindAllStringSubmatch(out, -1) {
		if !seen[m[1]] {
			seen[m[1]] = true
			ips = append(ips, m[1])
		}
	}
	return ips
}

func (d *Darwin) Facts(ctx context.Context, clientIP string) model.Facts {
	f := model.Facts{OS: "macos", ClientIP: clientIP, Privileged: isRoot()}
	f.ServiceName = "File Sharing (SMB)"
	gw := map[string]string{}
	if out, err := d.r.Run(ctx, "route", "-n", "get", "default"); err == nil {
		var iface, g string
		for _, l := range strings.Split(string(out), "\n") {
			t := strings.TrimSpace(l)
			if strings.HasPrefix(t, "gateway:") {
				g = strings.TrimSpace(strings.TrimPrefix(t, "gateway:"))
			}
			if strings.HasPrefix(t, "interface:") {
				iface = strings.TrimSpace(strings.TrimPrefix(t, "interface:"))
			}
		}
		if iface != "" && g != "" {
			gw[iface] = g
		}
	}
	f.Networks = localNetworks(gw)
	for i := range f.Networks {
		if f.Networks[i].Primary {
			if out, err := d.r.Run(ctx, "networksetup", "-getairportnetwork", f.Networks[i].Name); err == nil {
				if s := string(out); strings.Contains(s, ": ") && !strings.Contains(s, "not associated") {
					f.Networks[i].Profile = strings.TrimSpace(s[strings.Index(s, ": ")+2:])
				}
			}
		}
	}

	if out, err := d.r.Run(ctx, "netstat", "-an", "-p", "tcp"); err == nil {
		listening := false
		for _, l := range strings.Split(string(out), "\n") {
			if strings.Contains(l, ".445 ") && strings.Contains(l, "LISTEN") {
				listening = true
			}
		}
		f.Listening = &listening
		if !listening {
			f.PlatformFindings = append(f.PlatformFindings, mkf("mac-sharing-off", model.SevFail, "File Sharing (SMB) is turned off",
				"Nothing is listening on port 445, so no device can open a shared folder.", 10, "manual-guide",
				"System Settings > General > Sharing > turn on File Sharing, click the (i) button, and under Options make sure 'Share files and folders using SMB' is ticked."))
		}
	}

	if out, err := d.r.Run(ctx, "sharing", "-l"); err == nil {
		f.SharesKnown = true
		for _, s := range parseSharingList(string(out)) {
			sh := model.Share{Name: s.Name, Path: s.Path, Exists: pathExists(s.Path), Perms: []string{"managed in System Settings > Sharing > File Sharing"},
				WholeDrive: s.Path == "/", ProfilesRoot: s.Path == "/Users", OpenToEveryone: s.Guest, GuestAccess: s.Guest}
			if s.Guest {
				sh.Perms = append(sh.Perms, "guest access: yes (no password)")
			}
			f.Shares = append(f.Shares, sh)
		}
	} else {
		f.Errors = append(f.Errors, "shares: "+err.Error())
	}

	// macOS Application Firewall: only "block all incoming connections" stops file sharing.
	if gs, err := d.r.Run(ctx, socketfilterfw, "--getglobalstate"); err == nil {
		blockAll := strings.Contains(string(gs), "State = 2")
		if ba, err2 := d.r.Run(ctx, socketfilterfw, "--getblockall"); err2 == nil && !strings.Contains(strings.ToLower(string(ba)), "disabled") && strings.Contains(strings.ToLower(string(ba)), "enabled") {
			blockAll = true
		}
		for i := range f.Networks {
			if f.Networks[i].Primary {
				f.Networks[i].SMBAllowed = model.Bool(!blockAll)
			}
		}
	}
	return f
}

func (d *Darwin) Shares(ctx context.Context) ([]model.Share, error) {
	out, err := d.r.Run(ctx, "sharing", "-l")
	if err != nil {
		return nil, err
	}
	var shares []model.Share
	for _, s := range parseSharingList(string(out)) {
		shares = append(shares, model.Share{Name: s.Name, Path: s.Path, Exists: pathExists(s.Path), Perms: []string{"managed in System Settings > Sharing > File Sharing"},
			WholeDrive: s.Path == "/", ProfilesRoot: s.Path == "/Users", OpenToEveryone: s.Guest, GuestAccess: s.Guest})
	}
	return shares, nil
}

func (d *Darwin) Sessions(ctx context.Context) ([]model.Session, []model.OpenFile, error) {
	out, err := d.r.Run(ctx, "lsof", "-nP", "-iTCP:445", "-sTCP:ESTABLISHED")
	if len(out) == 0 && err != nil { // lsof also exits with 1 when simply nobody is connected
		if !isRoot() {
			return nil, nil, fmt.Errorf("the list of connected devices needs full access - press 'Unlock full access'")
		}
		if !d.r.Has("lsof") {
			return nil, nil, fmt.Errorf("lsof was not found on this Mac")
		}
	}
	arp := map[string]string{}
	if a, e := d.r.Run(ctx, "arp", "-an"); e == nil {
		for _, m := range macARP.FindAllStringSubmatch(string(a), -1) {
			arp[m[1]] = m[2]
		}
	}
	var sessions []model.Session
	for _, ip := range parseLsofClients(string(out)) {
		s := model.Session{ID: ip, Client: ip, User: "(macOS does not show the user)", MAC: arp[ip]}
		if s.MAC != "" && privateMAC(s.MAC) {
			s.Kind = "Phone/tablet-like (private MAC)"
		}
		sessions = append(sessions, s)
	}
	return sessions, nil, nil
}

func (d *Darwin) History(ctx context.Context, days int) ([]model.LogonEvent, error) {
	return nil, fmt.Errorf("login history is not available on macOS yet")
}

func (d *Darwin) Access(ctx context.Context, user string) ([]model.ShareAccess, string, error) {
	return nil, "", fmt.Errorf("per-user access estimates are not available on macOS yet - see System Settings > Sharing > File Sharing > Users")
}

func (d *Darwin) Disconnect(ctx context.Context, sessionID string) error {
	return fmt.Errorf("disconnecting a single device is not supported on macOS - turn File Sharing off and on again")
}

func (d *Darwin) PlanFix(id, arg string) (model.FixPlan, bool) {
	if id == "allow-smb-firewall" {
		return model.FixPlan{Title: "Stop blocking all incoming connections",
			Commands: []string{socketfilterfw + " --setblockall off"},
			Warning:  "File sharing and other services will accept connections again."}, true
	}
	return model.FixPlan{}, false
}

func (d *Darwin) ApplyFix(ctx context.Context, id, arg string) (string, error) {
	if id != "allow-smb-firewall" {
		return "", fmt.Errorf("there is no automatic fix for this on macOS - follow the written steps instead")
	}
	if _, err := d.r.Run(ctx, socketfilterfw, "--setblockall", "off"); err != nil {
		ActionLog("FIX FAIL " + id + ": " + err.Error())
		return "", err
	}
	ActionLog("FIX OK   " + id)
	return "The firewall no longer blocks all incoming connections.", nil
}

func (d *Darwin) StartTrace(ctx context.Context) (Trace, error) {
	if !d.r.Has("tcpdump") {
		return nil, fmt.Errorf("tcpdump not found")
	}
	return startTcpdumpTrace(ctx, "tcpdump", "any")
}

func (d *Darwin) WizardPlan(name, path, user string) model.FixPlan {
	if name == "" {
		name = "Shared"
	}
	return model.FixPlan{
		Title: "Share a folder for one user only (macOS)",
		Commands: []string{
			"System Settings > Users & Groups > Add User... > create a 'Sharing Only' user with its own password (this is the account the phone will use).",
			"System Settings > General > Sharing > turn on File Sharing, then click the (i) button.",
			"Under Options: tick 'Share files and folders using SMB' and tick the sharing user.",
			"Under Shared Folders click '+', choose the folder, then set the sharing user to Read & Write and remove 'Everyone' (or set it to No Access).",
			"Leave 'Guest access' off.",
		},
		Warning: "macOS has no safe command-line equivalent for these steps, so they are manual.",
	}
}

var _ = netip.Addr{}
