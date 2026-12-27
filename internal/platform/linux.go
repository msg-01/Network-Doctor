package platform

import (
	"context"
	"fmt"
	"io"
	"net/netip"
	"os"
	"os/user"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"networkdoctor/internal/model"
	"networkdoctor/internal/osx"
)

// Linux collects facts about a Samba file server.
type Linux struct {
	r       Runner
	procDir string
	logGlob string
	mu      sync.Mutex
	pids    map[string]string // session id -> smbd process id
	fw      fwInfo
	unitNm  string
}

type fwInfo struct {
	Name   string // ufw | firewalld | nftables | iptables | ""
	Zone   string
	Subnet string
}

func NewLinux(r Runner) *Linux {
	return &Linux{r: r, procDir: "/proc", logGlob: "/var/log/samba/log.*", pids: map[string]string{}}
}

func (l *Linux) OS() string { return "linux" }

func readFileString(p string) string { b, _ := os.ReadFile(p); return string(b) }

func tailFile(p string, max int64) string {
	f, err := os.Open(p)
	if err != nil {
		return ""
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return ""
	}
	off := st.Size() - max
	if off < 0 {
		off = 0
	}
	_, _ = f.Seek(off, io.SeekStart)
	b, _ := io.ReadAll(f)
	s := string(b)
	if off > 0 {
		if i := strings.Index(s, "\n"); i >= 0 {
			s = s[i+1:]
		}
	}
	return s
}

func (l *Linux) unit(ctx context.Context) string {
	if l.unitNm != "" {
		return l.unitNm
	}
	l.unitNm = "smbd"
	if l.r.Has("systemctl") {
		if _, err := l.r.Run(ctx, "systemctl", "cat", "smbd.service"); err != nil {
			if _, err2 := l.r.Run(ctx, "systemctl", "cat", "smb.service"); err2 == nil {
				l.unitNm = "smb"
			}
		}
	}
	return l.unitNm
}

func (l *Linux) config(ctx context.Context) (map[string]string, []sambaShare, error) {
	out, err := l.r.Run(ctx, "testparm", "-s")
	if len(out) == 0 && err != nil {
		return nil, nil, err
	}
	g, shares := parseTestparm(string(out))
	return g, shares, nil
}

func skipShare(sh sambaShare) bool {
	n := strings.ToLower(sh.Name)
	return n == "printers" || n == "print$" || n == "homes" || isYes(sh.P["printable"], false)
}

func buildShare(sh sambaShare) model.Share {
	path := sh.P["path"]
	_, err := os.Stat(path)
	guest := isYes(sh.P["guest ok"], false)
	ro := isYes(sh.P["read only"], true)
	perms := []string{}
	if v := sh.P["valid users"]; v != "" {
		perms = append(perms, "valid users: "+v)
	} else {
		perms = append(perms, "valid users: any user with a Samba password")
	}
	if ro {
		perms = append(perms, "read only")
	} else {
		perms = append(perms, "read and write")
	}
	if guest {
		perms = append(perms, "guest access: yes (no password)")
	}
	return model.Share{Name: sh.Name, Path: path, Exists: err == nil, Perms: perms,
		WholeDrive: path == "/", ProfilesRoot: path == "/home" || path == "/Users",
		OpenToEveryone: guest, EveryoneCanWrite: guest && !ro, GuestAccess: guest}
}

func (l *Linux) Shares(ctx context.Context) ([]model.Share, error) {
	_, shares, err := l.config(ctx)
	if err != nil {
		return nil, err
	}
	var out []model.Share
	for _, s := range shares {
		if !skipShare(s) {
			out = append(out, buildShare(s))
		}
	}
	return out, nil
}

func mkf(id, sev, title, detail string, prio int, fixID, fixText string) model.Finding {
	return model.Finding{ID: id, Severity: sev, Title: title, Detail: detail, Priority: prio, FixID: fixID, FixText: fixText}
}

func (l *Linux) Facts(ctx context.Context, clientIP string) model.Facts {
	f := model.Facts{OS: "linux", ClientIP: clientIP, Privileged: os.Geteuid() == 0}
	f.Hostname, _ = os.Hostname()
	f.Networks = localNetworks(parseRouteGateways(readFileString(l.procDir + "/net/route")))
	f.ServiceName = "Samba (" + l.unit(ctx) + ")"

	installed := l.r.Has("smbd") || l.r.Has("testparm")
	if !installed {
		f.PlatformFindings = append(f.PlatformFindings, mkf("samba-missing", model.SevFail, "Samba (the Linux file-sharing server) is not installed",
			"Without Samba this machine cannot share folders with phones or Windows PCs.", 9, "",
			"Install it: Debian/Ubuntu: sudo apt install samba   |   Fedora/RHEL: sudo dnf install samba   |   Arch: sudo pacman -S samba"))
		return f
	}

	running := processRunning(l.procDir, "smbd")
	f.ServiceRunning = &running
	listening := parseListening(readFileString(l.procDir+"/net/tcp")+"\n"+readFileString(l.procDir+"/net/tcp6"), 445)
	f.Listening = &listening

	global, shares, err := l.config(ctx)
	if err != nil {
		f.Errors = append(f.Errors, "shares: "+err.Error())
	} else {
		f.SharesKnown = true
		for _, s := range shares {
			if !skipShare(s) {
				f.Shares = append(f.Shares, buildShare(s))
			}
		}
	}

	l.firewall(ctx, &f)
	f.Logons, _ = l.History(ctx, 1)

	if f.Privileged && err == nil {
		f.PlatformFindings = append(f.PlatformFindings, l.sambaFindings(ctx, global, shares, clientIP, f.Networks)...)
	}
	return f
}

func (l *Linux) firewall(ctx context.Context, f *model.Facts) {
	set := func(n *model.Network, v *bool) { n.SMBAllowed = v }
	prim := primaryOnly(f.Networks)
	if len(prim) == 0 || !f.Privileged {
		return
	}
	subnet := ""
	if p, err := netip.ParsePrefix(fmt.Sprintf("%s/%d", prim[0].IPv4, prim[0].Prefix)); err == nil {
		subnet = p.Masked().String()
	}
	switch {
	case l.r.Has("ufw"):
		if out, err := l.r.Run(ctx, "ufw", "status"); err == nil {
			if active, allows := parseUfwStatus(string(out)); active {
				l.setFW(fwInfo{Name: "ufw", Subnet: subnet})
				for i := range f.Networks {
					if f.Networks[i].Primary {
						set(&f.Networks[i], model.Bool(allows))
					}
				}
				return
			}
		}
		fallthrough
	case l.r.Has("firewall-cmd"):
		if out, err := l.r.Run(ctx, "firewall-cmd", "--state"); err == nil && strings.Contains(string(out), "running") {
			zonesOut, _ := l.r.Run(ctx, "firewall-cmd", "--get-active-zones")
			zones := parseFirewalldZones(string(zonesOut))
			def := ""
			if d, err := l.r.Run(ctx, "firewall-cmd", "--get-default-zone"); err == nil {
				def = strings.TrimSpace(string(d))
			}
			for i := range f.Networks {
				if !f.Networks[i].Primary {
					continue
				}
				z := zones[f.Networks[i].Name]
				if z == "" {
					z = def
				}
				svc, _ := l.r.Run(ctx, "firewall-cmd", "--zone="+z, "--list-services")
				ports, _ := l.r.Run(ctx, "firewall-cmd", "--zone="+z, "--list-ports")
				set(&f.Networks[i], model.Bool(firewalldZoneAllows(string(svc), string(ports))))
				l.setFW(fwInfo{Name: "firewalld", Zone: z, Subnet: subnet})
			}
			return
		}
		fallthrough
	default:
		var allowed *bool
		name := ""
		if l.r.Has("nft") {
			if out, err := l.r.Run(ctx, "nft", "list", "ruleset"); err == nil && len(out) > 0 {
				allowed, name = parseNftRuleset(string(out)), "nftables"
			}
		}
		if name == "" && l.r.Has("iptables") {
			if out, err := l.r.Run(ctx, "iptables", "-S", "INPUT"); err == nil && len(out) > 0 {
				allowed, name = parseIptablesInput(string(out)), "iptables"
			}
		}
		if name != "" {
			l.setFW(fwInfo{Name: name, Subnet: subnet})
			for i := range f.Networks {
				if f.Networks[i].Primary {
					set(&f.Networks[i], allowed)
				}
			}
		}
	}
}

func (l *Linux) setFW(i fwInfo) { l.mu.Lock(); l.fw = i; l.mu.Unlock() }

func (l *Linux) sambaFindings(ctx context.Context, global map[string]string, shares []sambaShare, clientIP string, nets []model.Network) []model.Finding {
	var out []model.Finding
	if clientIP != "" && global["hosts allow"] != "" && !hostsAllowMatches(global["hosts allow"], clientIP) {
		out = append(out, mkf("hosts-allow", model.SevFail, "Samba's 'hosts allow' does not include the device ("+clientIP+")",
			"smb.conf contains: hosts allow = "+global["hosts allow"]+"\nSamba refuses every address that is not on that list.", 18, "manual-guide",
			"Edit /etc/samba/smb.conf: add the device's network to 'hosts allow' (for example 192.168.1.), run testparm, then: sudo smbcontrol smbd reload-config"))
	}
	if isYes(global["bind interfaces only"], false) && global["interfaces"] != "" {
		found := false
		for _, n := range primaryOnly(nets) {
			if strings.Contains(global["interfaces"], n.Name) || strings.Contains(global["interfaces"], n.IPv4) {
				found = true
			}
		}
		if !found && len(primaryOnly(nets)) > 0 {
			out = append(out, mkf("bind-ifaces", model.SevFail, "Samba is bound to other network interfaces than the one in use",
				"smb.conf: interfaces = "+global["interfaces"]+" (bind interfaces only = yes)", 19, "manual-guide",
				"Add this machine's active interface to 'interfaces' in /etc/samba/smb.conf (or turn 'bind interfaces only' off), then: sudo smbcontrol smbd reload-config"))
		}
	}
	if l.r.Has("pdbedit") {
		po, _ := l.r.Run(ctx, "pdbedit", "-L")
		have := map[string]bool{}
		for _, u := range parsePdbedit(string(po)) {
			have[strings.ToLower(u)] = true
		}
		needsLogin := false
		for _, sh := range shares {
			if skipShare(sh) || isYes(sh.P["guest ok"], false) {
				continue
			}
			needsLogin = true
			for _, vu := range splitList(sh.P["valid users"]) {
				if strings.HasPrefix(vu, "@") || strings.HasPrefix(vu, "+") || strings.HasPrefix(vu, "&") {
					continue
				}
				if !have[strings.ToLower(vu)] {
					out = append(out, mkf("smbuser-"+sh.Name+"-"+vu, model.SevFail, "'"+vu+"' is allowed on share '"+sh.Name+"' but has no Samba password",
						"Samba keeps its own password list. A Linux account only works over the network after it has been added to it.", 17, "manual-guide",
						"Run: sudo smbpasswd -a "+vu+"   (the Linux account must already exist)"))
				}
			}
		}
		if needsLogin && len(have) == 0 {
			out = append(out, mkf("no-smbusers", model.SevFail, "Samba has no users, so nobody can log in",
				"The shares require a login, but no Samba password has been set for any account.", 17, "manual-guide",
				"Run: sudo smbpasswd -a <your-linux-username>"))
		}
	}
	if l.r.Has("getenforce") {
		if eo, _ := l.r.Run(ctx, "getenforce"); strings.Contains(string(eo), "Enforcing") {
			bo, _ := l.r.Run(ctx, "getsebool", "samba_export_all_rw")
			if !parseSebool(string(bo)) {
				for _, sh := range shares {
					if skipShare(sh) || sh.P["path"] == "" {
						continue
					}
					lo, _ := l.r.Run(ctx, "ls", "-Zd", sh.P["path"])
					if len(lo) > 0 && !parseSELinuxShareLabelOK(string(lo)) {
						out = append(out, mkf("selinux-"+sh.Name, model.SevWarn, "SELinux may block Samba from using '"+sh.Name+"'",
							"SELinux is enforcing and the folder "+sh.P["path"]+" does not carry the Samba label.", 24, "manual-guide",
							"Run: sudo semanage fcontext -a -t samba_share_t '"+sh.P["path"]+"(/.*)?' && sudo restorecon -R "+sh.P["path"]+"   (or: sudo setsebool -P samba_export_all_rw on)"))
					}
				}
			}
		}
	}
	if !strings.Contains(global["log level"], "auth_audit") {
		out = append(out, mkf("auth-log-off", model.SevInfo, "Samba is not recording logins",
			"Without this, refused logins (wrong password, unknown user) leave no trace and the Activity page stays empty.", 70, "manual-guide",
			"Add to the [global] section of /etc/samba/smb.conf:\n    log level = 1 auth_audit:3 auth_json_audit:3\nthen run: sudo smbcontrol smbd reload-config"))
	}
	return out
}

func (l *Linux) History(ctx context.Context, days int) ([]model.LogonEvent, error) {
	since := time.Now().Add(-time.Duration(days) * 24 * time.Hour)
	files, _ := filepath.Glob(l.logGlob)
	var all []model.LogonEvent
	for _, p := range files {
		if fi, err := os.Stat(p); err != nil || fi.ModTime().Before(since) {
			continue
		}
		all = append(all, parseSambaAuthLog(tailFile(p, 4<<20), since, time.Local)...)
	}
	sort.Slice(all, func(i, j int) bool { return all[i].Time.After(all[j].Time) })
	return all, nil
}

func (l *Linux) Sessions(ctx context.Context) ([]model.Session, []model.OpenFile, error) {
	out, err := l.r.Run(ctx, "smbstatus", "-j")
	if len(out) == 0 {
		if !osx.IsAdmin() {
			return nil, nil, model.ErrNeedsFullAccess
		}
		return nil, nil, fmt.Errorf("smbstatus failed (is Samba 4.13 or newer installed?): %v", err)
	}
	lookup := func(uid int) string {
		if u, err := user.LookupId(strconv.Itoa(uid)); err == nil {
			return u.Username
		}
		return ""
	}
	sessions, files, pids, perr := parseSmbstatus(out, time.Now(), parseARP(readFileString(l.procDir+"/net/arp")), lookup)
	if perr != nil {
		return nil, nil, perr
	}
	l.mu.Lock()
	l.pids = pids
	l.mu.Unlock()
	return sessions, files, nil
}

func (l *Linux) Disconnect(ctx context.Context, sessionID string) error {
	l.mu.Lock()
	pid := l.pids[sessionID]
	l.mu.Unlock()
	if pid == "" {
		return fmt.Errorf("unknown session - refresh the list and try again")
	}
	if _, err := l.r.Run(ctx, "kill", "-TERM", pid); err != nil {
		return err
	}
	ActionLog("DISCONNECT session " + sessionID + " (smbd process " + pid + ")")
	return nil
}

func lookupUnixUser(name string) (uid int, gids []int, groups []string, ok bool) {
	u, err := user.Lookup(name)
	if err != nil {
		return
	}
	uid, _ = strconv.Atoi(u.Uid)
	ids, _ := u.GroupIds()
	for _, g := range ids {
		if n, e := strconv.Atoi(g); e == nil {
			gids = append(gids, n)
		}
		if gr, e := user.LookupGroupId(g); e == nil {
			groups = append(groups, gr.Name)
		}
	}
	return uid, gids, groups, true
}

func (l *Linux) Access(ctx context.Context, userName string) ([]model.ShareAccess, string, error) {
	_, shares, err := l.config(ctx)
	if err != nil {
		return nil, "", err
	}
	u := stripDomain(userName)
	uid, gids, groups, known := lookupUnixUser(u)
	var out []model.ShareAccess
	for _, sh := range shares {
		if skipShare(sh) {
			continue
		}
		sl := sambaShareLevel(sh.P, u, groups)
		euid, egids := uid, gids
		if fu := sh.P["force user"]; fu != "" {
			if id, g, _, ok := lookupUnixUser(fu); ok {
				euid, egids = id, g
			}
		}
		if fg := sh.P["force group"]; fg != "" {
			if gr, e := user.LookupGroup(fg); e == nil {
				if n, e2 := strconv.Atoi(gr.Gid); e2 == nil {
					egids = append(append([]int{}, egids...), n)
				}
			}
		}
		pl := 0
		if fi, e := os.Stat(sh.P["path"]); e == nil {
			if fuid, fgid, ok := fileOwner(fi); ok {
				inGroup := false
				for _, g := range egids {
					if g == fgid {
						inGroup = true
					}
				}
				pl = posixLevel(fi.Mode(), fi.IsDir(), (known || sh.P["force user"] != "") && euid == fuid, inGroup)
			}
		}
		eff := sl
		if pl < eff {
			eff = pl
		}
		out = append(out, model.ShareAccess{Share: sh.Name, Path: sh.P["path"], SharePerm: levelName(sl), FolderPerm: levelName(pl), Effective: levelName(eff)})
	}
	return out, "Estimate from the Samba share settings and the Unix permissions of each shared folder. ACLs, nested groups and parent-folder permissions are not evaluated.", nil
}

func (l *Linux) PlanFix(id, arg string) (model.FixPlan, bool) {
	l.mu.Lock()
	fw := l.fw
	l.mu.Unlock()
	switch id {
	case "start-server":
		return model.FixPlan{Title: "Start the Samba service and start it automatically at boot",
			Commands: []string{"systemctl enable --now " + l.unit(context.Background())}}, true
	case "allow-smb-firewall":
		switch fw.Name {
		case "ufw":
			return model.FixPlan{Title: "Let Samba through ufw, for your local network only",
				Commands: []string{"ufw allow from " + fw.Subnet + " to any app Samba"},
				Warning:  "Only machines on " + fw.Subnet + " will be able to reach file sharing."}, true
		case "firewalld":
			return model.FixPlan{Title: "Let Samba through firewalld (zone " + fw.Zone + ")",
				Commands: []string{"firewall-cmd --permanent --zone=" + fw.Zone + " --add-service=samba", "firewall-cmd --reload"},
				Warning:  "This allows file sharing from everything that can reach the '" + fw.Zone + "' zone."}, true
		}
	}
	return model.FixPlan{}, false
}

func (l *Linux) ApplyFix(ctx context.Context, id, arg string) (string, error) {
	plan, ok := l.PlanFix(id, arg)
	if !ok {
		return "", fmt.Errorf("there is no automatic fix for this on this system - follow the written steps instead")
	}
	l.mu.Lock()
	fw := l.fw
	l.mu.Unlock()
	var err error
	switch id {
	case "start-server":
		_, err = l.r.Run(ctx, "systemctl", "enable", "--now", l.unit(ctx))
	case "allow-smb-firewall":
		if fw.Name == "ufw" {
			_, err = l.r.Run(ctx, "ufw", "allow", "from", fw.Subnet, "to", "any", "app", "Samba")
		} else if _, err = l.r.Run(ctx, "firewall-cmd", "--permanent", "--zone="+fw.Zone, "--add-service=samba"); err == nil {
			_, err = l.r.Run(ctx, "firewall-cmd", "--reload")
		}
	}
	if err != nil {
		ActionLog("FIX FAIL " + id + ": " + err.Error())
		return "", err
	}
	ActionLog("FIX OK   " + id + ": " + plan.Title)
	return plan.Title + " - done.", nil
}

func (l *Linux) StartTrace(ctx context.Context) (Trace, error) {
	if t, err := startPacketCapture(); err == nil {
		return t, nil
	}
	if l.r.Has("tcpdump") {
		return startTcpdumpTrace(ctx, "tcpdump", "any")
	}
	return nil, fmt.Errorf("cannot capture network traffic: run as root (sudo), or install tcpdump")
}

func (l *Linux) WizardPlan(name, path, user string) model.FixPlan {
	if name == "" {
		name = "shared"
	}
	if path == "" {
		path = "/srv/shared"
	}
	if user == "" {
		user = "smbuser"
	}
	return model.FixPlan{
		Title: "Share '" + path + "' as '" + name + "' for one user only (Samba)",
		Commands: []string{
			"sudo apt install samba        # Fedora: sudo dnf install samba",
			"sudo useradd -M -s /usr/sbin/nologin " + shq(user) + "        # skip if the account exists",
			"sudo smbpasswd -a " + shq(user) + "        # sets the network password",
			"sudo mkdir -p " + shq(path) + " && sudo chown " + shq(user) + ": " + shq(path) + " && sudo chmod 750 " + shq(path),
			"sudo tee -a /etc/samba/smb.conf >/dev/null <<'EOF'\n[" + name + "]\n   path = " + path + "\n   valid users = " + user + "\n   read only = no\n   guest ok = no\n   browseable = yes\nEOF",
			"testparm -s        # check the file for mistakes",
			"sudo systemctl enable --now smbd && sudo smbcontrol smbd reload-config",
			"sudo ufw allow from 192.168.1.0/24 to any app Samba        # adjust to your network; firewalld: firewall-cmd --permanent --add-service=samba",
		},
		Warning: "Review each line before running it. Nothing here is run by this tool.",
	}
}
