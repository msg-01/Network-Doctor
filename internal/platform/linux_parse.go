package platform

import (
	"encoding/json"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"networkdoctor/internal/model"
)

// ---------- /proc ----------

// parseListening reports whether something listens on the given TCP port (/proc/net/tcp and tcp6 format).
func parseListening(procNetTCP string, port int) bool {
	want := fmt.Sprintf(":%04X", port)
	for _, line := range strings.Split(procNetTCP, "\n") {
		f := strings.Fields(line)
		if len(f) > 3 && strings.HasSuffix(strings.ToUpper(f[1]), want) && f[3] == "0A" {
			return true
		}
	}
	return false
}

// parseRouteGateways maps interface -> default gateway from /proc/net/route.
func parseRouteGateways(procNetRoute string) map[string]string {
	gw := map[string]string{}
	for _, line := range strings.Split(procNetRoute, "\n")[1:] {
		f := strings.Fields(line)
		if len(f) < 8 || f[1] != "00000000" || f[7] != "00000000" {
			continue
		}
		v, err := strconv.ParseUint(f[2], 16, 32)
		if err != nil || v == 0 {
			continue
		}
		gw[f[0]] = fmt.Sprintf("%d.%d.%d.%d", v&0xff, (v>>8)&0xff, (v>>16)&0xff, (v>>24)&0xff)
	}
	return gw
}

// parseARP maps IP -> MAC from /proc/net/arp.
func parseARP(procNetARP string) map[string]string {
	m := map[string]string{}
	lines := strings.Split(procNetARP, "\n")
	for i := 1; i < len(lines); i++ {
		f := strings.Fields(lines[i])
		if len(f) >= 4 && f[3] != "00:00:00:00:00:00" {
			m[f[0]] = f[3]
		}
	}
	return m
}

// processRunning reports whether a process with this exact name exists (reads /proc/<pid>/comm).
func processRunning(procDir, name string) bool {
	ents, err := os.ReadDir(procDir)
	if err != nil {
		return false
	}
	for _, e := range ents {
		if _, err := strconv.Atoi(e.Name()); err != nil {
			continue
		}
		if b, err := os.ReadFile(filepath.Join(procDir, e.Name(), "comm")); err == nil && strings.TrimSpace(string(b)) == name {
			return true
		}
	}
	return false
}

// ---------- Samba configuration (testparm -s) ----------

type sambaShare struct {
	Name string
	P    map[string]string
}

func normKey(k string) string { return strings.ToLower(strings.Join(strings.Fields(k), " ")) }

func isYes(v string, def bool) bool {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "yes", "true", "1", "on":
		return true
	case "no", "false", "0", "off":
		return false
	}
	return def
}

// parseTestparm reads "testparm -s" output into the [global] map and the shares.
func parseTestparm(text string) (map[string]string, []sambaShare) {
	global := map[string]string{}
	var shares []sambaShare
	var cur map[string]string
	for _, raw := range strings.Split(text, "\n") {
		line := strings.TrimSpace(raw)
		if line == "" || line[0] == '#' || line[0] == ';' {
			continue
		}
		if line[0] == '[' && strings.HasSuffix(line, "]") {
			name := line[1 : len(line)-1]
			if strings.EqualFold(name, "global") {
				cur = global
			} else {
				shares = append(shares, sambaShare{Name: name, P: map[string]string{}})
				cur = shares[len(shares)-1].P
			}
			continue
		}
		i := strings.Index(line, "=")
		if i < 0 || cur == nil {
			continue
		}
		k, v := normKey(line[:i]), strings.TrimSpace(line[i+1:])
		switch k {
		case "writeable", "write ok", "writable":
			if isYes(v, false) {
				cur["read only"] = "no"
			} else {
				cur["read only"] = "yes"
			}
			continue
		case "public":
			k = "guest ok"
		case "browsable":
			k = "browseable"
		}
		cur[k] = v
	}
	return global, shares
}

func inUserList(list, user string, groups []string) bool {
	for _, e := range splitList(list) {
		e = strings.TrimLeft(e, "+&")
		if strings.HasPrefix(e, "@") {
			for _, g := range groups {
				if strings.EqualFold(g, e[1:]) {
					return true
				}
			}
			continue
		}
		if strings.EqualFold(e, user) {
			return true
		}
	}
	return false
}

// sambaShareLevel is the share-level permission (0 none, 1 read, 2 change) for a user.
func sambaShareLevel(p map[string]string, user string, groups []string) int {
	if !isYes(p["available"], true) {
		return 0
	}
	if inUserList(p["invalid users"], user, groups) {
		return 0
	}
	if vu := p["valid users"]; vu != "" && !inUserList(vu, user, groups) {
		return 0
	}
	lvl := 2
	if isYes(p["read only"], true) {
		lvl = 1
	}
	if inUserList(p["write list"], user, groups) {
		lvl = 2
	}
	if inUserList(p["read list"], user, groups) {
		lvl = 1
	}
	return lvl
}

// posixLevel turns a Unix mode into 0 none / 1 read / 2 change for a user (owner, group member or other).
func posixLevel(mode os.FileMode, isDir, owner, inGroup bool) int {
	shift := uint(0)
	if owner {
		shift = 6
	} else if inGroup {
		shift = 3
	}
	bits := (uint32(mode.Perm()) >> shift) & 7
	r, w, x := bits&4 != 0, bits&2 != 0, bits&1 != 0
	if isDir && !x {
		return 0
	}
	switch {
	case r && w:
		return 2
	case r:
		return 1
	}
	return 0
}

func hostsAllowMatches(list, ip string) bool {
	addr, err := netip.ParseAddr(ip)
	if err != nil {
		return true
	}
	for _, e := range splitList(list) {
		switch {
		case strings.EqualFold(e, "ALL"):
			return true
		case strings.EqualFold(e, "EXCEPT"):
			return true // can't evaluate exceptions: don't claim a mismatch
		case strings.Contains(e, "/"):
			if p, err := netip.ParsePrefix(e); err == nil && p.Contains(addr) {
				return true
			}
			if _, n, err := net.ParseCIDR(e); err == nil && n.Contains(net.ParseIP(ip)) {
				return true
			}
		case strings.HasSuffix(e, "."):
			if strings.HasPrefix(ip+".", e) {
				return true
			}
		default:
			if e == ip {
				return true
			}
		}
	}
	return false
}

// ---------- smbstatus -j ----------

type ssID struct {
	PID string `json:"pid"`
}
type ssDegree struct {
	Cipher string `json:"cipher"`
	Degree string `json:"degree"`
}
type ssSession struct {
	SessionID     string   `json:"session_id"`
	ServerID      ssID     `json:"server_id"`
	UID           int      `json:"uid"`
	Username      string   `json:"username"`
	RemoteMachine string   `json:"remote_machine"`
	Hostname      string   `json:"hostname"`
	Dialect       string   `json:"session_dialect"`
	Encryption    ssDegree `json:"encryption"`
	Signing       ssDegree `json:"signing"`
}
type ssTcon struct {
	Service     string `json:"service"`
	ConnectedAt string `json:"connected_at"`
	SessionID   string `json:"session_id"`
}
type ssOpen struct {
	ServerID ssID `json:"server_id"`
	UID      int  `json:"uid"`
}
type ssFile struct {
	ServicePath string            `json:"service_path"`
	Filename    string            `json:"filename"`
	Opens       map[string]ssOpen `json:"opens"`
}
type ssStatus struct {
	Sessions  map[string]ssSession `json:"sessions"`
	Tcons     map[string]ssTcon    `json:"tcons"`
	OpenFiles map[string]ssFile    `json:"open_files"`
}

// parseSmbstatus converts "smbstatus -j" into sessions and open files.
// pids maps session id -> the smbd process serving it (used to disconnect).
func parseSmbstatus(data []byte, now time.Time, arp map[string]string, lookupUID func(int) string) ([]model.Session, []model.OpenFile, map[string]string, error) {
	var st ssStatus
	if err := json.Unmarshal(data, &st); err != nil {
		return nil, nil, nil, err
	}
	pids := map[string]string{}
	byPID := map[string]ssSession{}
	opensByPID := map[string]int{}
	var files []model.OpenFile
	ids := make([]string, 0, len(st.OpenFiles))
	for k := range st.OpenFiles {
		ids = append(ids, k)
	}
	sort.Strings(ids)
	for _, sess := range st.Sessions {
		byPID[sess.ServerID.PID] = sess
	}
	for _, k := range ids {
		f := st.OpenFiles[k]
		oks := make([]string, 0, len(f.Opens))
		for ok := range f.Opens {
			oks = append(oks, ok)
		}
		sort.Strings(oks)
		for _, ok := range oks {
			o := f.Opens[ok]
			opensByPID[o.ServerID.PID]++
			sess := byPID[o.ServerID.PID]
			user, client := sess.Username, hostIP(sess.Hostname)
			if user == "" && lookupUID != nil {
				user = lookupUID(o.UID)
			}
			files = append(files, model.OpenFile{ID: ok, SessionID: sess.SessionID, User: user, Client: client, Path: path.Join(f.ServicePath, f.Filename)}) // smbstatus gives Linux paths: join them with "/" on every system
		}
	}
	connected := map[string]time.Time{}
	for _, t := range st.Tcons {
		if ts, err := time.Parse(time.RFC3339Nano, t.ConnectedAt); err == nil {
			if old, ok := connected[t.SessionID]; !ok || ts.Before(old) {
				connected[t.SessionID] = ts
			}
		}
	}
	var sessions []model.Session
	for _, s := range st.Sessions {
		ip := hostIP(s.Hostname)
		if ip == "" {
			ip = s.RemoteMachine
		}
		sess := model.Session{ID: s.SessionID, Client: ip, User: s.Username, Protocol: s.Dialect,
			Opens: opensByPID[s.ServerID.PID], Signed: degree(s.Signing), Encrypted: degree(s.Encryption), MAC: arp[ip]}
		if net.ParseIP(s.RemoteMachine) == nil {
			sess.Device = s.RemoteMachine
		}
		if ts, ok := connected[s.SessionID]; ok {
			sess.ConnectedSec = int64(now.Sub(ts).Seconds())
		}
		switch {
		case s.Username == "nobody" || s.Username == "guest" || s.Username == "":
			sess.Kind = "GUEST - no password"
		case sess.MAC != "" && privateMAC(sess.MAC):
			sess.Kind = "Phone/tablet-like (private MAC)"
		}
		pids[s.SessionID] = s.ServerID.PID
		sessions = append(sessions, sess)
	}
	sort.Slice(sessions, func(i, j int) bool { return sessions[i].ConnectedSec > sessions[j].ConnectedSec })
	return sessions, files, pids, nil
}

func degree(d ssDegree) string {
	if d.Degree == "" || d.Degree == "none" {
		return "no"
	}
	return d.Degree
}

// privateMAC mirrors core.IsPrivateMAC (kept local so platform does not import core).
func privateMAC(mac string) bool {
	h := strings.NewReplacer(":", "", "-", "").Replace(mac)
	if len(h) < 2 {
		return false
	}
	v, err := strconv.ParseUint(h[:2], 16, 8)
	return err == nil && v&2 != 0
}

// ---------- Samba authentication log ----------

var authRe = regexp.MustCompile(`Auth: \[([^\]]*)\] user \[([^\]]*)\]\\\[([^\]]*)\] at \[([^\]]*)\] with \[([^\]]*)\] status \[([^\]]*)\] workstation \[([^\]]*)\] remote host \[([^\]]*)\]`)

func sambaReason(status string) string {
	switch strings.TrimPrefix(status, "NT_STATUS_") {
	case "WRONG_PASSWORD":
		return "wrong password"
	case "NO_SUCH_USER":
		return "username does not exist"
	case "LOGON_FAILURE":
		return "username or password rejected"
	case "ACCOUNT_DISABLED":
		return "account disabled"
	case "ACCOUNT_LOCKED_OUT":
		return "account locked out"
	case "PASSWORD_EXPIRED", "PASSWORD_MUST_CHANGE":
		return "password expired"
	case "ACCOUNT_RESTRICTION":
		return "account restriction (for example a blank password is not allowed)"
	case "LOGON_TYPE_NOT_GRANTED":
		return "user is not allowed to log in over the network"
	}
	return "failure: " + strings.ToLower(strings.TrimPrefix(status, "NT_STATUS_"))
}

// parseSambaAuthLog extracts logins from "Auth:" lines (written when auth_audit logging is on).
func parseSambaAuthLog(text string, since time.Time, loc *time.Location) []model.LogonEvent {
	var out []model.LogonEvent
	for _, line := range strings.Split(text, "\n") {
		m := authRe.FindStringSubmatch(line)
		if m == nil {
			continue
		}
		ts := strings.TrimSpace(m[4])
		if i := strings.LastIndex(ts, " "); i > 0 {
			ts = ts[:i] // drop the zone abbreviation; Samba prints server-local time
		}
		t, err := time.ParseInLocation("Mon, 02 Jan 2006 15:04:05.999999", ts, loc)
		if err != nil || t.Before(since) {
			continue
		}
		ev := model.LogonEvent{Time: t, User: m[2] + `\` + m[3], From: hostIP(m[8]), Auth: m[5]}
		if ws := m[7]; ws != "(null)" {
			ev.Device = ws
		}
		if m[6] == "NT_STATUS_OK" {
			ev.Result = "Success"
			if m[3] == "" || strings.EqualFold(m[3], "guest") || strings.EqualFold(m[3], "nobody") {
				ev.Reason = "Guest login - no password needed"
			}
		} else {
			ev.Result = "FAILED"
			ev.Reason = sambaReason(m[6])
		}
		out = append(out, ev)
	}
	return out
}

// ---------- firewalls ----------

var ufwAllowRe = regexp.MustCompile(`(?i)^(samba\b|\S*\b445\b\S*)(\s+\(v6\))?\s+ALLOW`)

// parseUfwStatus returns whether ufw is active and whether it lets Samba in.
func parseUfwStatus(out string) (active, allows bool) {
	for _, line := range strings.Split(out, "\n") {
		l := strings.TrimSpace(line)
		if strings.HasPrefix(strings.ToLower(l), "status:") {
			active = strings.Contains(strings.ToLower(l), "active") && !strings.Contains(strings.ToLower(l), "inactive")
		}
		if ufwAllowRe.MatchString(l) {
			allows = true
		}
	}
	return
}

// parseFirewalldZones maps interface -> zone from "firewall-cmd --get-active-zones".
func parseFirewalldZones(out string) map[string]string {
	m := map[string]string{}
	zone := ""
	for _, line := range strings.Split(out, "\n") {
		if strings.TrimSpace(line) == "" {
			continue
		}
		if !strings.HasPrefix(line, " ") && !strings.HasPrefix(line, "\t") {
			zone = strings.TrimSpace(line)
			continue
		}
		if t := strings.TrimSpace(line); strings.HasPrefix(t, "interfaces:") {
			for _, i := range strings.Fields(strings.TrimPrefix(t, "interfaces:")) {
				m[i] = zone
			}
		}
	}
	return m
}

func firewalldZoneAllows(services, ports string) bool {
	return strings.Contains(" "+services+" ", " samba ") || strings.Contains(ports, "445/tcp")
}

// parseIptablesInput: nil = cannot tell (custom chains), otherwise whether INPUT lets port 445 in.
func parseIptablesInput(out string) *bool {
	policyAccept := true
	allowed := false
	for _, line := range strings.Split(out, "\n") {
		l := strings.TrimSpace(line)
		switch {
		case strings.HasPrefix(l, "-P INPUT"):
			policyAccept = strings.HasSuffix(l, "ACCEPT")
		case strings.HasPrefix(l, "-A INPUT"):
			target := ""
			if i := strings.Index(l, " -j "); i >= 0 {
				target = strings.Fields(l[i+4:])[0]
			}
			switch target {
			case "ACCEPT":
				if !strings.Contains(l, "--dport") && !strings.Contains(l, "--dports") && !strings.Contains(l, "-p ") && !strings.Contains(l, "--state") && !strings.Contains(l, "--ctstate") && !strings.Contains(l, "-i lo") {
					allowed = true
				}
				if (strings.Contains(l, "--dport 445") || strings.Contains(l, "445")) && strings.Contains(l, "-p tcp") {
					allowed = true
				}
			case "DROP", "REJECT", "LOG", "RETURN", "":
			default:
				return nil // jumps into a custom chain: can't evaluate here
			}
		}
	}
	return model.Bool(policyAccept || allowed)
}

var nftAcceptRe = regexp.MustCompile(`dport[^\n]*\b445\b[^\n]*accept`)

// parseNftRuleset: nil = cannot tell, else whether the input hook lets port 445 in.
func parseNftRuleset(out string) *bool {
	lines := strings.Split(out, "\n")
	for i := 0; i < len(lines); i++ {
		if strings.Contains(lines[i], "hook input") && strings.Contains(lines[i], "policy drop") {
			block := ""
			for j := i + 1; j < len(lines) && strings.TrimSpace(lines[j]) != "}"; j++ {
				block += lines[j] + "\n"
			}
			if strings.Contains(block, "jump ") || strings.Contains(block, "goto ") {
				return nil
			}
			return model.Bool(nftAcceptRe.MatchString(block))
		}
	}
	return model.Bool(true)
}

// ---------- SELinux / accounts ----------

func parseSELinuxShareLabelOK(lsZ string) bool {
	return strings.Contains(lsZ, "samba_share_t") || strings.Contains(lsZ, "public_content") || strings.Contains(lsZ, "user_home")
}

func parseSebool(out string) bool { return strings.Contains(out, "--> on") }

func parsePdbedit(out string) []string {
	var users []string
	for _, l := range strings.Split(out, "\n") {
		if i := strings.Index(l, ":"); i > 0 {
			users = append(users, l[:i])
		}
	}
	return users
}
