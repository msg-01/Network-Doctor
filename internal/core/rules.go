package core

import (
	"fmt"
	"sort"
	"strings"
	"time"

	"networkdoctor/internal/model"
)

func mk(id, sev, title, detail string, prio int, fixID, fixArg, fixText string) model.Finding {
	return model.Finding{ID: id, Severity: sev, Title: title, Detail: detail, Priority: prio, FixID: fixID, FixArg: fixArg, FixText: fixText}
}

var sevRank = map[string]int{model.SevFail: 3, model.SevWarn: 2, model.SevInfo: 1, model.SevOK: 0}

// Risks lists why a share is open wider than it needs to be.
func Risks(s model.Share, guestEnabled bool) []string {
	var r []string
	if s.WholeDrive {
		r = append(r, "shares an entire drive / the whole system")
	}
	if s.ProfilesRoot {
		r = append(r, "shares every user's home folder")
	}
	if s.OpenToEveryone {
		r = append(r, "anyone on the network can open it ('Everyone' / guest access)")
	}
	if s.EveryoneCanWrite {
		r = append(r, "anyone who can open it can also change or delete files")
	}
	if s.OpenToEveryone && (guestEnabled || s.GuestAccess) {
		r = append(r, "a device can get in without any password")
	}
	return r
}

func primary(f model.Facts) []model.Network {
	var p []model.Network
	for _, n := range f.Networks {
		if n.Primary {
			p = append(p, n)
		}
	}
	return p
}

// Diagnose turns facts into findings, most likely root cause first.
func Diagnose(f model.Facts) []model.Finding {
	var out []model.Finding
	add := func(x model.Finding) { out = append(out, x) }
	prim := primary(f)

	if !f.Privileged {
		add(mk("admin", model.SevInfo, "Not running with administrator rights",
			"Logs, the connection list and fixes need administrator rights, so this result is incomplete.", 5, "", "",
			"Press 'Unlock full access' (the button at the top of the page, or in Settings) and approve the system's prompt."))
	}

	// --- service / listener ---
	svc := f.ServiceName
	if svc == "" {
		svc = "file-sharing service"
	}
	if f.ServiceRunning != nil && !*f.ServiceRunning {
		add(mk("server", model.SevFail, "The file-sharing service ("+svc+") is not running",
			"While it is stopped nothing on this machine can answer file-sharing requests.", 10, "start-server", "",
			"Start the service and set it to start automatically."))
	} else if f.ServiceRunning != nil {
		add(mk("server", model.SevOK, "File-sharing service ("+svc+") is running", "", 100, "", "", ""))
	}

	// --- shares ---
	if f.SharesKnown {
		if len(f.Shares) == 0 {
			add(mk("noshares", model.SevFail, "No shared folders exist on this machine",
				"There is nothing for a device to open.", 12, "", "", "Share a folder first (the 'Share safely' page shows the exact steps for this system)."))
		}
		okShares := 0
		var names []string
		for _, s := range f.Shares {
			if !s.Exists {
				add(mk("path-"+s.Name, model.SevFail, "Shared folder '"+s.Name+"' points to a path that does not exist",
					"Path: "+s.Path+"\nThe drive may be missing, or the folder was renamed or deleted.", 13, "", "",
					"Restore the folder (or reconnect the drive), or re-create the share on the new path."))
			} else {
				okShares++
				names = append(names, s.Name)
			}
		}
		if okShares > 0 {
			add(mk("shares-ok", model.SevOK, "Shared folders found: "+strings.Join(names, ", "), "", 100, "", "", ""))
		}
	}
	if f.ServiceRunning != nil && *f.ServiceRunning && f.Listening != nil && !*f.Listening {
		add(mk("listen", model.SevFail, "Nothing is listening on TCP port 445",
			"The service runs but is not accepting connections (often right after a network adapter change).", 14, "", "",
			"Restart the file-sharing service or reboot the machine."))
	} else if f.Listening != nil && *f.Listening {
		add(mk("listen", model.SevOK, "The machine is listening for file-sharing connections (port 445)", "", 100, "", "", ""))
	}

	// --- network and the OS firewall ---
	// when nothing at all could be read (the collector itself failed) the network is not "down": we just do not know
	unreadable := len(f.Errors) > 0 && len(f.Networks) == 0 && f.ServiceRunning == nil && f.Listening == nil && !f.SharesKnown
	if len(prim) == 0 && !hasErr(f, "network") && !unreadable {
		add(mk("net-none", model.SevWarn, "This machine has no active network connection with a gateway",
			"Without a normal LAN or Wi-Fi connection no device can reach it.", 21, "", "", "Connect it to the same router as the device."))
	}
	for _, n := range prim {
		arg := n.Category
		if arg == "" {
			arg = n.Name
		}
		if n.SMBAllowed != nil && !*n.SMBAllowed {
			add(mk("fw-"+n.Name, model.SevFail, fmt.Sprintf("The firewall blocks file sharing on '%s'%s", n.Name, catSuffix(n)),
				"No firewall rule lets incoming file-sharing connections in on this network, so they are refused.", 20, "allow-smb-firewall", arg,
				"Allow file sharing through the firewall for this network."))
		} else if n.SMBAllowed != nil {
			add(mk("fw-"+n.Name, model.SevOK, fmt.Sprintf("The firewall allows file sharing on '%s'%s", n.Name, catSuffix(n)), "", 100, "", "", ""))
		}
		if n.Category == "Public" {
			extra := ""
			if len(f.SecuritySoftware) > 0 {
				extra = "\nSecurity software installed: " + strings.Join(f.SecuritySoftware, ", ") + ". Such programs often block file sharing on networks they consider Public."
			}
			add(mk("public-"+n.Name, model.SevWarn, fmt.Sprintf("Network '%s' is set to Public", orStr(n.Profile, n.Name)),
				"A network the OS has not seen before starts as Public. Public is meant for cafes and airports and is stricter than a home network."+extra,
				55, "net-private", n.Name, "Switch it to Private (only if this is a network you trust)."))
		}
	}
	for _, c := range f.NetChanges {
		if c.Kind == "IpChanged" {
			add(mk("ip-changed", model.SevWarn, "This machine got a new address since the last check",
				c.Text+"\nA device that saved the old address (for example in the My Files app) can no longer find it.", 22, "", "",
				"Change the saved address on the device to the new one. To stop it happening again, reserve an address for this machine in the router (DHCP reservation) or set a static IP."))
		} else if c.Kind == "NetworkJoined" {
			add(mk("net-joined", model.SevInfo, "This computer is on a different network than before", c.Text+"\nA phone must be on this same Wi-Fi / network to reach it, and must use the address shown on the Folders page.", 61, "", "", ""))
		} else {
			add(mk("net-renamed", model.SevInfo, "The OS sees this network as a new one", c.Text, 60, "", "", ""))
		}
	}

	// --- third-party firewall / security suite ---
	if len(f.ThirdPartyDeny) > 0 {
		seen := map[string]bool{}
		var providers, names []string
		for _, d := range f.ThirdPartyDeny {
			if !seen["p:"+d.Provider] {
				seen["p:"+d.Provider] = true
				providers = append(providers, d.Provider)
			}
			if !seen["n:"+d.Name] && len(names) < 4 {
				seen["n:"+d.Name] = true
				names = append(names, d.Name)
			}
		}
		anyPublic := false
		netName := ""
		for _, n := range prim {
			if n.Category == "Public" {
				anyPublic = true
			}
		}
		if len(prim) > 0 {
			netName = prim[0].Profile
		}
		sev := model.SevWarn
		if len(f.Blocked) > 0 || anyPublic {
			sev = model.SevFail
		}
		add(mk("thirdparty", sev, "The security software ("+strings.Join(providers, ", ")+") is set to deny incoming file sharing",
			"It has rules that refuse connections to port 445, usually applied to networks it classes as Public / untrusted.\nRules found:\n"+strings.Join(names, "\n"),
			15, "manual-guide", "", ThirdPartyAdvice(providers, netName)))
	}

	// --- blocked connections ---
	if len(f.Blocked) > 0 {
		type agg struct {
			n    int
			last time.Time
		}
		by := map[string]*agg{}
		for _, b := range f.Blocked {
			a := by[b.Source]
			if a == nil {
				a = &agg{}
				by[b.Source] = a
			}
			a.n++
			if b.Time.After(a.last) {
				a.last = b.Time
			}
		}
		var srcs []string
		for s := range by {
			srcs = append(srcs, s)
		}
		sort.Slice(srcs, func(i, j int) bool { return by[srcs[i]].n > by[srcs[j]].n })
		var lines []string
		for _, s := range srcs {
			lines = append(lines, fmt.Sprintf("%s: blocked %d time(s), latest %s", s, by[s].n, by[s].last.Local().Format("2006-01-02 15:04")))
		}
		add(mk("blocked", model.SevFail, fmt.Sprintf("Incoming file-sharing connections were blocked (%d in the last 24h)", len(f.Blocked)),
			"Devices that tried and were turned away:\n"+strings.Join(lines, "\n")+"\nThe connection is stopped before any password is checked.", 16, "", "",
			"See the finding about the firewall / security software. Once fixed, this list should stop growing."))
	} else if f.Privileged && f.BlockLogging != nil && !*f.BlockLogging {
		add(mk("audit-off", model.SevInfo, "Blocked connections are not being recorded",
			"The OS is not logging firewall blocks, so a blocked device would leave no trace.", 70, "enable-block-logging", "",
			"Turn on firewall block logging, try the device again, then run the diagnosis again (the Guided test does this for you)."))
	}

	// --- refused logins ---
	var fails []model.LogonEvent
	for _, l := range f.Logons {
		if l.Result == "FAILED" {
			fails = append(fails, l)
		}
	}
	if len(fails) > 0 {
		type key struct{ from, user, reason string }
		cnt := map[key]int{}
		var order []key
		for _, l := range fails {
			k := key{l.From, l.User, l.Reason}
			if cnt[k] == 0 {
				order = append(order, k)
			}
			cnt[k]++
		}
		sort.SliceStable(order, func(i, j int) bool { return cnt[order[i]] > cnt[order[j]] })
		var latest model.LogonEvent
		for _, l := range f.Logons {
			if l.Time.After(latest.Time) {
				latest = l
			}
		}
		sev := model.SevWarn
		if latest.Result == "FAILED" {
			sev = model.SevFail
		}
		var lines []string
		for i, k := range order {
			if i >= 5 {
				break
			}
			lines = append(lines, fmt.Sprintf("%dx  %s from %s: %s", cnt[k], k.user, k.from, k.reason))
		}
		add(mk("logon-fail", sev, fmt.Sprintf("Devices reached this machine but the login was refused (%d in the last 24h)", len(fails)),
			strings.Join(lines, "\n"), 30, "", "", LogonAdvice(order[0].reason)))
	}

	// --- the device side ---
	if f.ClientIP != "" {
		same := false
		for _, n := range prim {
			if InSubnet(f.ClientIP, n.IPv4, n.Prefix) {
				same = true
			}
		}
		if len(prim) > 0 && !same {
			var mine []string
			for _, n := range prim {
				mine = append(mine, fmt.Sprintf("%s/%d", n.IPv4, n.Prefix))
			}
			add(mk("client-subnet", model.SevFail, fmt.Sprintf("The device (%s) is on a different network than this machine", f.ClientIP),
				"This machine is on "+strings.Join(mine, ", ")+". Devices on different networks cannot reach each other's shares.", 25, "", "",
				"Put the device on the same Wi-Fi/router: not mobile data, not a guest network, not a VPN, and not a second router."))
		} else if same {
			add(mk("client-subnet", model.SevOK, fmt.Sprintf("The device (%s) is on the same network as this machine", f.ClientIP), "", 100, "", "", ""))
		}
		seen := false
		for _, l := range f.Logons {
			if l.From == f.ClientIP {
				seen = true
			}
		}
		for _, b := range f.Blocked {
			if b.Source == f.ClientIP {
				seen = true
			}
		}
		if !seen && f.Privileged {
			why := "Nothing from that address reached this machine in the last 24 hours (no blocked attempts, no logins)."
			if f.BlockLogging != nil && !*f.BlockLogging {
				why += "\nBlock logging is off, so blocked attempts would not show - use the Guided test, which turns it on while you try the device."
			}
			add(mk("client-silent", model.SevInfo, "No traffic from "+f.ClientIP+" was seen", why, 40, "", "",
				"Run the Guided test to watch live. If nothing arrives, check on the device: the saved address of this machine, that it is on the same Wi-Fi network, and that it is actually trying to connect."))
		}
	}

	// --- guest / exposure ---
	if f.GuestEnabled {
		add(mk("guest", model.SevWarn, "The Guest account is enabled",
			"With Guest on and a share open to everyone, any device on the network can read (and maybe change) that folder without a password.", 50,
			"disable-guest", "", "Set up a real username and password in the phone app first, then turn Guest off."))
	}
	for _, s := range f.Shares {
		if r := Risks(s, f.GuestEnabled); len(r) > 0 {
			add(mk("exposure-"+s.Name, model.SevWarn, "Share '"+s.Name+"' is open wider than it needs to be",
				"Folder: "+s.Path+"\n- "+strings.Join(r, "\n- "), 52, "", "",
				"Give access to a named user instead of everyone (the 'Share safely' page shows the exact steps for this system)."))
		}
	}

	for _, p := range f.PlatformFindings {
		add(p)
	}
	for _, e := range f.Errors {
		if unreadable {
			add(mk("collector", model.SevWarn, "Network Doctor could not read this computer's settings", e, 3, "", "",
				"Run Network Doctor again with full access. If it still fails, download the report from this page and send it."))
			continue
		}
		add(mk("collector", model.SevInfo, "A check could not run", e, 95, "", "", ""))
	}
	problem := false
	for _, x := range out {
		if x.Severity == model.SevFail || x.Severity == model.SevWarn {
			problem = true
		}
	}
	if !problem && len(f.Errors) == 0 && f.Privileged { // never claim "nothing is blocked" when the logs were not read
		add(mk("allok", model.SevOK, "No problems found on this machine",
			"File sharing is on, allowed through the firewall, and nothing is being blocked or refused.", 99, "", "", ""))
	}
	sort.SliceStable(out, func(i, j int) bool {
		if sevRank[out[i].Severity] != sevRank[out[j].Severity] {
			return sevRank[out[i].Severity] > sevRank[out[j].Severity]
		}
		return out[i].Priority < out[j].Priority
	})
	return out
}

func catSuffix(n model.Network) string {
	if n.Category == "" {
		return ""
	}
	return " (" + n.Category + " network)"
}

func orStr(a, b string) string {
	if a != "" {
		return a
	}
	return b
}

func hasErr(f model.Facts, prefix string) bool {
	for _, e := range f.Errors {
		if strings.HasPrefix(e, prefix+":") {
			return true
		}
	}
	return false
}

// RootCause picks the headline: the top failure, else the top warning, else "all clear".
func RootCause(fs []model.Finding) model.RootCause {
	best := func(sev string) *model.Finding {
		var top *model.Finding
		for i := range fs {
			if fs[i].Severity == sev && (top == nil || fs[i].Priority < top.Priority) {
				top = &fs[i]
			}
		}
		return top
	}
	if t := best(model.SevFail); t != nil {
		return model.RootCause{Level: model.SevFail, Text: "Most likely cause: " + t.Title, Finding: t}
	}
	if t := best(model.SevWarn); t != nil {
		if t.ID == "collector" {
			return model.RootCause{Level: model.SevWarn, Text: "The check could not run: " + t.Title, Finding: t}
		}
		return model.RootCause{Level: model.SevWarn, Text: "No hard failure found on this machine. Most suspicious: " + t.Title, Finding: t}
	}
	for i := range fs { // nothing wrong was found, but some checks did not run: say so instead of "all clear"
		if fs[i].ID == "admin" || fs[i].ID == "collector" {
			return model.RootCause{Level: model.SevInfo, Text: "No problem found, but some checks could not run: " + fs[i].Title, Finding: &fs[i]}
		}
	}
	return model.RootCause{Level: model.SevOK, Text: "Nothing wrong found on this machine. If a device still cannot connect, check the device itself: saved address, Wi-Fi network, username and password."}
}
