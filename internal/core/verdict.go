package core

import (
	"fmt"
	"sort"
	"strings"

	"networkdoctor/internal/model"
)

// TraceVerdict explains the result of the guided test: where on its way to the
// file-sharing service did the device's connection stop?
func TraceVerdict(t model.TraceResult, clientIP string, f *model.Facts) model.Verdict {
	var cand []model.TraceSource
	for _, s := range t.Sources {
		if !IsLoopback(s.IP) {
			cand = append(cand, s)
		}
	}
	sort.Slice(cand, func(i, j int) bool { return cand[i].Attempts > cand[j].Attempts })

	var src *model.TraceSource
	var others []string
	for i := range cand {
		switch {
		case clientIP != "" && cand[i].IP == clientIP:
			src = &cand[i]
		case clientIP == "" && src == nil:
			src = &cand[i]
		default:
			others = append(others, cand[i].IP)
		}
	}
	who := clientIP
	if who == "" {
		who = "the device"
	}

	if src == nil {
		text := fmt.Sprintf("During the test no connection request arrived from %s.", who)
		if len(others) > 0 {
			text += " Other addresses that did reach this machine: " + strings.Join(others, ", ") + "."
		}
		mine := ""
		if f != nil {
			var ips []string
			for _, n := range f.Networks {
				if n.Primary {
					ips = append(ips, n.IPv4)
				}
			}
			if len(ips) > 0 {
				mine = " This machine's address is " + strings.Join(ips, " / ") + " - the device must use exactly that."
			}
		}
		return model.Verdict{Level: model.SevWarn, Kind: "silent", Title: "Nothing reached this machine",
			Text: text,
			Next: "The problem is before this machine, not on it." + mine + " Check: the address saved in the device's app; that the device is on the same Wi-Fi network (not mobile data, a guest network, another band that the router isolates, or a VPN); and whether the router has client/AP isolation turned on."}
	}

	if src.Blocked > 0 && src.Answered == 0 {
		return model.Verdict{Level: model.SevFail, Kind: "blocked", Title: "The device reached this machine but was blocked",
			Text: fmt.Sprintf("%s tried %d time(s). Every attempt was refused before any password was checked.", src.IP, src.Attempts),
			Next: blockedCause(f)}
	}
	if src.Answered > 0 && src.Blocked == 0 {
		return model.Verdict{Level: model.SevOK, Kind: "accepted", Title: "The connection was accepted - the network and firewall are fine",
			Text: fmt.Sprintf("%s reached this machine %d time(s) and the connection was accepted.", src.IP, src.Attempts),
			Next: "If the device still cannot open the share, the problem is the login or the permissions: look at the Activity page for refused logins, re-check the username and password in the app, and check the share permissions (Folders page)."}
	}
	if src.Blocked > 0 && src.Answered > 0 {
		return model.Verdict{Level: model.SevWarn, Kind: "mixed", Title: "Some attempts were blocked, some accepted",
			Text: fmt.Sprintf("%s: %d attempt(s), %d accepted, %d blocked.", src.IP, src.Attempts, src.Answered, src.Blocked),
			Next: blockedCause(f)}
	}
	text := fmt.Sprintf("%s's connection request arrived %d time(s) but this machine never replied.", src.IP, src.Attempts)
	next := "Either a firewall is silently dropping the request, or nothing is listening for file sharing."
	if f != nil {
		if f.ServiceRunning != nil && !*f.ServiceRunning {
			next = "The file-sharing service is not running - start it (see the Check page)."
		} else if f.Listening != nil && !*f.Listening {
			next = "The service is not listening on port 445 - restart it or reboot."
		} else {
			next = blockedCause(f)
		}
	}
	return model.Verdict{Level: model.SevFail, Kind: "unanswered", Title: "The request arrived but was never answered", Text: text, Next: next}
}

// blockedCause names the most likely blocker using what the diagnosis already knows.
func blockedCause(f *model.Facts) string {
	if f == nil {
		return "A firewall or security program is refusing the connection. Run the Check page for the likely culprit."
	}
	if len(f.ThirdPartyDeny) > 0 {
		var ps []string
		seen := map[string]bool{}
		for _, d := range f.ThirdPartyDeny {
			if !seen[d.Provider] {
				seen[d.Provider] = true
				ps = append(ps, d.Provider)
			}
		}
		net := ""
		for _, n := range f.Networks {
			if n.Primary {
				net = n.Profile
				break
			}
		}
		return "Your security software (" + strings.Join(ps, ", ") + ") is the blocker. " + ThirdPartyAdvice(ps, net)
	}
	for _, n := range f.Networks {
		if n.Primary && n.SMBAllowed != nil && !*n.SMBAllowed {
			return "The operating system's firewall has no rule allowing file sharing on '" + n.Name + "'. Use the fix on the Check page."
		}
	}
	return "A firewall or security program is refusing the connection. Check any security suite's firewall settings for this network, and run the Check page."
}
