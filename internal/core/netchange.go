package core

import (
	"fmt"
	"regexp"
	"strings"

	"networkdoctor/internal/model"
)

var renamedRe = regexp.MustCompile(`^(.*?) \d+$`)

// CompareNetworks explains what changed between two snapshots: the usual
// reasons for "it worked yesterday" (new address, network seen as new).
func CompareNetworks(prev, cur []model.Network) []model.NetChange {
	var notes []model.NetChange
	if len(prev) == 0 || len(cur) == 0 {
		return notes
	}
	prevIPs := map[string]bool{}
	var pl, cl []string
	for _, n := range prev {
		prevIPs[n.IPv4] = true
		pl = append(pl, n.IPv4)
	}
	overlap := false
	for _, n := range cur {
		cl = append(cl, n.IPv4)
		if prevIPs[n.IPv4] {
			overlap = true
		}
	}
	if !overlap {
		// a new address in the SAME network (router gave another one) is a real problem for saved phone entries;
		// an address in a DIFFERENT network just means the computer was moved (a laptop on another Wi-Fi)
		sameNet := false
		for _, c := range cur {
			pre := c.Prefix
			if pre <= 0 {
				pre = 24 // unknown mask: a home network is nearly always a /24
			}
			for _, p := range prev {
				if InSubnet(c.IPv4, p.IPv4, pre) {
					sameNet = true
				}
			}
		}
		if sameNet {
			notes = append(notes, model.NetChange{Kind: "IpChanged",
				Text: fmt.Sprintf("This machine's address changed from %s to %s.", strings.Join(pl, ", "), strings.Join(cl, ", "))})
		} else {
			notes = append(notes, model.NetChange{Kind: "NetworkJoined",
				Text: fmt.Sprintf("This computer is now on a different network (it was %s, now %s).", strings.Join(pl, ", "), strings.Join(cl, ", "))})
		}
	}
	for _, c := range cur {
		if m := renamedRe.FindStringSubmatch(c.Profile); m != nil {
			for _, p := range prev {
				if p.Profile == m[1] {
					notes = append(notes, model.NetChange{Kind: "ProfileRenamed",
						Text: fmt.Sprintf("The OS now treats this network as a new one: '%s' (it was '%s'). New networks start as Public, which can reset firewall and antivirus trust.", c.Profile, m[1])})
				}
			}
		}
	}
	return notes
}
