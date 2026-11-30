package core

import (
	"fmt"
	"regexp"
	"strings"

	"smbdoctor/internal/model"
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
		notes = append(notes, model.NetChange{Kind: "IpChanged",
			Text: fmt.Sprintf("This machine's address changed from %s to %s.", strings.Join(pl, ", "), strings.Join(cl, ", "))})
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
