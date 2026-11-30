package platform

import "strings"

// Windows access evaluation (a port of the logic that was proven in the PowerShell version).

const (
	winGenericAll   = 268435456
	winGenericWrite = 1073741824
	winGenericRead  = 2147483648
	winFullMask     = 2032127 // FILE_ALL_ACCESS
)

type winACE struct {
	Name        string `json:"name"`
	SID         string `json:"sid"`
	Type        string `json:"type"`
	Right       string `json:"right"`
	Mask        int64  `json:"mask"`
	InheritOnly bool   `json:"inheritOnly"`
}

func winLevelFromMask(m int64) int {
	switch {
	case m&winFullMask == winFullMask || m&winGenericAll != 0:
		return 3
	case m&70 != 0 || m&winGenericWrite != 0: // create file/folder (2,4) or delete children (64)
		return 2
	case m&1 != 0 || m&winGenericRead != 0:
		return 1
	}
	return 0
}

func tokenSet(sids []string) map[string]bool {
	t := map[string]bool{}
	for _, s := range sids {
		t[strings.ToUpper(s)] = true
	}
	return t
}

func winNtfsLevel(tokens map[string]bool, aces []winACE) int {
	var allow, deny int64
	for _, a := range aces {
		if a.InheritOnly || !tokens[strings.ToUpper(a.SID)] {
			continue
		}
		if a.Type == "Deny" {
			deny |= a.Mask
		} else {
			allow |= a.Mask
		}
	}
	return winLevelFromMask(allow &^ deny)
}

func winShareLevel(tokens map[string]bool, aces []winACE) int {
	max := 0
	for _, a := range aces {
		if !tokens[strings.ToUpper(a.SID)] {
			continue
		}
		if a.Type == "Deny" {
			return 0
		}
		l := 0
		switch a.Right {
		case "Full":
			l = 3
		case "Change":
			l = 2
		case "Read":
			l = 1
		}
		if l > max {
			max = l
		}
	}
	return max
}
