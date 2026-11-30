// Package core contains the platform-neutral diagnosis rules. It does no I/O.
package core

import (
	"net/netip"
	"strings"
)

// InSubnet reports whether ip lies in the same /prefix network as network.
func InSubnet(ip, network string, prefix int) bool {
	a, err1 := netip.ParseAddr(ip)
	b, err2 := netip.ParseAddr(network)
	if err1 != nil || err2 != nil {
		return false
	}
	p, err := b.Prefix(prefix)
	if err != nil {
		return false
	}
	return p.Contains(a.Unmap())
}

// IsPrivateMAC reports whether the MAC has the "locally administered" bit set,
// which is how phones mark the randomised Wi-Fi address they use per network.
func IsPrivateMAC(mac string) bool {
	hex := strings.Map(func(r rune) rune {
		if (r >= '0' && r <= '9') || (r >= 'a' && r <= 'f') || (r >= 'A' && r <= 'F') {
			return r
		}
		return -1
	}, mac)
	if len(hex) < 2 {
		return false
	}
	var b int
	for _, c := range hex[:2] {
		b <<= 4
		switch {
		case c >= '0' && c <= '9':
			b |= int(c - '0')
		case c >= 'a' && c <= 'f':
			b |= int(c-'a') + 10
		default:
			b |= int(c-'A') + 10
		}
	}
	return b&2 != 0
}

func IsLoopback(ip string) bool {
	a, err := netip.ParseAddr(strings.Trim(ip, "[]"))
	return err == nil && a.Unmap().IsLoopback()
}
