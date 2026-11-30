//go:build !windows

package platform

import (
	"os"
	"syscall"
)

func fileOwner(fi os.FileInfo) (uid, gid int, ok bool) {
	if st, k := fi.Sys().(*syscall.Stat_t); k {
		return int(st.Uid), int(st.Gid), true
	}
	return 0, 0, false
}
