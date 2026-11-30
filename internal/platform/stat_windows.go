//go:build windows

package platform

import "os"

func fileOwner(fi os.FileInfo) (uid, gid int, ok bool) { return 0, 0, false }
