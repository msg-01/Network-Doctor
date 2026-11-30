package platform

import "os"

func isRoot() bool { return os.Geteuid() == 0 }

func pathExists(p string) bool { _, err := os.Stat(p); return err == nil }
