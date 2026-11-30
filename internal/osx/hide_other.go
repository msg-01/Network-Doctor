//go:build !windows

package osx

import "os/exec"

func Hide(c *exec.Cmd) {}
