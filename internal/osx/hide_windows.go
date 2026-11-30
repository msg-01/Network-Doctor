//go:build windows

package osx

import (
	"os/exec"
	"syscall"
)

// Hide stops a helper program from flashing a console window.
func Hide(c *exec.Cmd) {
	c.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: 0x08000000}
}
