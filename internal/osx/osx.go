// Package osx holds the few things that differ per operating system and that several packages need:
// opening the browser, asking for administrator rights, hiding helper console windows.
package osx

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"os/user"
	"runtime"
	"strconv"
	"strings"
	"sync"
)

// These are variables so tests can replace them.
var (
	IsAdmin     = isAdmin
	OpenBrowser = openBrowser
	Elevate     = elevate
)

var (
	adminOnce sync.Once
	adminVal  bool
)

func isAdmin() bool {
	adminOnce.Do(func() {
		if runtime.GOOS == "windows" {
			c := exec.Command("fltmc") // only succeeds for administrators, and works even if the Server service is stopped
			Hide(c)
			adminVal = c.Run() == nil
			return
		}
		adminVal = os.Geteuid() == 0
	})
	return adminVal
}

func openBrowser(url string) {
	var cmd *exec.Cmd
	switch runtime.GOOS {
	case "windows":
		cmd = exec.Command("rundll32", "url.dll,FileProtocolHandler", url)
	case "darwin":
		cmd = exec.Command("open", url)
	default:
		cmd = exec.Command("xdg-open", url)
	}
	// started with sudo: open the page in the person's own session, not as root
	if u := os.Getenv("SUDO_USER"); u != "" && os.Geteuid() == 0 && runtime.GOOS != "windows" {
		opener := "xdg-open"
		if runtime.GOOS == "darwin" {
			opener = "open"
		}
		cmd = exec.Command("sudo", "-u", u, opener, url)
	}
	Hide(cmd)
	_ = cmd.Start()
}

// errDeclined is what the person sees when the system's permission prompt is cancelled (instead of "exit status 1").
var errDeclined = fmt.Errorf("the permission prompt was cancelled or could not be shown - nothing was changed")

// RealUser says whose home folder to use: the person actually sitting at the computer, even when this copy
// runs as root. sudo sets SUDO_USER, pkexec sets PKEXEC_UID, and macOS's osascript sets neither (the owner of the
// console is used then). uid and gid are -1 when the current user is already the right one.
func RealUser() (home string, uid, gid int) {
	h, _ := os.UserHomeDir()
	if runtime.GOOS == "windows" || os.Geteuid() != 0 {
		return h, -1, -1
	}
	var usr *user.User
	switch {
	case os.Getenv("SUDO_USER") != "":
		usr, _ = user.Lookup(os.Getenv("SUDO_USER"))
	case os.Getenv("PKEXEC_UID") != "":
		usr, _ = user.LookupId(os.Getenv("PKEXEC_UID"))
	case runtime.GOOS == "darwin":
		if out, err := exec.Command("stat", "-f", "%u", "/dev/console").Output(); err == nil {
			usr, _ = user.LookupId(strings.TrimSpace(string(out)))
		}
	}
	if usr == nil || usr.Uid == "0" {
		return h, -1, -1
	}
	uid, _ = strconv.Atoi(usr.Uid)
	gid, _ = strconv.Atoi(usr.Gid)
	return usr.HomeDir, uid, gid
}

func shq(s string) string { return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'" }

// elevate starts exe again with administrator rights, using the system's own password prompt.
// elevateEnded receives a value when a started permission prompt was closed or refused (Linux: pkexec exits 126/127).
// Windows and macOS report that directly from Elevate, because they wait for the answer.
var elevateEnded = make(chan error, 1)

// ElevateEnded lets a caller notice that the prompt it started was closed without approval.
func ElevateEnded() <-chan error { return elevateEnded }

// DrainElevateEnded forgets an old "prompt closed" signal before a new prompt is started.
func DrainElevateEnded() {
	select {
	case <-elevateEnded:
	default:
	}
}

func elevate(exe string, args ...string) error {
	switch runtime.GOOS {
	case "windows":
		var q []string
		for _, a := range args {
			q = append(q, `"`+a+`"`)
		}
		ps := fmt.Sprintf("Start-Process -FilePath '%s' -ArgumentList '%s' -Verb RunAs",
			strings.ReplaceAll(exe, "'", "''"), strings.ReplaceAll(strings.Join(q, " "), "'", "''"))
		c := exec.Command("powershell.exe", "-NoProfile", "-WindowStyle", "Hidden", "-Command", ps)
		Hide(c)
		if err := c.Run(); err != nil { // fails if the person declines the prompt
			return errDeclined
		}
		return nil
	case "darwin":
		var q []string
		for _, a := range args {
			q = append(q, shq(a))
		}
		sh := shq(exe) + " " + strings.Join(q, " ") + " >/dev/null 2>&1 &"
		sh = strings.NewReplacer(`\`, `\\`, `"`, `\"`).Replace(sh)
		if err := exec.Command("osascript", "-e", `do shell script "`+sh+`" with administrator privileges`).Run(); err != nil {
			return errDeclined
		}
		return nil
	default:
		c := exec.Command("pkexec", append([]string{exe}, args...)...)
		if err := c.Start(); err != nil {
			return fmt.Errorf("cannot ask for administrator rights (pkexec not found): %w", err)
		}
		go func() { // exit code 126 = the person closed the prompt, 127 = not authorised: tell the server at once
			err := c.Wait()
			var ee *exec.ExitError
			if errors.As(err, &ee) && (ee.ExitCode() == 126 || ee.ExitCode() == 127) {
				select {
				case elevateEnded <- errDeclined:
				default:
				}
			}
		}()
		return nil
	}
}
