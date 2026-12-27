// Package autostart makes Network Doctor open when the person signs in, using each system's own mechanism:
// a scheduled task (Windows, elevated, so no prompt every time), a LaunchAgent (macOS), an autostart entry (Linux).
package autostart

import (
	"bytes"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"

	"networkdoctor/internal/osx"
)

const task = "Network Doctor"

// oldTask is the name of the Windows task made by versions up to 3.1.0, when the program had another name.
const oldTask = "SMB Doctor"

// oldPaths are where those versions put the sign-in entry and its copy of the program. On macOS the copy lives in the
// settings folder, which may already have been moved, so both places are listed.
func oldPaths() (copies []string, entry string) {
	home, _, _ := realHome()
	switch runtime.GOOS {
	case "darwin":
		s := filepath.Join(home, "Library", "Application Support")
		return []string{filepath.Join(s, "SMBDoctor", "smbdoctor"), filepath.Join(s, "NetworkDoctor", "smbdoctor")}, filepath.Join(home, "Library", "LaunchAgents", "com.smbdoctor.plist")
	case "windows":
		return []string{filepath.Join(os.Getenv("ProgramData"), "SMBDoctor", "smbdoctor.exe")}, ""
	}
	return []string{filepath.Join(home, ".local", "share", "SMBDoctor", "smbdoctor")}, filepath.Join(home, ".config", "autostart", "smbdoctor.desktop")
}

func oldEnabled() bool {
	if runtime.GOOS == "windows" {
		c := exec.Command("schtasks", "/Query", "/TN", oldTask)
		osx.Hide(c)
		return c.Run() == nil
	}
	_, entry := oldPaths()
	_, err := os.Stat(entry)
	return err == nil
}

// removeOld deletes the sign-in entry and copy made under the old name.
func removeOld() {
	copies, entry := oldPaths()
	if runtime.GOOS == "windows" {
		c := exec.Command("schtasks", "/Delete", "/F", "/TN", oldTask)
		osx.Hide(c)
		if c.Run() != nil && oldEnabled() {
			return // not allowed right now: keep the copy the old task still needs
		}
	} else if err := os.Remove(entry); err != nil && !os.IsNotExist(err) {
		return
	}
	for _, p := range copies {
		if os.Remove(p) == nil {
			_ = os.Remove(filepath.Dir(p)) // only succeeds when the folder is now empty
		}
	}
}

// Migrate replaces a sign-in entry made under the old name with one under the new name. It does nothing when there is
// none. On Windows it needs full access; without it the old entry stays and the next full-access start tries again.
func Migrate() (bool, error) {
	if !oldEnabled() {
		return false, nil
	}
	if err := Enable(); err != nil {
		return false, err
	}
	removeOld()
	return true, nil
}

// realHome is the home of the person at the computer, also when this copy runs as root (sudo, pkexec, osascript).
func realHome() (home string, uid, gid int) { return osx.RealUser() }

func write(path string, data []byte, mode os.FileMode, uid, gid int) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	if err := os.WriteFile(path, data, mode); err != nil {
		return err
	}
	if uid >= 0 {
		_ = os.Chown(path, uid, gid)
		_ = os.Chown(filepath.Dir(path), uid, gid)
	}
	return nil
}

// copySelf puts a copy of the program in a stable place, so moving the download folder cannot break autostart.
func copySelf(dest string, uid, gid int) error {
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	b, err := os.ReadFile(exe)
	if err != nil {
		return err
	}
	return write(dest, b, 0o755, uid, gid)
}

func schtasksCreate(dest string) []string {
	return []string{"/Create", "/F", "/TN", task, "/SC", "ONLOGON", "/RL", "HIGHEST", "/TR", `"` + dest + `" -elevated -autostart`}
}

func plist(dest string) string {
	return `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
<key>Label</key><string>com.networkdoctor</string>
<key>ProgramArguments</key><array><string>` + dest + `</string><string>-autostart</string></array>
<key>RunAtLoad</key><true/>
</dict></plist>
`
}

func desktopEntry(dest string) string {
	return "[Desktop Entry]\nType=Application\nName=Network Doctor\nComment=Shared folder helper\nExec=\"" + dest + "\" -autostart\nTerminal=false\nX-GNOME-Autostart-enabled=true\n"
}

func paths() (dest, entry string, uid, gid int) {
	home, uid, gid := realHome()
	switch runtime.GOOS {
	case "darwin":
		return filepath.Join(home, "Library", "Application Support", "NetworkDoctor", "networkdoctor"), filepath.Join(home, "Library", "LaunchAgents", "com.networkdoctor.plist"), uid, gid
	case "windows":
		return filepath.Join(os.Getenv("ProgramData"), "NetworkDoctor", "networkdoctor.exe"), "", uid, gid
	}
	return filepath.Join(home, ".local", "share", "NetworkDoctor", "networkdoctor"), filepath.Join(home, ".config", "autostart", "networkdoctor.desktop"), uid, gid
}

// Enabled reports whether the program opens at sign-in (also through an entry made under the old name).
func Enabled() bool {
	return currentEnabled() || oldEnabled()
}

func currentEnabled() bool {
	dest, entry, _, _ := paths()
	if runtime.GOOS == "windows" {
		c := exec.Command("schtasks", "/Query", "/TN", task)
		osx.Hide(c)
		return c.Run() == nil
	}
	_, e1 := os.Stat(entry)
	_, e2 := os.Stat(dest)
	return e1 == nil && e2 == nil
}

// Refresh keeps the sign-in copy in step with the program that is running now. The sign-in entry starts a COPY of the
// program (so moving the download folder cannot break it); without this the copy would stay on the version that was
// installed when the switch was turned on, however often you update. It does nothing when sign-in start is off,
// when this IS the stored copy, or when the copies are already identical. Returns true when it replaced the copy.
func Refresh() (bool, error) {
	if !currentEnabled() {
		return false, nil
	}
	dest, _, uid, gid := paths()
	exe, err := os.Executable()
	if err != nil {
		return false, err
	}
	if a, e1 := filepath.Abs(exe); e1 == nil {
		if b, e2 := filepath.Abs(dest); e2 == nil && a == b {
			return false, nil
		}
	}
	mine, err := os.ReadFile(exe)
	if err != nil {
		return false, err
	}
	if stored, err := os.ReadFile(dest); err == nil && bytes.Equal(mine, stored) {
		return false, nil
	}
	if err := write(dest, mine, 0o755, uid, gid); err != nil {
		return false, err // for example the stored copy is running right now: try again at the next start
	}
	return true, nil
}

func Enable() error {
	dest, entry, uid, gid := paths()
	existed := currentEnabled()
	if err := copySelf(dest, uid, gid); err != nil {
		return fmt.Errorf("could not copy the program to %s: %w", dest, err)
	}
	switch runtime.GOOS {
	case "windows":
		c := exec.Command("schtasks", schtasksCreate(dest)...)
		osx.Hide(c)
		if out, err := c.CombinedOutput(); err != nil {
			if !existed {
				_ = os.Remove(dest) // do not leave a stray copy behind when the task could not be made
			}
			return fmt.Errorf("could not create the sign-in task (needs administrator rights): %v %s", err, out)
		}
		return nil
	case "darwin":
		return write(entry, []byte(plist(dest)), 0o644, uid, gid)
	}
	return write(entry, []byte(desktopEntry(dest)), 0o644, uid, gid)
}

func Disable() error {
	if oldEnabled() {
		removeOld()
	}
	dest, entry, _, _ := paths()
	if runtime.GOOS == "windows" {
		c := exec.Command("schtasks", "/Delete", "/F", "/TN", task)
		osx.Hide(c)
		if out, err := c.CombinedOutput(); err != nil && currentEnabled() {
			return fmt.Errorf("could not remove the sign-in task: %v %s", err, out)
		}
		_ = os.Remove(dest)
		return nil
	}
	if err := os.Remove(entry); err != nil && !os.IsNotExist(err) {
		return err
	}
	_ = os.Remove(dest)
	return nil
}
