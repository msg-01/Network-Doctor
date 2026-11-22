// SMB Doctor: finds out why a shared folder cannot be reached, offers fixes, and shows who is connected.
// One program for Windows, macOS and Linux; its window is a page in your web browser.
package main

import (
	"flag"
	"fmt"
	"os"
	"os/exec"
	"os/signal"
	"runtime"
	"strconv"
	"strings"
	"syscall"

	"smbdoctor/internal/app"
	"smbdoctor/internal/platform"
	"smbdoctor/internal/web"
)

const version = "2.0.0"

func main() {
	port := flag.Int("port", 0, "local port to use (default: a free one)")
	noBrowser := flag.Bool("no-browser", false, "do not open the browser automatically")
	elevated := flag.Bool("elevated", false, "(internal) already relaunched with administrator rights")
	showVersion := flag.Bool("version", false, "print the version and exit")
	flag.Parse()
	if *showVersion {
		fmt.Println("SMB Doctor", version, runtime.GOOS+"/"+runtime.GOARCH)
		return
	}

	if runtime.GOOS == "windows" && !windowsAdmin() && !*elevated {
		if relaunchElevated(*port, *noBrowser) {
			return
		}
		fmt.Println("Could not get administrator rights - continuing with limited checks.")
	}
	if runtime.GOOS != "windows" && os.Geteuid() != 0 {
		fmt.Println("Note: not running as root. Some checks (connections, logs, firewall, fixes) need it.")
		fmt.Println("      For the full picture quit and start again with:  sudo " + os.Args[0])
	}

	svc := app.New(platform.Detect())
	srv := web.New(svc, version)
	url, err := srv.Start(*port)
	if err != nil {
		fmt.Fprintln(os.Stderr, "Cannot start:", err)
		os.Exit(1)
	}
	fmt.Println("SMB Doctor", version, "is running. Open this address in your browser if it does not open by itself:")
	fmt.Println()
	fmt.Println("   ", url)
	fmt.Println()
	fmt.Println("Leave this window open. Press Ctrl+C here, or use the Quit button in the page, to stop.")
	if !*noBrowser {
		openBrowser(url)
	}

	sig := make(chan os.Signal, 1)
	signal.Notify(sig, os.Interrupt, syscall.SIGTERM)
	select {
	case <-sig:
	case <-srv.Quit:
	}
	svc.Shutdown() // stops a running test and restores any setting it changed
	srv.Shutdown()
}

func windowsAdmin() bool { return exec.Command("fltmc").Run() == nil } // fltmc only works for administrators

func relaunchElevated(port int, noBrowser bool) bool {
	exe, err := os.Executable()
	if err != nil {
		return false
	}
	args := []string{"-elevated"}
	if port != 0 {
		args = append(args, "-port", strconv.Itoa(port))
	}
	if noBrowser {
		args = append(args, "-no-browser")
	}
	ps := fmt.Sprintf("Start-Process -FilePath '%s' -ArgumentList '%s' -Verb RunAs",
		strings.ReplaceAll(exe, "'", "''"), strings.Join(args, " "))
	return exec.Command("powershell.exe", "-NoProfile", "-Command", ps).Run() == nil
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
	_ = cmd.Start()
}
