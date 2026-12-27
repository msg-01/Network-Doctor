// Network Doctor: finds out why a shared folder cannot be reached, offers fixes, and shows who is connected.
// One program for Windows, macOS and Linux; its window is a page in your web browser.
package main

import (
	"bytes"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"time"

	"networkdoctor/internal/app"
	"networkdoctor/internal/autostart"
	"networkdoctor/internal/osx"
	"networkdoctor/internal/platform"
	"networkdoctor/internal/web"
)

const version = "3.2.0"

// alreadyRunning returns the address of a copy of Network Doctor that is running right now, or "".
// It reads the address the running copy wrote down and checks that the page really answers.
func alreadyRunning() string {
	b, err := os.ReadFile(filepath.Join(platform.StateDir(), "last-address.txt"))
	if err != nil {
		return ""
	}
	u := strings.TrimSpace(string(b))
	i := strings.Index(u, "/?")
	if !strings.HasPrefix(u, "http://127.0.0.1:") || i < 0 {
		return ""
	}
	resp, err := (&http.Client{Timeout: 700 * time.Millisecond}).Get(u[:i+1])
	if err != nil {
		return ""
	}
	defer resp.Body.Close()
	page, _ := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if resp.StatusCode == http.StatusOK && bytes.Contains(page, []byte("<title>Network Doctor</title>")) {
		return u
	}
	return ""
}

func main() {
	port := flag.Int("port", 0, "local port to use (default: a free one)")
	noBrowser := flag.Bool("no-browser", false, "do not open the browser automatically")
	elevated := flag.Bool("elevated", false, "(internal) already asked for administrator rights")
	handoff := flag.String("handoff", "", "(internal) file to write this copy's address into")
	flag.Bool("autostart", false, "(internal) started by the sign-in entry")
	showVersion := flag.Bool("version", false, "print the version and exit")
	flag.Parse()
	if *showVersion {
		fmt.Println("Network Doctor", version, runtime.GOOS+"/"+runtime.GOARCH)
		return
	}

	// A second launch opens the page of the copy that is already running, instead of starting another one
	// that nobody can see (the program has no window of its own).
	if *handoff == "" {
		if u := alreadyRunning(); u != "" {
			fmt.Println("Network Doctor is already running - opening its page:", u)
			if !*noBrowser {
				osx.OpenBrowser(u)
			}
			return
		}
	}

	// Windows: ask for administrator rights straight away (one prompt). macOS/Linux: start in limited
	// mode if not root; the page offers "Unlock full access" (the system's own password prompt).
	if runtime.GOOS == "windows" && !osx.IsAdmin() && !*elevated {
		args := []string{"-elevated"}
		if *port != 0 {
			args = append(args, "-port", strconv.Itoa(*port))
		}
		if *noBrowser {
			args = append(args, "-no-browser")
		}
		if exe, err := os.Executable(); err == nil && osx.Elevate(exe, args...) == nil {
			return
		}
	}

	svc := app.New(platform.Detect())
	go svc.Recover() // puts back anything an interrupted test left changed
	go func() {      // carry over a sign-in entry made under the old name, then keep its copy on this version
		if ok, err := autostart.Migrate(); err == nil && ok {
			platform.ActionLog("The sign-in entry was renamed to Network Doctor")
		}
		if ok, err := autostart.Refresh(); err == nil && ok {
			platform.ActionLog("The sign-in copy was updated to " + version)
		}
	}()
	srv := web.New(svc, version)
	url, err := srv.Start(*port)
	if err != nil {
		fmt.Fprintln(os.Stderr, "Cannot start:", err)
		os.Exit(1)
	}
	fmt.Println("Network Doctor", version, "is running. Open this address if the browser does not open by itself:\n\n   ", url, "\n\nPress Ctrl+C, or use Quit in the page, to stop.")
	// the program has no window of its own on Windows, so keep the address where the person can find it
	_ = platform.WriteState("last-address.txt", []byte(url+"\n"), 0o600)
	if *handoff != "" {
		_ = os.WriteFile(*handoff, []byte(url), 0o644) // inside a private folder made by the person; they must be able to read it
	}
	if !*noBrowser {
		osx.OpenBrowser(url)
	}

	sig := make(chan os.Signal, 1)
	signal.Notify(sig, os.Interrupt, syscall.SIGTERM)
	select {
	case <-sig:
	case <-srv.Quit:
	}
	svc.Shutdown() // stops a running test and restores any setting it changed
	srv.Shutdown()
	// forget our address, unless a newer copy (after "Unlock full access") has already written its own
	addr := filepath.Join(platform.StateDir(), "last-address.txt")
	if b, err := os.ReadFile(addr); err == nil && strings.TrimSpace(string(b)) == url {
		_ = os.Remove(addr)
	}
}
