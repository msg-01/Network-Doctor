//go:build linux

package platform

import (
	"context"
	"net"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"
)

// Runs against a REAL Samba server on this machine (root, smbd running, share "docs" for alice).
// Enable with: NETWORKDOCTOR_INTEGRATION=1 go test ./internal/platform -run Integration -v
func integration(t *testing.T) {
	if os.Getenv("NETWORKDOCTOR_INTEGRATION") != "1" {
		t.Skip("set NETWORKDOCTOR_INTEGRATION=1 to run against a real Samba server")
	}
}

func TestIntegrationFactsAndShares(t *testing.T) {
	integration(t)
	l := NewLinux(ExecRunner{})
	f := l.Facts(context.Background(), "")
	if f.ServiceRunning == nil || !*f.ServiceRunning || f.Listening == nil || !*f.Listening {
		t.Fatalf("service/listening: %+v %+v", f.ServiceRunning, f.Listening)
	}
	if !f.SharesKnown || len(f.Shares) != 2 {
		t.Fatalf("shares: %+v", f.Shares)
	}
	var pub, docs bool
	for _, s := range f.Shares {
		if s.Name == "public" && s.OpenToEveryone && s.Exists {
			pub = true
		}
		if s.Name == "docs" && !s.OpenToEveryone && s.Exists && !s.EveryoneCanWrite {
			docs = true
		}
	}
	if !pub || !docs {
		t.Fatalf("share flags wrong: %+v", f.Shares)
	}
	ids := map[string]bool{}
	for _, p := range f.PlatformFindings {
		ids[p.ID] = true
	}
	if !ids["auth-log-off"] {
		t.Fatalf("should suggest turning on login logging: %v", ids)
	}
	if ids["no-smbusers"] || ids["smbuser-docs-alice"] {
		t.Fatalf("alice has a Samba password: %v", ids)
	}
}

func TestIntegrationSessionsAndAccess(t *testing.T) {
	integration(t)
	cmd := exec.Command("smbclient", "//127.0.0.1/docs", "-U", "alice%pass123")
	in, _ := cmd.StdinPipe()
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { in.Close(); _ = cmd.Process.Kill(); _ = cmd.Wait() }()
	time.Sleep(2 * time.Second)
	l := NewLinux(ExecRunner{})
	sess, _, err := l.Sessions(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	var found bool
	for _, s := range sess {
		if s.User == "alice" && s.Client == "127.0.0.1" {
			found = true
		}
	}
	if !found {
		t.Fatalf("alice's session not listed: %+v", sess)
	}
	acc, note, err := l.Access(context.Background(), "alice")
	if err != nil || note == "" {
		t.Fatal(err)
	}
	got := map[string]string{}
	for _, a := range acc {
		got[a.Share] = a.Effective
	}
	if got["docs"] != "Change" || got["public"] != "Read" {
		t.Fatalf("alice should change docs and read public: %v", got)
	}
	acc, _, _ = l.Access(context.Background(), "mallory")
	got = map[string]string{}
	for _, a := range acc {
		got[a.Share] = a.Effective
	}
	if got["docs"] != "None" {
		t.Fatalf("mallory must not reach docs: %v", got)
	}
}

func TestIntegrationPacketCapture(t *testing.T) {
	integration(t)
	tr, err := NewLinux(ExecRunner{}).StartTrace(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	time.Sleep(500 * time.Millisecond)
	c, err := net.Dial("tcp", "127.0.0.1:445")
	if err != nil {
		t.Fatal(err)
	}
	c.Close()
	time.Sleep(700 * time.Millisecond)
	res := tr.Stop()
	if !strings.Contains(res.Method, "capture") {
		t.Fatalf("method %q", res.Method)
	}
	for _, s := range res.Sources {
		if s.IP == "127.0.0.1" && s.Attempts >= 1 && s.Answered >= 1 {
			return
		}
	}
	t.Fatalf("loopback connection not seen as arrived+accepted: %+v", res)
}

func TestIntegrationCaptureSeesUnansweredRequests(t *testing.T) {
	integration(t)
	// this test sends the request itself (there is no second machine), and a machine's own outgoing requests are
	// normally not shown as a device, so let them count here
	defer func(f func() map[string]bool) { ownAddressesFn = f }(ownAddressesFn)
	ownAddressesFn = func() map[string]bool { return nil }
	tr, err := NewLinux(ExecRunner{}).StartTrace(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	time.Sleep(500 * time.Millisecond)
	// a connection request to an address nobody answers: only the SYN leaves/arrives, never a SYN-ACK
	d := net.Dialer{Timeout: 900 * time.Millisecond}
	_, _ = d.Dial("tcp", "10.255.255.1:445")
	time.Sleep(300 * time.Millisecond)
	res := tr.Stop()
	for _, s := range res.Sources {
		if s.IP != "127.0.0.1" && s.Attempts >= 1 && s.Answered == 0 {
			return
		}
	}
	t.Fatalf("an unanswered request should show up with Attempts>0 and Answered==0: %+v", res.Sources)
}
