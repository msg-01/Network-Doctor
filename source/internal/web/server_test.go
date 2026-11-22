package web

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"

	"smbdoctor/internal/app"
	"smbdoctor/internal/model"
	"smbdoctor/internal/platform"
)

type fake struct{}

func (fake) OS() string { return "fake" }
func (fake) Facts(context.Context, string) model.Facts {
	return model.Facts{OS: "fake", Privileged: true, ServiceRunning: model.Bool(true), SharesKnown: true}
}
func (fake) Sessions(context.Context) ([]model.Session, []model.OpenFile, error) {
	return nil, nil, nil
}
func (fake) History(context.Context, int) ([]model.LogonEvent, error) { return nil, nil }
func (fake) Shares(context.Context) ([]model.Share, error)            { return nil, nil }
func (fake) Access(context.Context, string) ([]model.ShareAccess, string, error) {
	return nil, "", nil
}
func (fake) Disconnect(context.Context, string) error { return nil }
func (fake) PlanFix(string, string) (model.FixPlan, bool) {
	return model.FixPlan{Title: "t"}, true
}
func (fake) ApplyFix(context.Context, string, string) (string, error) { return "done", nil }
func (fake) StartTrace(context.Context) (platform.Trace, error)       { return nil, fmt.Errorf("no capture") }
func (fake) WizardPlan(string, string, string) model.FixPlan          { return model.FixPlan{Title: "plan"} }

func start(t *testing.T) (*Server, string) {
	s := New(app.New(fake{}), "test")
	u, err := s.Start(0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(s.Shutdown)
	return s, strings.SplitN(u, "/?", 2)[0]
}

func do(t *testing.T, method, url string, hdr map[string]string, body string) (int, string) {
	req, _ := http.NewRequest(method, url, strings.NewReader(body))
	for k, v := range hdr {
		if k == "Host" {
			req.Host = v
		} else {
			req.Header.Set(k, v)
		}
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(b)
}

func TestTokenHostAndOriginAreEnforced(t *testing.T) {
	s, base := start(t)
	tok := map[string]string{"X-Token": s.token}
	if c, _ := do(t, "GET", base+"/api/info", nil, ""); c != 403 {
		t.Errorf("no token: %d", c)
	}
	if c, _ := do(t, "GET", base+"/api/info", map[string]string{"X-Token": "wrong"}, ""); c != 403 {
		t.Errorf("wrong token: %d", c)
	}
	if c, b := do(t, "GET", base+"/api/info", tok, ""); c != 200 || !strings.Contains(b, `"os":"fake"`) {
		t.Errorf("good token: %d %s", c, b)
	}
	if c, _ := do(t, "GET", base+"/api/info", map[string]string{"X-Token": s.token, "Host": "evil.example:80"}, ""); c != 403 {
		t.Errorf("bad host (DNS rebinding): %d", c)
	}
	if c, _ := do(t, "POST", base+"/api/diagnose", map[string]string{"X-Token": s.token, "Origin": "http://evil.example"}, "{}"); c != 403 {
		t.Errorf("cross-site post: %d", c)
	}
	if c, _ := do(t, "GET", base+"/api/diagnose", tok, ""); c != 405 {
		t.Errorf("GET on a POST endpoint: %d", c)
	}
	if c, _ := do(t, "GET", base+"/", map[string]string{"Host": "evil.example:80"}, ""); c != 403 {
		t.Errorf("page with bad host: %d", c)
	}
	if c, b := do(t, "GET", base+"/", nil, ""); c != 200 || !strings.Contains(b, "SMB Doctor") {
		t.Errorf("page: %d", c)
	}
}

func TestEndpoints(t *testing.T) {
	s, base := start(t)
	tok := map[string]string{"X-Token": s.token, "Content-Type": "application/json"}
	if c, b := do(t, "POST", base+"/api/diagnose", tok, `{"clientIp":"192.168.1.6"}`); c != 200 || !strings.Contains(b, `"findings"`) {
		t.Errorf("diagnose: %d %s", c, b)
	}
	if c, b := do(t, "POST", base+"/api/diagnose", tok, `{"clientIp":"not-an-ip"}`); c != 500 || !strings.Contains(b, "not a valid IP") {
		t.Errorf("bad ip: %d %s", c, b)
	}
	if c, b := do(t, "POST", base+"/api/trace/start", tok, `{}`); c != 500 || !strings.Contains(b, "no capture") {
		t.Errorf("trace error is passed on: %d %s", c, b)
	}
	if c, b := do(t, "POST", base+"/api/trace/stop", tok, `{}`); c != 500 || !strings.Contains(b, "no test is running") {
		t.Errorf("stop without start: %d %s", c, b)
	}
	if c, b := do(t, "POST", base+"/api/fix", tok, `{"id":"x","arg":"y"}`); c != 200 || !strings.Contains(b, "done") {
		t.Errorf("fix: %d %s", c, b)
	}
	if c, b := do(t, "GET", base+"/api/fixplan?id=x", tok, ""); c != 200 || !strings.Contains(b, `"automatic":true`) {
		t.Errorf("fixplan: %d %s", c, b)
	}
	if c, b := do(t, "GET", base+"/api/preview?share=../../etc", tok, ""); c != 500 || !strings.Contains(b, "not a shared folder") {
		t.Errorf("preview must only list real shares: %d %s", c, b)
	}
}

func TestEmptyListsAreArraysNotNull(t *testing.T) {
	s, base := start(t)
	tok := map[string]string{"X-Token": s.token}
	for _, p := range []string{"/api/connected", "/api/history?days=7", "/api/shares", "/api/access?user=x"} {
		_, b := do(t, "GET", base+p, tok, "")
		if strings.Contains(b, "null") {
			t.Errorf("%s returned null: %s", p, b)
		}
	}
}
