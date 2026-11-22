// Package web serves the local browser interface. It listens on 127.0.0.1 only and every API
// call needs a random token, so other programs, other users and other web sites cannot use it.
package web

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"embed"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io/fs"
	"net"
	"net/http"
	"net/url"
	"os"
	"runtime"
	"strconv"
	"strings"
	"time"

	"smbdoctor/internal/app"
)

//go:embed static
var staticFS embed.FS

type Server struct {
	svc     *app.Service
	version string
	token   string
	port    int
	srv     *http.Server
	Quit    chan struct{}
}

func New(svc *app.Service, version string) *Server {
	b := make([]byte, 24)
	_, _ = rand.Read(b)
	return &Server{svc: svc, version: version, token: hex.EncodeToString(b), Quit: make(chan struct{})}
}

// Start listens on a free local port and returns the address to open in the browser.
func (s *Server) Start(port int) (string, error) {
	ln, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", port))
	if err != nil {
		return "", err
	}
	s.port = ln.Addr().(*net.TCPAddr).Port
	s.srv = &http.Server{Handler: s.routes(), ReadHeaderTimeout: 10 * time.Second}
	go func() { _ = s.srv.Serve(ln) }()
	return fmt.Sprintf("http://127.0.0.1:%d/?t=%s", s.port, s.token), nil
}

func (s *Server) Shutdown() {
	if s.srv != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		_ = s.srv.Shutdown(ctx)
	}
}

func (s *Server) hostOK(r *http.Request) bool {
	h := strings.ToLower(r.Host)
	return h == fmt.Sprintf("127.0.0.1:%d", s.port) || h == fmt.Sprintf("localhost:%d", s.port)
}

// guard rejects wrong Host headers (DNS rebinding), cross-site posts and missing tokens.
func (s *Server) guard(h http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !s.hostOK(r) {
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		if o := r.Header.Get("Origin"); o != "" {
			if u, err := url.Parse(o); err != nil || !s.hostOK(&http.Request{Host: u.Host}) {
				http.Error(w, "forbidden", http.StatusForbidden)
				return
			}
		}
		if subtle.ConstantTimeCompare([]byte(r.Header.Get("X-Token")), []byte(s.token)) != 1 {
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, 1<<16)
		h(w, r)
	}
}

func writeJSON(w http.ResponseWriter, v any, err error) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	if err != nil {
		w.WriteHeader(http.StatusInternalServerError)
		_ = json.NewEncoder(w).Encode(map[string]string{"error": err.Error()})
		return
	}
	_ = json.NewEncoder(w).Encode(v)
}

func readBody(r *http.Request, v any) error { return json.NewDecoder(r.Body).Decode(v) }

func post(h http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "POST only", http.StatusMethodNotAllowed)
			return
		}
		h(w, r)
	}
}

func (s *Server) routes() http.Handler {
	mux := http.NewServeMux()
	sub, _ := fs.Sub(staticFS, "static")
	files := http.FileServer(http.FS(sub))
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if !s.hostOK(r) {
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Content-Security-Policy", "default-src 'self'; style-src 'self' 'unsafe-inline'; script-src 'self' 'unsafe-inline'; frame-ancestors 'none'")
		files.ServeHTTP(w, r)
	})

	mux.HandleFunc("/api/info", s.guard(func(w http.ResponseWriter, r *http.Request) {
		host, _ := os.Hostname()
		writeJSON(w, map[string]any{"os": s.svc.C.OS(), "hostname": host, "version": s.version, "goos": runtime.GOOS}, nil)
	}))
	mux.HandleFunc("/api/diagnose", s.guard(post(func(w http.ResponseWriter, r *http.Request) {
		var in struct {
			ClientIP string `json:"clientIp"`
		}
		_ = readBody(r, &in)
		if in.ClientIP != "" && net.ParseIP(in.ClientIP) == nil {
			writeJSON(w, nil, fmt.Errorf("'%s' is not a valid IP address (example: 192.168.1.20)", in.ClientIP))
			return
		}
		writeJSON(w, s.svc.Diagnose(r.Context(), in.ClientIP), nil)
	})))
	mux.HandleFunc("/api/connected", s.guard(func(w http.ResponseWriter, r *http.Request) {
		v, err := s.svc.Connected(r.Context())
		writeJSON(w, v, err)
	}))
	mux.HandleFunc("/api/access", s.guard(func(w http.ResponseWriter, r *http.Request) {
		v, err := s.svc.Access(r.Context(), r.URL.Query().Get("user"))
		writeJSON(w, v, err)
	}))
	mux.HandleFunc("/api/history", s.guard(func(w http.ResponseWriter, r *http.Request) {
		days, _ := strconv.Atoi(r.URL.Query().Get("days"))
		v, err := s.svc.History(r.Context(), days)
		writeJSON(w, v, err)
	}))
	mux.HandleFunc("/api/shares", s.guard(func(w http.ResponseWriter, r *http.Request) {
		v, err := s.svc.Shares(r.Context())
		writeJSON(w, v, err)
	}))
	mux.HandleFunc("/api/preview", s.guard(func(w http.ResponseWriter, r *http.Request) {
		ents, path, err := s.svc.Preview(r.Context(), r.URL.Query().Get("share"))
		writeJSON(w, map[string]any{"path": path, "entries": ents}, err)
	}))
	mux.HandleFunc("/api/disconnect", s.guard(post(func(w http.ResponseWriter, r *http.Request) {
		var in struct {
			ID string `json:"id"`
		}
		_ = readBody(r, &in)
		writeJSON(w, map[string]bool{"ok": true}, s.svc.Disconnect(r.Context(), in.ID))
	})))
	mux.HandleFunc("/api/fixplan", s.guard(func(w http.ResponseWriter, r *http.Request) {
		p, ok := s.svc.PlanFix(r.URL.Query().Get("id"), r.URL.Query().Get("arg"))
		writeJSON(w, map[string]any{"automatic": ok, "plan": p}, nil)
	}))
	mux.HandleFunc("/api/fix", s.guard(post(func(w http.ResponseWriter, r *http.Request) {
		var in struct {
			ID  string `json:"id"`
			Arg string `json:"arg"`
		}
		_ = readBody(r, &in)
		msg, err := s.svc.ApplyFix(r.Context(), in.ID, in.Arg)
		writeJSON(w, map[string]string{"message": msg}, err)
	})))
	mux.HandleFunc("/api/trace/start", s.guard(post(func(w http.ResponseWriter, r *http.Request) {
		var in struct {
			ClientIP string `json:"clientIp"`
		}
		_ = readBody(r, &in)
		if in.ClientIP != "" && net.ParseIP(in.ClientIP) == nil {
			writeJSON(w, nil, fmt.Errorf("'%s' is not a valid IP address (example: 192.168.1.20)", in.ClientIP))
			return
		}
		v, err := s.svc.StartTrace(in.ClientIP)
		writeJSON(w, v, err)
	})))
	mux.HandleFunc("/api/trace/status", s.guard(func(w http.ResponseWriter, r *http.Request) {
		v, running := s.svc.TraceStatus()
		writeJSON(w, map[string]any{"running": running, "result": v}, nil)
	}))
	mux.HandleFunc("/api/trace/stop", s.guard(post(func(w http.ResponseWriter, r *http.Request) {
		v, err := s.svc.StopTrace(r.Context())
		writeJSON(w, v, err)
	})))
	mux.HandleFunc("/api/watch", s.guard(func(w http.ResponseWriter, r *http.Request) {
		v, err := s.svc.Watch(r.Context())
		writeJSON(w, v, err)
	}))
	mux.HandleFunc("/api/wizard", s.guard(func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		writeJSON(w, s.svc.Wizard(q.Get("name"), q.Get("path"), q.Get("user")), nil)
	}))
	mux.HandleFunc("/api/quit", s.guard(post(func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, map[string]bool{"ok": true}, nil)
		go func() { time.Sleep(200 * time.Millisecond); close(s.Quit) }()
	})))
	return mux
}
