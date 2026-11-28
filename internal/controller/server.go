// SPDX-License-Identifier: AGPL-3.0-only

// Package controller implements the PikoProbe controller: probe enrollment,
// schedule signing, result ingest, the admin and public APIs, Prometheus
// metrics and the server-rendered web UI.
package controller

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base32"
	"encoding/json"
	"errors"
	"html/template"
	"log/slog"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/PikoSystem/pikoprobe/internal/policy"
	"github.com/PikoSystem/pikoprobe/internal/store"
	"github.com/PikoSystem/pikoprobe/web"
)

// Options configure the controller.
type Options struct {
	AdminToken string // enables the admin API when set
	Public     bool   // allow search engines to index the overview pages
	TrustProxy bool   // take the client IP from X-Forwarded-For
	SiteName   string
	BaseURL    string // public URL, used for canonical links and the sitemap
	Policy     policy.Policy

	ScheduleTTL           time.Duration // how long a signed schedule stays valid
	OnlineAfter           time.Duration // a probe seen within this time is online
	MaxPerTargetPerMinute int           // global measurement budget per target
}

// Server is the controller HTTP server.
type Server struct {
	meta    store.Meta
	results store.Results
	key     ed25519.PrivateKey
	opt     Options
	log     *slog.Logger
	pages   map[string]*template.Template
	batches *recentSet
	now     func() time.Time
}

// New builds a server.
func New(meta store.Meta, results store.Results, key ed25519.PrivateKey, opt Options, log *slog.Logger) (*Server, error) {
	if opt.SiteName == "" {
		opt.SiteName = "PikoProbe"
	}
	if opt.ScheduleTTL <= 0 {
		opt.ScheduleTTL = 6 * time.Hour
	}
	if opt.OnlineAfter <= 0 {
		opt.OnlineAfter = 5 * time.Minute
	}
	if opt.MaxPerTargetPerMinute <= 0 {
		opt.MaxPerTargetPerMinute = 60
	}
	if opt.Policy.Ports == nil {
		opt.Policy = policy.Default()
	}
	opt.BaseURL = strings.TrimRight(opt.BaseURL, "/")
	if log == nil {
		log = slog.Default()
	}
	pages, err := parsePages()
	if err != nil {
		return nil, err
	}
	return &Server{meta: meta, results: results, key: key, opt: opt, log: log, pages: pages,
		batches: newRecentSet(time.Hour, 200000), now: time.Now}, nil
}

// Handler returns the HTTP handler with all routes.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	// Agents.
	mux.HandleFunc("POST /v1/enroll", s.handleEnroll)
	mux.HandleFunc("GET /v1/agent/schedule", s.agentAuth(s.handleSchedule))
	mux.HandleFunc("POST /v1/agent/results", s.agentAuth(s.handleResults))
	// Admin.
	mux.HandleFunc("POST /v1/admin/enroll-tokens", s.admin(s.handleCreateToken))
	mux.HandleFunc("GET /v1/admin/probes", s.admin(s.handleAdminProbes))
	mux.HandleFunc("DELETE /v1/admin/probes/{id}", s.admin(s.handleDeleteProbe))
	mux.HandleFunc("GET /v1/admin/targets", s.admin(s.handleListTargets))
	mux.HandleFunc("POST /v1/admin/targets", s.admin(s.handleCreateTarget))
	mux.HandleFunc("DELETE /v1/admin/targets/{id}", s.admin(s.handleDeleteTarget))
	// Public API and metrics.
	mux.HandleFunc("GET /api/v1/probes", s.apiProbes)
	mux.HandleFunc("GET /api/v1/matrix", s.apiMatrix)
	mux.HandleFunc("GET /api/v1/history", s.apiHistory)
	mux.HandleFunc("GET /metrics", s.handleMetrics)
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) { w.Write([]byte("ok\n")) })
	// Web UI.
	mux.HandleFunc("GET /{$}", s.pageMatrix)
	mux.HandleFunc("GET /probes", s.pageProbes)
	mux.HandleFunc("GET /history", s.pageHistory)
	mux.HandleFunc("GET /robots.txt", s.handleRobots)
	mux.HandleFunc("GET /sitemap.xml", s.handleSitemap)
	mux.Handle("GET /static/", http.FileServerFS(web.FS))
	return s.headers(mux)
}

func (s *Server) headers(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Referrer-Policy", "strict-origin-when-cross-origin")
		h.Set("Content-Security-Policy", "default-src 'self'; script-src 'none'; style-src 'self'; img-src 'self' data:; frame-ancestors 'none'")
		if !s.opt.Public || !isPage(r.URL.Path) {
			h.Set("X-Robots-Tag", "noindex")
		}
		next.ServeHTTP(w, r)
	})
}

func isPage(p string) bool {
	return p == "/" || p == "/probes" || p == "/history" || strings.HasPrefix(p, "/static/") || p == "/robots.txt" || p == "/sitemap.xml"
}

// clientIP returns the caller's address. Behind one trusted reverse proxy
// the right-most X-Forwarded-For entry is the address the proxy saw.
func (s *Server) clientIP(r *http.Request) string {
	if s.opt.TrustProxy {
		if xff := r.Header.Get("X-Forwarded-For"); xff != "" {
			parts := strings.Split(xff, ",")
			if ip := net.ParseIP(strings.TrimSpace(parts[len(parts)-1])); ip != nil {
				return ip.String()
			}
		}
	}
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	_ = enc.Encode(v)
}

func writeError(w http.ResponseWriter, code int, msg string) {
	writeJSON(w, code, map[string]string{"error": msg})
}

func (s *Server) internalError(w http.ResponseWriter, err error) {
	s.log.Error("request failed", "err", err)
	writeError(w, http.StatusInternalServerError, "internal error")
}

func (s *Server) admin(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if s.opt.AdminToken == "" {
			writeError(w, http.StatusForbidden, "admin API is disabled: set PIKOPROBE_ADMIN_TOKEN")
			return
		}
		got, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
		if !ok || subtle.ConstantTimeCompare([]byte(got), []byte(s.opt.AdminToken)) != 1 {
			writeError(w, http.StatusUnauthorized, "missing or wrong admin token")
			return
		}
		next(w, r)
	}
}

var idEncoding = base32.NewEncoding("abcdefghijklmnopqrstuvwxyz234567").WithPadding(base32.NoPadding)

func newID(prefix string, n int) string {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return prefix + idEncoding.EncodeToString(b)
}

func decodeJSON(r *http.Request, w http.ResponseWriter, limit int64, v any) error {
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, limit))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return errors.New("invalid JSON body: " + err.Error())
	}
	return nil
}

// recentSet remembers keys for a while, to drop duplicate result batches.
type recentSet struct {
	mu   sync.Mutex
	ttl  time.Duration
	max  int
	keys map[string]time.Time
}

func newRecentSet(ttl time.Duration, max int) *recentSet {
	return &recentSet{ttl: ttl, max: max, keys: map[string]time.Time{}}
}

// Add returns false if the key was already present.
func (rs *recentSet) Add(key string, now time.Time) bool {
	rs.mu.Lock()
	defer rs.mu.Unlock()
	if t, ok := rs.keys[key]; ok && now.Sub(t) < rs.ttl {
		return false
	}
	if len(rs.keys) >= rs.max {
		for k, t := range rs.keys {
			if now.Sub(t) >= rs.ttl {
				delete(rs.keys, k)
			}
		}
		if len(rs.keys) >= rs.max { // still full: forget an arbitrary half
			i := 0
			for k := range rs.keys {
				if i%2 == 0 {
					delete(rs.keys, k)
				}
				i++
			}
		}
	}
	rs.keys[key] = now
	return true
}

func (rs *recentSet) Remove(key string) {
	rs.mu.Lock()
	delete(rs.keys, key)
	rs.mu.Unlock()
}
