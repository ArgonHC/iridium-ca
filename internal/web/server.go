// Package web serves Iridium's admin interface (HTTPS) and the public
// read-only repository for CA certificates and CRLs (plain HTTP).
package web

import (
	"bytes"
	"embed"
	"errors"
	"fmt"
	"html/template"
	"io/fs"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/ArgonHC/iridium-ca/internal/acme"
	"github.com/ArgonHC/iridium-ca/internal/auth"
	"github.com/ArgonHC/iridium-ca/internal/buildinfo"
	"github.com/ArgonHC/iridium-ca/internal/config"
	"github.com/ArgonHC/iridium-ca/internal/core"
	"github.com/ArgonHC/iridium-ca/internal/keystore"
	"github.com/ArgonHC/iridium-ca/internal/monitor"
	"github.com/ArgonHC/iridium-ca/internal/notify"
	"github.com/ArgonHC/iridium-ca/internal/pki"
	"github.com/ArgonHC/iridium-ca/internal/update"
)

//go:embed templates/*.html
var templateFS embed.FS

//go:embed static
var staticFS embed.FS

// Server is the admin UI.
type Server struct {
	Core       *core.Core
	Cfg        *config.Config
	Log        *slog.Logger
	sessions   *sessionStore
	loginLimit *auth.Limiter
	ipLimit    *auth.Limiter
	pages      map[string]*template.Template
	adminHost  string
	ACME       *acme.Service
	Notify     *notify.Service
	Monitor    *monitor.Service
	TLS        *TLSManager
	Updates    *update.Checker
	mu         sync.Mutex
	pending    map[string]pendingTOTP
}

type pendingTOTP struct {
	secret  string
	expires time.Time
}

// New builds the admin server.
func New(c *core.Core, cfg *config.Config, log *slog.Logger) (*Server, error) {
	s := &Server{Core: c, Cfg: cfg, Log: log, sessions: newSessionStore(cfg.SessionIdleMinutes, cfg.SessionMaxHours),
		loginLimit: auth.NewLimiter(10, 15*time.Minute), ipLimit: auth.NewLimiter(600, 15*time.Minute), pending: map[string]pendingTOTP{}}
	if u, err := url.Parse(cfg.AdminBaseURL); err == nil {
		s.adminHost = u.Host
	}
	if err := s.loadTemplates(); err != nil {
		return nil, err
	}
	return s, nil
}

var funcs = template.FuncMap{
	"date": func(t time.Time) string {
		if t.IsZero() {
			return "—"
		}
		return t.Local().Format("2006-01-02")
	},
	"datetime": func(t time.Time) string {
		if t.IsZero() {
			return "—"
		}
		return t.Local().Format("2006-01-02 15:04")
	},
	"daysLeft":  func(t time.Time) int { return int(time.Until(t).Hours() / 24) },
	"join":      strings.Join,
	"keyLabel":  pki.KeyTypeLabel,
	"roleLabel": core.RoleLabel,
	"reason":    pki.ReasonLabel,
	"add":       func(a, b int) int { return a + b },
	"sub":       func(a, b int) int { return a - b },
	"fp": func(hexstr string) string {
		var b strings.Builder
		for i := 0; i+1 < len(hexstr); i += 2 {
			if i > 0 {
				b.WriteByte(':')
			}
			b.WriteString(strings.ToUpper(hexstr[i : i+2]))
		}
		return b.String()
	},
	"trimPrefix": strings.TrimPrefix,
	"hasPrefix":  strings.HasPrefix,
	"lower":      strings.ToLower,
	"statusClass": func(s string) string {
		switch s {
		case "active", "success", "valid", "sent":
			return "ok"
		case "expiring", "pending", "retired", "superseded", "processing":
			return "warn"
		case "revoked", "expired", "failure", "denied", "invalid", "disabled", "suspended", "failed":
			return "bad"
		}
		return "neutral"
	},
	"dict": func(kv ...any) map[string]any {
		m := map[string]any{}
		for i := 0; i+1 < len(kv); i += 2 {
			m[fmt.Sprint(kv[i])] = kv[i+1]
		}
		return m
	},
	"slice": func(list []string, n int) []string {
		if len(list) > n {
			return list[:n]
		}
		return list
	},
}

func (s *Server) loadTemplates() error {
	base, err := template.New("base").Funcs(funcs).ParseFS(templateFS, "templates/layout.html")
	if err != nil {
		return err
	}
	s.pages = map[string]*template.Template{}
	entries, err := fs.Glob(templateFS, "templates/*.html")
	if err != nil {
		return err
	}
	for _, e := range entries {
		name := strings.TrimSuffix(strings.TrimPrefix(e, "templates/"), ".html")
		if name == "layout" {
			continue
		}
		t, err := template.Must(base.Clone()).ParseFS(templateFS, e)
		if err != nil {
			return fmt.Errorf("template %s: %w", name, err)
		}
		s.pages[name] = t
	}
	return nil
}

// Handler returns the admin HTTP handler.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	static, _ := fs.Sub(staticFS, "static")
	mux.Handle("GET /static/", http.StripPrefix("/static/", cacheStatic(http.FileServerFS(static))))
	mux.HandleFunc("GET /healthz", s.healthz)

	mux.HandleFunc("GET /login", s.loginPage)
	mux.HandleFunc("POST /login", s.loginPost)
	mux.HandleFunc("GET /login/mfa", s.mfaPage)
	mux.HandleFunc("POST /login/mfa", s.mfaPost)
	mux.HandleFunc("POST /logout", s.logout)

	a := s.authed
	mux.Handle("GET /account/totp", s.authedAllowIncomplete(s.totpSetupPage))
	mux.Handle("POST /account/totp", s.authedAllowIncomplete(s.totpSetupPost))
	mux.Handle("GET /account/password", s.authedAllowIncomplete(s.passwordPage))
	mux.Handle("POST /account/password", s.authedAllowIncomplete(s.passwordPost))
	mux.Handle("GET /account", a(s.accountPage))
	mux.Handle("GET /reauth", a(s.reauthPage))
	mux.Handle("POST /reauth", a(s.reauthPost))
	mux.Handle("POST /tenant/switch", a(s.switchTenant))

	mux.Handle("GET /{$}", a(s.dashboard))
	mux.Handle("GET /unseal", a(s.unsealPage))
	mux.Handle("POST /unseal", a(s.unsealPost))
	mux.Handle("POST /seal", a(s.sealPost))

	mux.Handle("GET /certs", a(s.certList))
	mux.Handle("GET /certs/{id}", a(s.certDetail))
	mux.Handle("GET /certs/{id}/download", a(s.certDownload))
	mux.Handle("POST /certs/{id}/revoke", a(s.certRevoke))
	mux.Handle("POST /certs/{id}/renew", a(s.certRenew))
	mux.Handle("GET /issue", a(s.issuePage))
	mux.Handle("POST /issue", a(s.issuePost))

	mux.Handle("GET /cas", a(s.caList))
	mux.Handle("POST /cas/root", a(s.caCreateRoot))
	mux.Handle("POST /cas/intermediate", a(s.caCreateIntermediate))
	mux.Handle("POST /cas/import-root", a(s.caImportRoot))
	mux.Handle("POST /cas/pending", a(s.caCreatePending))
	mux.Handle("GET /cas/{id}", a(s.caDetail))
	mux.Handle("GET /cas/{id}/file/{name}", a(s.caFile))
	mux.Handle("GET /cas/{id}/trust/{kind}", a(s.trustDownload))
	mux.Handle("POST /cas/{id}/activate", a(s.caActivate))
	mux.Handle("POST /cas/{id}/crl", a(s.caImportCRL))
	mux.Handle("POST /cas/{id}/refresh-crl", a(s.caRefreshCRL))
	mux.Handle("POST /cas/{id}/revoke", a(s.caRevoke))
	mux.Handle("POST /cas/{id}/retire", a(s.caRetire))

	mux.Handle("GET /profiles", a(s.profilesPage))
	mux.Handle("POST /profiles", a(s.profileSave))
	mux.Handle("POST /profiles/{slug}/disable", a(s.profileDisable))

	mux.Handle("GET /tenants", a(s.tenantsPage))
	mux.Handle("POST /tenants", a(s.tenantCreate))
	mux.Handle("GET /tenant/settings", a(s.tenantSettingsPage))
	mux.Handle("POST /tenant/settings", a(s.tenantSettingsPost))

	mux.Handle("GET /users", a(s.usersPage))
	mux.Handle("POST /users", a(s.userCreate))
	mux.Handle("POST /users/{id}/{action}", a(s.userAction))

	mux.Handle("GET /audit", a(s.auditPage))
	mux.Handle("POST /audit/verify", a(s.auditVerify))
	mux.Handle("GET /audit/export", a(s.auditExport))

	mux.Handle("GET /settings", a(s.settingsPage))
	mux.Handle("POST /settings", a(s.settingsPost))
	mux.Handle("POST /settings/passphrase", a(s.passphrasePost))

	s.extRoutes(mux)
	s.v02Routes(mux)
	s.sshRoutes(mux)
	s.v03Routes(mux)
	ui := s.secure(mux)
	api := s.apiHandler()
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/api/") || r.URL.Path == "/metrics" {
			api.ServeHTTP(w, r)
			return
		}
		ui.ServeHTTP(w, r)
	})
}

func cacheStatic(h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "public, max-age=3600")
		h.ServeHTTP(w, r)
	})
}

func (s *Server) healthz(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	state := "sealed"
	if s.Core.Keys.Unsealed() {
		state = "unsealed"
	}
	if !s.Core.IsSetup() {
		state = "uninitialised"
	}
	fmt.Fprintf(w, `{"status":"ok","state":%q,"version":%q}`, state, buildinfo.Version)
}

// clientIP returns the remote address without port.
func clientIP(r *http.Request) string {
	h, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return h
}

// page is the data passed to every template.
type page struct {
	Title      string
	Nav        string
	User       core.User
	Actor      core.Actor
	Tenant     core.Tenant
	Tenants    []core.Tenant
	CSRF       string
	Flash      string
	FlashErr   string
	Sealed     bool
	Super      bool
	Version    string
	PKIHost    string
	Update     update.Status
	HostIssues int
	Data       any
	srv        *Server
}

// Can is callable from templates: {{if .Can "issue"}}.
func (p page) Can(perm string) bool { return p.srv.Core.Can(p.Actor, perm, p.Tenant.ID) }

func (s *Server) render(w http.ResponseWriter, r *http.Request, name, title, nav string, data any) {
	t, ok := s.pages[name]
	if !ok {
		http.Error(w, "template missing: "+name, http.StatusInternalServerError)
		return
	}
	p := page{Title: title, Nav: nav, Data: data, Sealed: !s.Core.Keys.Unsealed(), Version: buildinfo.Version, PKIHost: s.Cfg.PKIHost, srv: s}
	if sess := sessionFrom(r); sess != nil {
		p.CSRF = sess.CSRF
		p.Flash, p.FlashErr = sess.popFlash()
		if sess.UserID != "" {
			if u, err := s.Core.User(sess.UserID); err == nil {
				p.User = u
				p.Actor = s.actor(r)
				p.Super = u.Role == core.RoleSuperAdmin
				if p.Super {
					if s.Updates != nil {
						p.Update = s.Updates.Status()
					}
					p.HostIssues = s.hostIssues()
				}
				p.Tenant, _ = s.Core.Tenant(sess.TenantID)
				p.Tenants = s.Core.Tenants(p.Actor)
			}
		}
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	var buf bytes.Buffer
	if err := t.ExecuteTemplate(&buf, "layout", p); err != nil {
		s.Log.Error("render", "page", name, "err", err)
		http.Error(w, "template error", http.StatusInternalServerError)
		return
	}
	if lang := s.language(r, p.User.Language); lang != "en" {
		w.Write(translateHTML(buf.Bytes(), lang))
		return
	}
	w.Write(buf.Bytes())
}

func (s *Server) fail(w http.ResponseWriter, r *http.Request, status int, msg string) {
	w.WriteHeader(status)
	s.render(w, r, "error", "Error", "", map[string]any{"Status": status, "Message": msg})
}

// back redirects to the referring page (same origin only) or fallback.
func (s *Server) back(w http.ResponseWriter, r *http.Request, fallback string) {
	if ref, err := url.Parse(r.Referer()); err == nil && ref.Host == r.Host && strings.HasPrefix(ref.Path, "/") {
		target := ref.Path
		if ref.RawQuery != "" {
			target += "?" + ref.RawQuery
		}
		http.Redirect(w, r, target, http.StatusSeeOther)
		return
	}
	http.Redirect(w, r, fallback, http.StatusSeeOther)
}

func (s *Server) flash(r *http.Request, msg string) {
	if sess := sessionFrom(r); sess != nil {
		sess.setFlash(msg, false)
	}
}

func (s *Server) flashErr(r *http.Request, err error) {
	if sess := sessionFrom(r); sess != nil {
		msg := err.Error()
		if errors.Is(err, keystore.ErrSealed) {
			msg = "The CA is sealed. A super admin has to unseal it first."
		}
		sess.setFlash(msg, true)
	}
}

func (s *Server) actor(r *http.Request) core.Actor {
	sess := sessionFrom(r)
	if sess == nil || sess.UserID == "" {
		return core.Actor{Type: "anonymous", IP: clientIP(r)}
	}
	u, err := s.Core.User(sess.UserID)
	if err != nil {
		return core.Actor{Type: "anonymous", IP: clientIP(r)}
	}
	return core.Actor{Type: "user", ID: u.ID, Name: u.Username, TenantID: u.TenantID, Role: u.Role, IP: clientIP(r)}
}

// tenantID returns the tenant the request works in.
func (s *Server) tenantID(r *http.Request) string {
	if sess := sessionFrom(r); sess != nil {
		return sess.TenantID
	}
	return ""
}

// GC drops expired sessions, pending TOTP enrolments and stale rate-limit buckets.
func (s *Server) GC() {
	s.sessions.GC()
	now := time.Now()
	s.mu.Lock()
	for id, p := range s.pending {
		if now.After(p.expires) {
			delete(s.pending, id)
		}
	}
	s.mu.Unlock()
	s.loginLimit.GC()
	s.ipLimit.GC()
}
