package web

import (
	"context"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/ArgonHC/iridium-ca/internal/auth"
	"github.com/ArgonHC/iridium-ca/internal/core"
)

const cookieName = "__Host-iridium"

// session is server-side state; the cookie only carries a random token whose
// SHA-256 is the map key. Sessions live in memory: a restart logs everyone out.
type session struct {
	mu        sync.Mutex
	key       string
	UserID    string
	TenantID  string
	MFADone   bool
	Created   time.Time
	LastSeen  time.Time
	ReauthAt  time.Time
	CSRF      string
	flash     string
	flashErr  bool
	IP        string
	UserAgent string
}

func (s *session) setFlash(msg string, isErr bool) {
	s.mu.Lock()
	s.flash, s.flashErr = msg, isErr
	s.mu.Unlock()
}

func (s *session) popFlash() (ok, bad string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.flash == "" {
		return "", ""
	}
	m := s.flash
	s.flash = ""
	if s.flashErr {
		return "", m
	}
	return m, ""
}

type sessionStore struct {
	mu   sync.Mutex
	m    map[string]*session
	idle time.Duration
	max  time.Duration
}

func newSessionStore(idleMin, maxHours int) *sessionStore {
	if idleMin <= 0 {
		idleMin = 30
	}
	if maxHours <= 0 {
		maxHours = 12
	}
	return &sessionStore{m: map[string]*session{}, idle: time.Duration(idleMin) * time.Minute, max: time.Duration(maxHours) * time.Hour}
}

func (st *sessionStore) get(r *http.Request) *session {
	c, err := r.Cookie(cookieName)
	if err != nil || c.Value == "" {
		return nil
	}
	key := auth.TokenHash(c.Value)
	st.mu.Lock()
	defer st.mu.Unlock()
	s := st.m[key]
	if s == nil {
		return nil
	}
	now := time.Now()
	if now.Sub(s.LastSeen) > st.idle || now.Sub(s.Created) > st.max {
		delete(st.m, key)
		return nil
	}
	s.LastSeen = now
	return s
}

// create starts a new session (rotating any old one) and sets the cookie.
func (st *sessionStore) create(w http.ResponseWriter, r *http.Request, old *session) *session {
	tok := auth.RandomToken(32)
	s := &session{key: auth.TokenHash(tok), Created: time.Now(), LastSeen: time.Now(), CSRF: auth.RandomToken(24), IP: clientIP(r), UserAgent: r.UserAgent()}
	st.mu.Lock()
	if old != nil {
		delete(st.m, old.key)
	}
	if len(st.m) > 50_000 {
		st.gcLocked()
	}
	st.m[s.key] = s
	st.mu.Unlock()
	http.SetCookie(w, &http.Cookie{Name: cookieName, Value: tok, Path: "/", Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode})
	return s
}

func (st *sessionStore) destroy(w http.ResponseWriter, s *session) {
	if s != nil {
		st.mu.Lock()
		delete(st.m, s.key)
		st.mu.Unlock()
	}
	http.SetCookie(w, &http.Cookie{Name: cookieName, Value: "", Path: "/", Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode, MaxAge: -1})
}

// dropUser ends all sessions of a user (password reset, disable).
func (st *sessionStore) dropUser(userID string) {
	st.mu.Lock()
	for k, s := range st.m {
		if s.UserID == userID {
			delete(st.m, k)
		}
	}
	st.mu.Unlock()
}

func (st *sessionStore) gcLocked() {
	now := time.Now()
	for k, s := range st.m {
		if now.Sub(s.LastSeen) > st.idle || now.Sub(s.Created) > st.max {
			delete(st.m, k)
		}
	}
}

// GC removes expired sessions.
func (st *sessionStore) GC() {
	st.mu.Lock()
	st.gcLocked()
	st.mu.Unlock()
}

type ctxKey struct{}

func sessionFrom(r *http.Request) *session {
	s, _ := r.Context().Value(ctxKey{}).(*session)
	return s
}

func withSession(r *http.Request, s *session) *http.Request {
	return r.WithContext(context.WithValue(r.Context(), ctxKey{}, s))
}

// secure adds security headers, loads the session and enforces CSRF checks.
func (s *Server) secure(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Content-Security-Policy", "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'")
		h.Set("Strict-Transport-Security", "max-age=31536000")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Referrer-Policy", "same-origin")
		h.Set("Permissions-Policy", "camera=(), microphone=(), geolocation=(), payment=(), usb=()")
		h.Set("Cross-Origin-Opener-Policy", "same-origin")
		h.Set("Cross-Origin-Resource-Policy", "same-origin")
		h.Set("X-Frame-Options", "DENY")
		if !strings.HasPrefix(r.URL.Path, "/static/") {
			h.Set("Cache-Control", "no-store")
		}
		defer func() {
			if rec := recover(); rec != nil {
				s.Log.Error("panic", "path", r.URL.Path, "err", rec)
				http.Error(w, "internal error", http.StatusInternalServerError)
			}
		}()
		if !s.ipLimit.Allow("req|"+clientIP(r)+"|"+r.Method) && r.Method == http.MethodPost {
			http.Error(w, "too many requests", http.StatusTooManyRequests)
			return
		}
		sess := s.sessions.get(r)
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			if !s.sameOrigin(r) {
				http.Error(w, "cross-origin request blocked", http.StatusForbidden)
				return
			}
			r.Body = http.MaxBytesReader(w, r.Body, 2<<20)
			if err := r.ParseMultipartForm(1 << 20); err != nil && err != http.ErrNotMultipart {
				http.Error(w, "bad request", http.StatusBadRequest)
				return
			}
			if sess == nil || r.PostFormValue("csrf") == "" || r.PostFormValue("csrf") != sess.CSRF {
				http.Error(w, "invalid or expired form; reload the page and try again", http.StatusForbidden)
				return
			}
		}
		if sess != nil {
			r = withSession(r, sess)
		}
		next.ServeHTTP(w, r)
	})
}

// sameOrigin implements Fetch-Metadata / Origin based CSRF protection
// (the approach of Go 1.25's http.CrossOriginProtection).
func (s *Server) sameOrigin(r *http.Request) bool {
	switch r.Header.Get("Sec-Fetch-Site") {
	case "same-origin", "none":
		return true
	case "":
	default:
		return false
	}
	origin := r.Header.Get("Origin")
	if origin == "" {
		return true // non-browser client; the CSRF token still has to match
	}
	u, err := url.Parse(origin)
	if err != nil {
		return false
	}
	return u.Host == r.Host || u.Host == s.adminHost
}

// authed requires a fully logged-in user (password, second factor, no
// pending password change).
func (s *Server) authed(h http.HandlerFunc) http.Handler {
	return s.requireLogin(h, false)
}

// authedAllowIncomplete allows users who still have to set up TOTP or change
// their password.
func (s *Server) authedAllowIncomplete(h http.HandlerFunc) http.Handler {
	return s.requireLogin(h, true)
}

func (s *Server) requireLogin(h http.HandlerFunc, allowIncomplete bool) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !s.Core.IsSetup() {
			s.fail(w, r, http.StatusServiceUnavailable, "Iridium is not initialised yet. Run 'sudo iridium setup' on the server.")
			return
		}
		sess := sessionFrom(r)
		if sess == nil || sess.UserID == "" {
			http.Redirect(w, r, "/login?next="+url.QueryEscape(r.URL.RequestURI()), http.StatusSeeOther)
			return
		}
		u, err := s.Core.User(sess.UserID)
		if err != nil || u.Status != "active" {
			s.sessions.destroy(w, sess)
			http.Redirect(w, r, "/login", http.StatusSeeOther)
			return
		}
		if !sess.MFADone {
			http.Redirect(w, r, "/login/mfa", http.StatusSeeOther)
			return
		}
		if !allowIncomplete {
			if s.Core.MFARequired(u) && !u.TOTPEnabled {
				http.Redirect(w, r, "/account/totp", http.StatusSeeOther)
				return
			}
			if u.MustChangePassword {
				http.Redirect(w, r, "/account/password", http.StatusSeeOther)
				return
			}
		}
		if sess.TenantID == "" {
			sess.TenantID = u.TenantID
			if sess.TenantID == "" {
				sess.TenantID = core.SystemTenantID
			}
		}
		h(w, r)
	})
}

// recentAuth enforces step-up re-authentication for sensitive actions. It
// returns false after redirecting to the password prompt.
func (s *Server) recentAuth(w http.ResponseWriter, r *http.Request) bool {
	sess := sessionFrom(r)
	if sess != nil && time.Since(sess.ReauthAt) < 5*time.Minute {
		return true
	}
	next := "/"
	if ref, err := url.Parse(r.Referer()); err == nil && ref.Host == r.Host {
		next = ref.RequestURI()
	}
	http.Redirect(w, r, "/reauth?next="+url.QueryEscape(next), http.StatusSeeOther)
	return false
}
