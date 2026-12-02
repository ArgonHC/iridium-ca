package web

import (
	"html/template"

	"github.com/ArgonHC/iridium-ca/internal/qr"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/ArgonHC/iridium-ca/internal/auth"
	"github.com/ArgonHC/iridium-ca/internal/core"
)

// isLocalPath reports whether p is a path on this server: it starts with a
// single "/" (not "//" or "/\\", which browsers treat as another host) and
// contains no backslashes or control characters.
func isLocalPath(p string) bool {
	if p == "" || p[0] != '/' {
		return false
	}
	if len(p) > 1 && (p[1] == '/' || p[1] == '\\') {
		return false
	}
	for _, c := range p {
		if c == '\\' || c < 0x20 || c == 0x7f {
			return false
		}
	}
	return true
}

func safeNext(next string) string {
	if !isLocalPath(next) {
		return "/"
	}
	return next
}

func (s *Server) loginPage(w http.ResponseWriter, r *http.Request) {
	sess := sessionFrom(r)
	if sess != nil && sess.UserID != "" && sess.MFADone {
		http.Redirect(w, r, "/", http.StatusSeeOther)
		return
	}
	if sess == nil {
		sess = s.sessions.create(w, r, nil)
		r = withSession(r, sess)
	}
	s.render(w, r, "login", "Sign in", "", map[string]any{"Next": safeNext(r.URL.Query().Get("next")), "Setup": s.Core.IsSetup()})
}

func (s *Server) loginPost(w http.ResponseWriter, r *http.Request) {
	username := strings.TrimSpace(r.PostFormValue("username"))
	ip := clientIP(r)
	if !s.loginLimit.Allow("ip|"+ip) || !s.loginLimit.Allow("user|"+strings.ToLower(username)) {
		s.flashErr(r, core.ErrLocked)
		http.Redirect(w, r, "/login", http.StatusSeeOther)
		return
	}
	u, err := s.Core.Authenticate(username, r.PostFormValue("password"), ip)
	if err != nil {
		s.flashErr(r, err)
		http.Redirect(w, r, "/login", http.StatusSeeOther)
		return
	}
	old := sessionFrom(r)
	sess := s.sessions.create(w, r, old) // rotate the session id on login
	sess.UserID, sess.TenantID, sess.ReauthAt = u.ID, u.TenantID, time.Now()
	if sess.TenantID == "" {
		sess.TenantID = core.SystemTenantID
	}
	next := safeNext(r.PostFormValue("next"))
	if u.TOTPEnabled {
		http.Redirect(w, r, "/login/mfa?next="+url.QueryEscape(next), http.StatusSeeOther)
		return
	}
	// No second factor yet: the session continues straight into enrolment
	// (mandatory for admins and, by default, everyone).
	sess.MFADone = true
	s.Core.CompleteLogin(u, ip, "none")
	http.Redirect(w, r, next, http.StatusSeeOther)
}

func (s *Server) mfaPage(w http.ResponseWriter, r *http.Request) {
	sess := sessionFrom(r)
	if sess == nil || sess.UserID == "" {
		http.Redirect(w, r, "/login", http.StatusSeeOther)
		return
	}
	s.render(w, r, "mfa", "Two-factor authentication", "", map[string]any{"Next": safeNext(r.URL.Query().Get("next"))})
}

func (s *Server) mfaPost(w http.ResponseWriter, r *http.Request) {
	sess := sessionFrom(r)
	if sess == nil || sess.UserID == "" {
		http.Redirect(w, r, "/login", http.StatusSeeOther)
		return
	}
	if !s.loginLimit.Allow("mfa|" + sess.UserID) {
		s.flashErr(r, core.ErrLocked)
		http.Redirect(w, r, "/login/mfa", http.StatusSeeOther)
		return
	}
	method, err := s.Core.VerifySecondFactor(sess.UserID, r.PostFormValue("code"), clientIP(r))
	if err != nil {
		s.flashErr(r, err)
		http.Redirect(w, r, "/login/mfa", http.StatusSeeOther)
		return
	}
	u, _ := s.Core.User(sess.UserID)
	sess.MFADone, sess.ReauthAt = true, time.Now()
	s.Core.CompleteLogin(u, clientIP(r), method)
	if method == "recovery-code" {
		sess.setFlash("You signed in with a recovery code. Set up a new authenticator if you lost your device.", false)
	}
	http.Redirect(w, r, safeNext(r.PostFormValue("next")), http.StatusSeeOther)
}

func (s *Server) logout(w http.ResponseWriter, r *http.Request) {
	if sess := sessionFrom(r); sess != nil {
		if sess.UserID != "" {
			s.Core.Audit(s.actor(r), "auth.logout", "user", sess.UserID, "success", nil)
		}
		s.sessions.destroy(w, sess)
	}
	http.Redirect(w, r, "/login", http.StatusSeeOther)
}

func (s *Server) totpSetupPage(w http.ResponseWriter, r *http.Request) {
	u, _ := s.Core.User(sessionFrom(r).UserID)
	s.mu.Lock()
	p, ok := s.pending[u.ID]
	if !ok || time.Now().After(p.expires) {
		p = pendingTOTP{secret: auth.NewTOTPSecret(), expires: time.Now().Add(15 * time.Minute)}
		s.pending[u.ID] = p
	}
	s.mu.Unlock()
	var grouped []string
	for i := 0; i < len(p.secret); i += 4 {
		grouped = append(grouped, p.secret[i:min(i+4, len(p.secret))])
	}
	s.render(w, r, "totp", "Set up two-factor authentication", "account", map[string]any{
		"Secret": strings.Join(grouped, " "), "URI": auth.TOTPURI("Iridium "+s.Cfg.PKIHost, u.Username, p.secret),
		"QR":       template.HTML(qr.SVGString(auth.TOTPURI("Iridium "+s.Cfg.PKIHost, u.Username, p.secret), 220)),
		"Required": s.Core.MFARequired(u), "Enabled": u.TOTPEnabled})
}

func (s *Server) totpSetupPost(w http.ResponseWriter, r *http.Request) {
	sess := sessionFrom(r)
	s.mu.Lock()
	p, ok := s.pending[sess.UserID]
	s.mu.Unlock()
	if !ok || time.Now().After(p.expires) {
		s.flashErr(r, errString("The setup expired. A new secret was generated; add it again."))
		http.Redirect(w, r, "/account/totp", http.StatusSeeOther)
		return
	}
	codes, err := s.Core.EnableTOTP(s.actor(r), sess.UserID, p.secret, r.PostFormValue("code"))
	if err != nil {
		s.flashErr(r, err)
		http.Redirect(w, r, "/account/totp", http.StatusSeeOther)
		return
	}
	s.mu.Lock()
	delete(s.pending, sess.UserID)
	s.mu.Unlock()
	s.render(w, r, "recovery", "Recovery codes", "account", map[string]any{"Codes": codes})
}

func (s *Server) passwordPage(w http.ResponseWriter, r *http.Request) {
	u, _ := s.Core.User(sessionFrom(r).UserID)
	s.render(w, r, "password", "Change password", "account", map[string]any{"Forced": u.MustChangePassword})
}

func (s *Server) passwordPost(w http.ResponseWriter, r *http.Request) {
	if r.PostFormValue("new") != r.PostFormValue("confirm") {
		s.flashErr(r, errString("The new passwords do not match."))
		http.Redirect(w, r, "/account/password", http.StatusSeeOther)
		return
	}
	if err := s.Core.ChangePassword(s.actor(r), r.PostFormValue("old"), r.PostFormValue("new")); err != nil {
		s.flashErr(r, err)
		http.Redirect(w, r, "/account/password", http.StatusSeeOther)
		return
	}
	s.flash(r, "Password changed.")
	http.Redirect(w, r, "/", http.StatusSeeOther)
}

func (s *Server) accountPage(w http.ResponseWriter, r *http.Request) {
	u, _ := s.Core.User(sessionFrom(r).UserID)
	s.render(w, r, "account", "Account", "account", map[string]any{"U": u, "RecoveryLeft": len(u.RecoveryHashes), "Tokens": s.Core.APITokens(u.ID)})
}

func (s *Server) reauthPage(w http.ResponseWriter, r *http.Request) {
	s.render(w, r, "reauth", "Confirm it's you", "", map[string]any{"Next": safeNext(r.URL.Query().Get("next"))})
}

func (s *Server) reauthPost(w http.ResponseWriter, r *http.Request) {
	sess := sessionFrom(r)
	if !s.loginLimit.Allow("reauth|" + sess.UserID) {
		s.flashErr(r, core.ErrLocked)
		http.Redirect(w, r, "/reauth", http.StatusSeeOther)
		return
	}
	if !s.Core.CheckPassword(sess.UserID, r.PostFormValue("password")) {
		s.Core.Audit(s.actor(r), "auth.reauth", "user", sess.UserID, "failure", nil)
		s.flashErr(r, errString("Wrong password."))
		http.Redirect(w, r, "/reauth?next="+url.QueryEscape(r.PostFormValue("next")), http.StatusSeeOther)
		return
	}
	sess.ReauthAt = time.Now()
	s.flash(r, "Confirmed. Repeat the action now.")
	http.Redirect(w, r, safeNext(r.PostFormValue("next")), http.StatusSeeOther)
}

func (s *Server) switchTenant(w http.ResponseWriter, r *http.Request) {
	a := s.actor(r)
	id := r.PostFormValue("tenant")
	if a.Role != core.RoleSuperAdmin {
		http.Redirect(w, r, "/", http.StatusSeeOther)
		return
	}
	if t, err := s.Core.Tenant(id); err == nil {
		sessionFrom(r).TenantID = t.ID
		s.flash(r, "Switched to tenant "+t.Name+".")
	}
	http.Redirect(w, r, "/", http.StatusSeeOther)
}

func (s *Server) unsealPage(w http.ResponseWriter, r *http.Request) {
	a := s.actor(r)
	if a.Role != core.RoleSuperAdmin {
		s.fail(w, r, http.StatusForbidden, "Only super admins can unseal Iridium.")
		return
	}
	s.render(w, r, "unseal", "Unseal", "settings", nil)
}

func (s *Server) unsealPost(w http.ResponseWriter, r *http.Request) {
	a := s.actor(r)
	if a.Role != core.RoleSuperAdmin {
		s.fail(w, r, http.StatusForbidden, "Only super admins can unseal Iridium.")
		return
	}
	if !s.loginLimit.Allow("unseal|" + clientIP(r)) {
		s.flashErr(r, core.ErrLocked)
		http.Redirect(w, r, "/unseal", http.StatusSeeOther)
		return
	}
	if err := s.Core.Unseal(a, r.PostFormValue("secret")); err != nil {
		s.flashErr(r, err)
		http.Redirect(w, r, "/unseal", http.StatusSeeOther)
		return
	}
	s.flash(r, "Unsealed. Issuance and CRL signing are available.")
	http.Redirect(w, r, "/", http.StatusSeeOther)
}

func (s *Server) sealPost(w http.ResponseWriter, r *http.Request) {
	a := s.actor(r)
	if a.Role != core.RoleSuperAdmin {
		s.fail(w, r, http.StatusForbidden, "Only super admins can seal Iridium.")
		return
	}
	s.Core.Seal(a)
	s.flash(r, "Sealed. All key material was removed from memory.")
	http.Redirect(w, r, "/", http.StatusSeeOther)
}

type errString string

func (e errString) Error() string { return string(e) }
