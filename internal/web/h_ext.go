package web

import (
	"net/http"
	"strconv"
	"strings"

	"github.com/ArgonHC/iridium-ca/internal/acme"
	"github.com/ArgonHC/iridium-ca/internal/core"
	"github.com/ArgonHC/iridium-ca/internal/notify"
)

func (s *Server) extRoutes(mux *http.ServeMux) {
	a := s.authed
	if s.ACME != nil {
		mux.Handle("GET /acme", a(s.acmePage))
		mux.Handle("POST /acme/provisioners", a(s.acmeCreate))
		mux.Handle("POST /acme/provisioners/{id}/toggle", a(s.acmeToggle))
		mux.Handle("POST /acme/provisioners/{id}/eab", a(s.acmeCreateEAB))
		mux.Handle("POST /acme/eab/{kid}/delete", a(s.acmeDeleteEAB))
		mux.Handle("POST /acme/accounts/{id}/deactivate", a(s.acmeDeactivate))
	}
	if s.Notify != nil {
		mux.Handle("GET /notifications", a(s.notifyPage))
		mux.Handle("POST /notifications/channels", a(s.notifyChannel))
		mux.Handle("POST /notifications/rules", a(s.notifyRule))
		mux.Handle("POST /notifications/{kind}/{id}/delete", a(s.notifyDelete))
		mux.Handle("POST /notifications/channels/{id}/test", a(s.notifyTest))
	}
}

type provView struct {
	P        acme.Provisioner
	Dir      string
	CAName   string
	EAB      []acme.EABKey
	Accounts []acme.Account
	Events   []acme.DiagEvent
}

func (s *Server) acmePage(w http.ResponseWriter, r *http.Request) {
	tid := s.tenantID(r)
	if !s.Core.Can(s.actor(r), core.PermPolicy, tid) {
		s.fail(w, r, http.StatusForbidden, "permission denied")
		return
	}
	s.render(w, r, "acme", "ACME", "acme", s.acmeData(tid))
}

func (s *Server) acmeData(tid string) map[string]any {
	var views []provView
	for _, p := range s.ACME.Provisioners(tid) {
		ca, _ := s.Core.CA(p.CAID)
		views = append(views, provView{P: p, Dir: s.ACME.DirectoryURL(p), CAName: ca.Name, EAB: s.ACME.EABKeys(p.ID), Accounts: s.ACME.Accounts(p.ID),
			Events: s.ACME.Events(p.ID)})
	}
	var profiles []any
	for _, p := range s.Core.Profiles(tid) {
		if p.ServerAuth() {
			profiles = append(profiles, p)
		}
	}
	return map[string]any{"Provs": views, "CAs": s.Core.IssuingCAs(tid), "Profiles": profiles, "HTTPPort": s.Cfg.ACMEHTTP01Port}
}

func (s *Server) acmeCreate(w http.ResponseWriter, r *http.Request) {
	if !s.recentAuth(w, r) {
		return
	}
	in := acme.ProvisionerInput{TenantID: s.tenantID(r), Name: r.PostFormValue("name"), Slug: r.PostFormValue("slug"), CAID: r.PostFormValue("ca"),
		ProfileID: r.PostFormValue("profile"), RequireEAB: r.PostFormValue("eab") == "on", DNS01: r.PostFormValue("dns01") == "on",
		AllowIP: r.PostFormValue("ip") == "on", AllowedDomains: lines(r.PostFormValue("domains")), SourceCIDRs: lines(r.PostFormValue("cidrs")),
		ValidityDays: atoi(r.PostFormValue("days"), 0), SubjectFromTenant: r.PostFormValue("subject") == "on"}
	if _, err := s.ACME.CreateProvisioner(s.actor(r), in); err != nil {
		s.flashErr(r, err)
	} else {
		s.flash(r, "ACME directory created.")
	}
	http.Redirect(w, r, "/acme", http.StatusSeeOther)
}

func (s *Server) acmeToggle(w http.ResponseWriter, r *http.Request) {
	p, ok := s.ACME.Provisioner(r.PathValue("id"))
	if !ok || p.TenantID != s.tenantID(r) {
		s.fail(w, r, http.StatusNotFound, "not found")
		return
	}
	if err := s.ACME.SetEnabled(s.actor(r), p.ID, !p.Enabled); err != nil {
		s.flashErr(r, err)
	}
	http.Redirect(w, r, "/acme", http.StatusSeeOther)
}

func (s *Server) acmeCreateEAB(w http.ResponseWriter, r *http.Request) {
	if !s.recentAuth(w, r) {
		return
	}
	p, ok := s.ACME.Provisioner(r.PathValue("id"))
	if !ok || p.TenantID != s.tenantID(r) {
		s.fail(w, r, http.StatusNotFound, "not found")
		return
	}
	kid, key, err := s.ACME.CreateEAB(s.actor(r), p.ID, r.PostFormValue("label"), atoi(r.PostFormValue("days"), 0))
	if err != nil {
		s.flashErr(r, err)
		http.Redirect(w, r, "/acme", http.StatusSeeOther)
		return
	}
	s.render(w, r, "eab", "EAB credentials", "acme", map[string]any{"Kid": kid, "Key": key, "Dir": s.ACME.DirectoryURL(p), "P": p,
		"Host": s.Cfg.PKIHost, "Label": r.PostFormValue("label")})
}

func (s *Server) acmeDeleteEAB(w http.ResponseWriter, r *http.Request) {
	if err := s.ACME.DeleteEAB(s.actor(r), r.PathValue("kid")); err != nil {
		s.flashErr(r, err)
	} else {
		s.flash(r, "EAB key deleted. Accounts already bound to it keep working; deactivate them separately if needed.")
	}
	http.Redirect(w, r, "/acme", http.StatusSeeOther)
}

func (s *Server) acmeDeactivate(w http.ResponseWriter, r *http.Request) {
	if err := s.ACME.DeactivateAccount(s.actor(r), r.PathValue("id")); err != nil {
		s.flashErr(r, err)
	} else {
		s.Core.Audit(s.actor(r), "acme.account.deactivate", "acme_account", r.PathValue("id"), "success", map[string]any{"tenant": s.tenantID(r)})
		s.flash(r, "Account deactivated.")
	}
	http.Redirect(w, r, "/acme", http.StatusSeeOther)
}

func (s *Server) notifyPage(w http.ResponseWriter, r *http.Request) {
	tid := s.tenantID(r)
	if !s.Core.Can(s.actor(r), core.PermPolicy, tid) {
		s.fail(w, r, http.StatusForbidden, "permission denied")
		return
	}
	chans := s.Notify.Channels(tid)
	names := map[string]string{}
	for _, c := range chans {
		names[c.ID] = c.Name
	}
	st := s.Core.Settings()
	s.render(w, r, "notifications", "Notifications", "notifications", map[string]any{"Channels": chans, "Rules": s.Notify.Rules(tid),
		"Names": names, "Events": notify.Events, "Presets": notify.WebhookPresets, "Allow": st.WebhookAllowlist, "SMTP": st.SMTPHost != "",
		"System": tid == core.SystemTenantID})
}

func (s *Server) notifyChannel(w http.ResponseWriter, r *http.Request) {
	ch := notify.Channel{TenantID: s.tenantID(r), Kind: r.PostFormValue("kind"), Name: r.PostFormValue("name"), Preset: r.PostFormValue("preset"),
		Target: r.PostFormValue("target"), Enabled: true}
	if _, err := s.Notify.SaveChannel(s.actor(r), ch, r.PostFormValue("secret")); err != nil {
		s.flashErr(r, err)
	} else {
		s.flash(r, "Channel saved. Use “Test” to check it.")
	}
	http.Redirect(w, r, "/notifications", http.StatusSeeOther)
}

func (s *Server) notifyRule(w http.ResponseWriter, r *http.Request) {
	var th []int
	for _, f := range strings.FieldsFunc(r.PostFormValue("thresholds"), func(c rune) bool { return c == ',' || c == ' ' || c == '/' }) {
		if n, err := strconv.Atoi(f); err == nil && n >= 0 && n <= 3650 {
			th = append(th, n)
		}
	}
	rule := notify.Rule{TenantID: s.tenantID(r), Name: r.PostFormValue("name"), Event: r.PostFormValue("event"), Thresholds: th, ChannelIDs: r.PostForm["channels"]}
	if _, err := s.Notify.SaveRule(s.actor(r), rule); err != nil {
		s.flashErr(r, err)
	} else {
		s.flash(r, "Rule saved. Notifications are evaluated hourly.")
	}
	http.Redirect(w, r, "/notifications", http.StatusSeeOther)
}

func (s *Server) notifyDelete(w http.ResponseWriter, r *http.Request) {
	kind := "rule"
	if r.PathValue("kind") == "channels" {
		kind = "channel"
	}
	if err := s.Notify.Delete(s.actor(r), s.tenantID(r), kind, r.PathValue("id")); err != nil {
		s.flashErr(r, err)
	} else {
		s.flash(r, "Deleted.")
	}
	http.Redirect(w, r, "/notifications", http.StatusSeeOther)
}

func (s *Server) notifyTest(w http.ResponseWriter, r *http.Request) {
	if err := s.Notify.Test(s.actor(r), s.tenantID(r), r.PathValue("id")); err != nil {
		s.flashErr(r, err)
	} else {
		s.flash(r, "Test notification sent.")
	}
	http.Redirect(w, r, "/notifications", http.StatusSeeOther)
}
