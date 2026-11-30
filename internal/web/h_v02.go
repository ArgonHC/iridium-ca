package web

import (
	"encoding/csv"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/ArgonHC/iridium-ca/internal/acme"
	"github.com/ArgonHC/iridium-ca/internal/core"
	"github.com/ArgonHC/iridium-ca/internal/monitor"
	"github.com/ArgonHC/iridium-ca/internal/pki"
)

func (s *Server) v02Routes(mux *http.ServeMux) {
	a := s.authed
	mux.Handle("GET /cas/migrate", a(s.migratePage))
	mux.Handle("POST /cas/migrate", a(s.migratePost))
	mux.Handle("POST /account/tokens", a(s.tokenCreate))
	mux.Handle("POST /account/tokens/{id}/delete", a(s.tokenDelete))
	mux.Handle("POST /account/language", s.authedAllowIncomplete(s.languagePost))
	mux.Handle("POST /certs/bulk", a(s.certBulk))
	mux.Handle("GET /certs/export.csv", a(s.certCSV))
	mux.Handle("POST /certs/{id}/request-renewal", a(s.certRequestRenewal))
	mux.Handle("POST /settings/remote-backup", a(s.remoteBackupPost))
	mux.Handle("POST /settings/remote-backup/run", a(s.remoteBackupRun))
	mux.Handle("POST /settings/service-tls", a(s.serviceTLSRenew))
	if s.Monitor != nil {
		mux.Handle("GET /endpoints", a(s.endpointsPage))
		mux.Handle("POST /endpoints", a(s.endpointAdd))
		mux.Handle("POST /endpoints/check", a(s.endpointCheck))
		mux.Handle("POST /endpoints/discover", a(s.endpointDiscover))
		mux.Handle("POST /endpoints/{id}/delete", a(s.endpointDelete))
	}
	if s.ACME != nil {
		mux.Handle("POST /acme/probe", a(s.acmeProbe))
	}
}

// ---------------------------------------------------------------------------
// Migration single-tier -> two-tier

func (s *Server) migratePage(w http.ResponseWriter, r *http.Request) {
	tid := s.tenantID(r)
	if !s.Core.Can(s.actor(r), core.PermCAs, tid) {
		s.fail(w, r, http.StatusForbidden, "permission denied")
		return
	}
	var single []core.CA
	org := ""
	for _, ca := range s.Core.CAsOf(tid) {
		if ca.Status == core.StatusActive && ca.Kind == core.KindRoot && ca.IssuesLeaves {
			single = append(single, ca)
			if x := ca.Cert(); x != nil && len(x.Subject.Organization) > 0 {
				org = x.Subject.Organization[0]
			}
		}
	}
	var dirs []acme.Provisioner
	if s.ACME != nil {
		dirs = s.ACME.Provisioners(tid)
	}
	s.render(w, r, "migrate", "Migrate to two-tier", "cas", map[string]any{"Single": single, "Org": org, "Dirs": dirs, "KeyTypes": pki.AllKeyTypes,
		"PKIHost": s.Cfg.PKIHost, "AltNames": s.Cfg.AltNames, "System": tid == core.SystemTenantID})
}

func (s *Server) migratePost(w http.ResponseWriter, r *http.Request) {
	if !s.recentAuth(w, r) {
		return
	}
	a, tid := s.actor(r), s.tenantID(r)
	if r.PostFormValue("rootpass") != r.PostFormValue("rootpass2") {
		s.flashErr(r, errString("The root passphrases do not match."))
		http.Redirect(w, r, "/cas/migrate", http.StatusSeeOther)
		return
	}
	root, inter, oldIDs, err := s.Core.MigrateToTwoTier(a, core.MigrateInput{TenantID: tid, OrgName: strings.TrimSpace(r.PostFormValue("org")),
		RootName: strings.TrimSpace(r.PostFormValue("rootname")), IssuingName: strings.TrimSpace(r.PostFormValue("issuingname")),
		RootKeyType: r.PostFormValue("rootkey"), IssuingKeyType: r.PostFormValue("issuingkey"), RootPassphrase: r.PostFormValue("rootpass")})
	if err != nil {
		s.flashErr(r, err)
		http.Redirect(w, r, "/cas/migrate", http.StatusSeeOther)
		return
	}
	moved := 0
	if s.ACME != nil && r.PostFormValue("move_acme") == "on" {
		moved = s.ACME.ReassignCA(a, tid, oldIDs, inter.ID)
	}
	msg := fmt.Sprintf("New hierarchy created: %s → %s. %d ACME directories now issue from the new CA.", root.Name, inter.Name, moved)
	if tid == core.SystemTenantID && r.PostFormValue("service_tls") == "on" && s.TLS != nil {
		if err := s.TLS.Renew(); err != nil {
			msg += " Re-issuing Iridium's own TLS certificate failed: " + err.Error()
		} else {
			msg += " Iridium's own TLS certificate now comes from the new CA."
		}
	}
	msg += " Distribute the new root to all clients; the old root stays valid for existing certificates."
	s.flash(r, msg)
	http.Redirect(w, r, "/cas/"+root.ID, http.StatusSeeOther)
}

func (s *Server) serviceTLSRenew(w http.ResponseWriter, r *http.Request) {
	if s.actor(r).Role != core.RoleSuperAdmin || s.TLS == nil {
		s.fail(w, r, http.StatusForbidden, "permission denied")
		return
	}
	if err := s.TLS.Renew(); err != nil {
		s.flashErr(r, err)
	} else {
		s.flash(r, "Iridium's own TLS certificate was re-issued. Reload the page.")
	}
	http.Redirect(w, r, "/settings", http.StatusSeeOther)
}

// ---------------------------------------------------------------------------
// Account: API tokens and language

func (s *Server) tokenCreate(w http.ResponseWriter, r *http.Request) {
	if !s.recentAuth(w, r) {
		return
	}
	a := s.actor(r)
	tok, t, err := s.Core.CreateAPIToken(a, a.ID, r.PostFormValue("name"), atoi(r.PostFormValue("days"), 0))
	if err != nil {
		s.flashErr(r, err)
		http.Redirect(w, r, "/account", http.StatusSeeOther)
		return
	}
	s.render(w, r, "token", "API token", "account", map[string]any{"Token": tok, "T": t, "Base": s.Cfg.AdminBaseURL})
}

func (s *Server) tokenDelete(w http.ResponseWriter, r *http.Request) {
	if err := s.Core.DeleteAPIToken(s.actor(r), r.PathValue("id")); err != nil {
		s.flashErr(r, err)
	} else {
		s.flash(r, "Token revoked.")
	}
	http.Redirect(w, r, "/account", http.StatusSeeOther)
}

func (s *Server) languagePost(w http.ResponseWriter, r *http.Request) {
	if err := s.Core.SetLanguage(s.actor(r), r.PostFormValue("lang")); err != nil {
		s.flashErr(r, err)
	}
	s.back(w, r, "/account")
}

// ---------------------------------------------------------------------------
// Certificates: bulk actions, CSV export, renewal requests

func (s *Server) certBulk(w http.ResponseWriter, r *http.Request) {
	a := s.actor(r)
	ids := r.PostForm["ids"]
	if len(ids) == 0 {
		s.flashErr(r, errString("Select at least one certificate."))
		s.back(w, r, "/certs")
		return
	}
	var ok, skipped int
	var firstErr error
	switch r.PostFormValue("action") {
	case "revoke":
		reason := atoi(r.PostFormValue("reason"), 0)
		for _, id := range ids {
			if err := s.Core.Revoke(a, id, reason); err != nil {
				skipped++
				if firstErr == nil {
					firstErr = err
				}
			} else {
				ok++
			}
		}
		s.flash(r, fmt.Sprintf("%d certificates revoked, %d skipped.", ok, skipped))
	case "renew":
		// CSR and ACME certificates: ACME clients get an immediate ARI window;
		// CSR-based ones are re-signed with the same key. Server-generated keys
		// cannot be renewed in bulk (the key was handed out once).
		for _, id := range ids {
			c, err := s.Core.Cert(a, id)
			if err != nil {
				skipped++
				continue
			}
			switch c.Source {
			case "acme":
				if _, err := s.Core.RequestRenewal(a, []string{id}); err == nil {
					ok++
				} else {
					skipped++
				}
			case "ui_keygen":
				skipped++
			default:
				if _, err := s.Core.Renew(a, id, "", false); err == nil {
					ok++
				} else {
					skipped++
					if firstErr == nil {
						firstErr = err
					}
				}
			}
		}
		s.flash(r, fmt.Sprintf("%d certificates renewed or flagged for ACME renewal, %d skipped (server-generated keys must be renewed one by one).", ok, skipped))
	case "revoke-renew":
		reason := atoi(r.PostFormValue("reason"), 4)
		for _, id := range ids {
			c, err := s.Core.Cert(a, id)
			if err != nil {
				skipped++
				continue
			}
			if c.Source != "acme" && c.Source != "ui_keygen" {
				if _, err := s.Core.Renew(a, id, "", false); err != nil {
					skipped++
					continue
				}
			}
			if err := s.Core.Revoke(a, id, reason); err != nil {
				skipped++
				continue
			}
			ok++
		}
		s.flash(r, fmt.Sprintf("%d certificates revoked (ACME clients renew via ARI, CSR-based ones were re-issued), %d skipped.", ok, skipped))
	default:
		s.flashErr(r, errString("Choose an action."))
	}
	if firstErr != nil && ok == 0 {
		s.flashErr(r, firstErr)
	}
	s.back(w, r, "/certs")
}

func (s *Server) certCSV(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	f := core.CertFilter{TenantID: s.tenantID(r), Query: q.Get("q"), Status: q.Get("status"), IssuerID: q.Get("ca"),
		Profile: q.Get("profile"), Sort: q.Get("sort"), Limit: 100000}
	list, _, err := s.Core.Certs(s.actor(r), f)
	if err != nil {
		s.fail(w, r, http.StatusForbidden, err.Error())
		return
	}
	cas := map[string]string{}
	for _, ca := range s.Core.CAsOf(f.TenantID) {
		cas[ca.ID] = ca.Name
	}
	w.Header().Set("Content-Type", "text/csv; charset=utf-8")
	w.Header().Set("Content-Disposition", `attachment; filename="iridium-certificates.csv"`)
	cw := csv.NewWriter(w)
	cw.Write([]string{"common_name", "sans", "serial", "issuer", "profile", "source", "status", "not_before", "not_after", "days_left", "fingerprint_sha256", "id"})
	now := time.Now()
	for _, c := range list {
		cw.Write([]string{c.CommonName, strings.Join(c.SANs, " "), c.SerialHex, cas[c.IssuerID], c.ProfileRef, c.Source, c.DisplayStatus(now),
			c.NotBefore.UTC().Format(time.RFC3339), c.NotAfter.UTC().Format(time.RFC3339), strconv.Itoa(int(time.Until(c.NotAfter).Hours() / 24)),
			c.FingerprintSHA256, c.ID})
	}
	cw.Flush()
}

func (s *Server) certRequestRenewal(w http.ResponseWriter, r *http.Request) {
	if _, err := s.Core.RequestRenewal(s.actor(r), []string{r.PathValue("id")}); err != nil {
		s.flashErr(r, err)
	} else {
		s.flash(r, "Renewal requested: ACME clients that support ARI (certbot 2.8+, lego, Caddy, Traefik) renew at their next check.")
	}
	http.Redirect(w, r, "/certs/"+r.PathValue("id"), http.StatusSeeOther)
}

// ---------------------------------------------------------------------------
// Remote backups

func (s *Server) remoteBackupPost(w http.ResponseWriter, r *http.Request) {
	if !s.recentAuth(w, r) {
		return
	}
	if err := s.Core.SaveRemoteBackup(s.actor(r), r.PostFormValue("url"), r.PostFormValue("user"), r.PostFormValue("password"), atoi(r.PostFormValue("keep"), 14)); err != nil {
		s.flashErr(r, err)
	} else {
		s.flash(r, "Remote backup target saved. Use “Copy latest backup now” to test it.")
	}
	http.Redirect(w, r, "/settings", http.StatusSeeOther)
}

func (s *Server) remoteBackupRun(w http.ResponseWriter, r *http.Request) {
	if s.actor(r).Role != core.RoleSuperAdmin {
		s.fail(w, r, http.StatusForbidden, "permission denied")
		return
	}
	file, _ := core.LatestBackup(s.Cfg.BackupDir)
	if file == "" {
		s.flashErr(r, errString("There is no local backup yet. Run 'sudo iridium backup create' or wait for the daily backup."))
	} else if err := s.Core.CopyBackupRemote(file); err != nil {
		s.flashErr(r, err)
	} else {
		s.flash(r, "Copied "+file+" to the remote target.")
	}
	http.Redirect(w, r, "/settings", http.StatusSeeOther)
}

// ---------------------------------------------------------------------------
// Endpoint monitoring

func (s *Server) endpointsPage(w http.ResponseWriter, r *http.Request) {
	tid := s.tenantID(r)
	if !s.Core.Can(s.actor(r), core.PermView, tid) {
		s.fail(w, r, http.StatusForbidden, "permission denied")
		return
	}
	s.render(w, r, "endpoints", "Endpoints", "endpoints", map[string]any{"List": s.Monitor.List(tid), "Ports": monitor.DefaultPorts})
}

func (s *Server) endpointAdd(w http.ResponseWriter, r *http.Request) {
	e, err := s.Monitor.Add(s.actor(r), s.tenantID(r), r.PostFormValue("host"), atoi(r.PostFormValue("port"), 443), r.PostFormValue("sni"), r.PostFormValue("label"))
	if err != nil {
		s.flashErr(r, err)
	} else {
		s.flash(r, fmt.Sprintf("Added %s: %s – %s", e.Addr(), e.Status, e.Detail))
	}
	http.Redirect(w, r, "/endpoints", http.StatusSeeOther)
}

func (s *Server) endpointDelete(w http.ResponseWriter, r *http.Request) {
	if err := s.Monitor.Delete(s.actor(r), s.tenantID(r), r.PathValue("id")); err != nil {
		s.flashErr(r, err)
	}
	http.Redirect(w, r, "/endpoints", http.StatusSeeOther)
}

func (s *Server) endpointCheck(w http.ResponseWriter, r *http.Request) {
	tid := s.tenantID(r)
	if !s.Core.Can(s.actor(r), core.PermView, tid) {
		s.fail(w, r, http.StatusForbidden, "permission denied")
		return
	}
	s.Monitor.CheckAll(tid)
	s.flash(r, "All endpoints checked.")
	http.Redirect(w, r, "/endpoints", http.StatusSeeOther)
}

func (s *Server) endpointDiscover(w http.ResponseWriter, r *http.Request) {
	tid := s.tenantID(r)
	var ports []int
	for _, p := range strings.FieldsFunc(r.PostFormValue("ports"), func(c rune) bool { return c == ',' || c == ' ' }) {
		if n, err := strconv.Atoi(p); err == nil && n > 0 && n < 65536 {
			ports = append(ports, n)
		}
	}
	found, err := s.Monitor.Discover(s.actor(r), tid, r.PostFormValue("cidr"), ports)
	if err != nil {
		s.flashErr(r, err)
		http.Redirect(w, r, "/endpoints", http.StatusSeeOther)
		return
	}
	s.render(w, r, "endpoints", "Endpoints", "endpoints", map[string]any{"List": s.Monitor.List(tid), "Ports": monitor.DefaultPorts,
		"Found": found, "Scanned": r.PostFormValue("cidr"), "Discovered": true})
}

// ---------------------------------------------------------------------------
// ACME diagnostics

func (s *Server) acmeProbe(w http.ResponseWriter, r *http.Request) {
	tid := s.tenantID(r)
	if !s.Core.Can(s.actor(r), core.PermPolicy, tid) {
		s.fail(w, r, http.StatusForbidden, "permission denied")
		return
	}
	v := acme.NewValidator(s.Cfg.ACMEHTTP01Port, s.Cfg.ACMEDNSResolvers, s.Cfg.ACMEAllowLoopback)
	res := v.Probe(r.PostFormValue("host"))
	data := s.acmeData(tid)
	data["Probe"] = res
	data["ProbeHost"] = r.PostFormValue("host")
	s.render(w, r, "acme", "ACME", "acme", data)
}

// csvLink builds the export link for the current certificate filter.
func csvLink(f core.CertFilter) string {
	v := url.Values{}
	for k, val := range map[string]string{"q": f.Query, "status": f.Status, "ca": f.IssuerID, "profile": f.Profile, "sort": f.Sort} {
		if val != "" {
			v.Set(k, val)
		}
	}
	return "/certs/export.csv?" + v.Encode()
}
