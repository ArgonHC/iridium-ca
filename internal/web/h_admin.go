package web

import (
	"bytes"
	"crypto/x509/pkix"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/ArgonHC/iridium-ca/internal/core"
	"github.com/ArgonHC/iridium-ca/internal/pki"
)

// formText returns a text field or the content of an uploaded file.
func formText(r *http.Request, field, fileField string) []byte {
	if f, _, err := r.FormFile(fileField); err == nil {
		defer f.Close()
		b, _ := io.ReadAll(io.LimitReader(f, 256<<10))
		if len(bytes.TrimSpace(b)) > 0 {
			return b
		}
	}
	return []byte(r.PostFormValue(field))
}

func subjectFrom(r *http.Request) pkix.Name {
	n := pkix.Name{CommonName: strings.TrimSpace(r.PostFormValue("cn"))}
	if o := strings.TrimSpace(r.PostFormValue("org")); o != "" {
		n.Organization = []string{o}
	}
	if c := strings.ToUpper(strings.TrimSpace(r.PostFormValue("country"))); len(c) == 2 {
		n.Country = []string{c}
	}
	return n
}

func (s *Server) caList(w http.ResponseWriter, r *http.Request) {
	a, tid := s.actor(r), s.tenantID(r)
	cas, err := s.Core.CAs(a, tid)
	if err != nil {
		s.fail(w, r, http.StatusForbidden, err.Error())
		return
	}
	t, _ := s.Core.Tenant(tid)
	var parents []core.CA
	for _, ca := range cas {
		if ca.Status == core.StatusActive && ca.Kind == core.KindRoot {
			parents = append(parents, ca)
		}
	}
	if t.RootMode == "shared" && t.ID != core.SystemTenantID {
		for _, ca := range s.Core.CAsOf(core.SystemTenantID) {
			if ca.Status == core.StatusActive && ca.Kind == core.KindRoot {
				parents = append(parents, ca)
			}
		}
	}
	single := false
	for _, ca := range cas {
		if ca.Kind == core.KindRoot && ca.IssuesLeaves && ca.Status == core.StatusActive && ca.TenantID == s.tenantID(r) {
			single = true
		}
	}
	s.render(w, r, "cas", "Certificate authorities", "cas", map[string]any{"HasSingleTier": single, "CAs": cas, "Parents": parents, "Tenant": t,
		"KeyTypes": []string{pki.KeyECP384, pki.KeyECP256, pki.KeyRSA4096, pki.KeyRSA3072}})
}

func (s *Server) caCreateRoot(w http.ResponseWriter, r *http.Request) {
	if !s.recentAuth(w, r) {
		return
	}
	in := core.CreateRootInput{TenantID: s.tenantID(r), Name: r.PostFormValue("name"), Subject: subjectFrom(r), KeyType: r.PostFormValue("keytype"),
		Days: atoi(r.PostFormValue("years"), 20) * 365, SingleTier: r.PostFormValue("single") == "on", RootPassphrase: r.PostFormValue("rootpass")}
	if !in.SingleTier && in.RootPassphrase != r.PostFormValue("rootpass2") {
		s.flashErr(r, errString("The root passphrases do not match."))
		http.Redirect(w, r, "/cas", http.StatusSeeOther)
		return
	}
	ca, err := s.Core.CreateRoot(s.actor(r), in)
	if err != nil {
		s.flashErr(r, err)
		http.Redirect(w, r, "/cas", http.StatusSeeOther)
		return
	}
	s.flash(r, "Root CA created. Distribute its certificate to your clients (see Trust below).")
	http.Redirect(w, r, "/cas/"+ca.ID, http.StatusSeeOther)
}

func (s *Server) caCreateIntermediate(w http.ResponseWriter, r *http.Request) {
	if !s.recentAuth(w, r) {
		return
	}
	in := core.CreateIntermediateInput{TenantID: s.tenantID(r), Name: r.PostFormValue("name"), Subject: subjectFrom(r), KeyType: r.PostFormValue("keytype"),
		Days: atoi(r.PostFormValue("years"), 5) * 365, ParentID: r.PostFormValue("parent"), RootPassphrase: r.PostFormValue("rootpass")}
	ca, err := s.Core.CreateIntermediate(s.actor(r), in)
	if err != nil {
		s.flashErr(r, err)
		http.Redirect(w, r, "/cas", http.StatusSeeOther)
		return
	}
	s.flash(r, "Issuing CA created and its first CRL published.")
	http.Redirect(w, r, "/cas/"+ca.ID, http.StatusSeeOther)
}

func (s *Server) caImportRoot(w http.ResponseWriter, r *http.Request) {
	if !s.recentAuth(w, r) {
		return
	}
	ca, err := s.Core.ImportRoot(s.actor(r), s.tenantID(r), r.PostFormValue("name"), r.PostFormValue("slug"), formText(r, "pem", "file"))
	if err != nil {
		s.flashErr(r, err)
		http.Redirect(w, r, "/cas", http.StatusSeeOther)
		return
	}
	s.flash(r, "Offline root imported. Upload its CRL and create a pending issuing CA next.")
	http.Redirect(w, r, "/cas/"+ca.ID, http.StatusSeeOther)
}

func (s *Server) caCreatePending(w http.ResponseWriter, r *http.Request) {
	if !s.recentAuth(w, r) {
		return
	}
	ca, err := s.Core.CreatePendingCA(s.actor(r), s.tenantID(r), r.PostFormValue("name"), subjectFrom(r), r.PostFormValue("keytype"), r.PostFormValue("parent"))
	if err != nil {
		s.flashErr(r, err)
		http.Redirect(w, r, "/cas", http.StatusSeeOther)
		return
	}
	s.flash(r, "Key and CSR created. Download the CSR and sign it on the air-gapped host.")
	http.Redirect(w, r, "/cas/"+ca.ID, http.StatusSeeOther)
}

func (s *Server) loadCA(w http.ResponseWriter, r *http.Request) (core.CA, bool) {
	ca, err := s.Core.CA(r.PathValue("id"))
	tid := s.tenantID(r)
	if err != nil || (ca.TenantID != tid && !(ca.TenantID == core.SystemTenantID && r.Method == http.MethodGet)) {
		s.fail(w, r, http.StatusNotFound, "CA not found in this tenant.")
		return ca, false
	}
	if !s.Core.Can(s.actor(r), core.PermView, ca.TenantID) && ca.TenantID != core.SystemTenantID {
		s.fail(w, r, http.StatusForbidden, "permission denied")
		return ca, false
	}
	return ca, true
}

func (s *Server) caDetail(w http.ResponseWriter, r *http.Request) {
	ca, ok := s.loadCA(w, r)
	if !ok {
		return
	}
	crl, hasCRL := s.Core.LatestCRL(ca.ID)
	var parent core.CA
	if ca.ParentID != "" {
		parent, _ = s.Core.CA(ca.ParentID)
	}
	var fp, spki string
	if x := ca.Cert(); x != nil {
		fp = pki.Fingerprint(pki.CertFingerprint(x.Raw))
		h, _ := pki.SPKIHash(x.PublicKey)
		spki = pki.Fingerprint(h)
	}
	var children []core.CA
	for _, c := range s.Core.CAsOf("") {
		if c.ParentID == ca.ID && (c.TenantID == s.tenantID(r) || s.actor(r).Role == core.RoleSuperAdmin) {
			children = append(children, c)
		}
	}
	root, _ := s.Core.RootOf(ca.ID)
	t, _ := s.Core.Tenant(root.TenantID)
	rootURL := fmt.Sprintf("%s/ca/%s/%s.crt", s.Cfg.RepoBaseURL, t.Slug, root.Slug)
	rootFP := ""
	if x := root.Cert(); x != nil {
		rootFP = pki.Fingerprint(pki.CertFingerprint(x.Raw))
	}
	s.render(w, r, "ca", ca.Name, "cas", map[string]any{"CA": ca, "CRL": crl, "HasCRL": hasCRL, "Parent": parent, "Fingerprint": fp, "SPKI": spki,
		"CRLURL": s.Core.CRLURL(ca), "CertURL": s.Core.CertURL(ca), "Children": children, "Reasons": pki.RevocationReasons,
		"Root": root, "RootURL": rootURL, "RootFP": rootFP, "RootFile": "iridium-" + t.Slug + "-" + root.Slug,
		"RootFPPlain": strings.ReplaceAll(rootFP, ":", ""), "NeedsRootPass": parent.ID != "" && s.Core.KeyBackend(parent) == core.BackendSoftwareRoot,
		"IsRootWithPass": ca.Kind == core.KindRoot && s.Core.KeyBackend(ca) == core.BackendSoftwareRoot,
		"Trust":          s.trustFor(t.Slug, root), "SingleTier": ca.Kind == core.KindRoot && ca.IssuesLeaves})
}

func (s *Server) caFile(w http.ResponseWriter, r *http.Request) {
	ca, ok := s.loadCA(w, r)
	if !ok {
		return
	}
	base := fileBase(ca.Slug)
	switch r.PathValue("name") {
	case "cert.pem":
		sendFile(w, "application/x-pem-file", base+".crt", pki.PEMCert(ca.CertDER))
	case "cert.der":
		sendFile(w, "application/pkix-cert", base+".cer", ca.CertDER)
	case "chain.pem":
		chain, err := s.Core.Chain(ca.ID)
		if err != nil {
			s.fail(w, r, http.StatusBadRequest, err.Error())
			return
		}
		sendFile(w, "application/x-pem-file", base+"-chain.pem", pemList(chain))
	case "csr.pem":
		if len(ca.CSRDER) == 0 {
			s.fail(w, r, http.StatusNotFound, "no CSR")
			return
		}
		sendFile(w, "application/pkcs10", base+".csr", pki.PEMCSR(ca.CSRDER))
	case "crl.pem":
		crl, ok := s.Core.LatestCRL(ca.ID)
		if !ok {
			s.fail(w, r, http.StatusNotFound, "no CRL yet")
			return
		}
		sendFile(w, "application/x-pem-file", base+".crl", pki.PEMCRL(crl.DER))
	default:
		s.fail(w, r, http.StatusNotFound, "unknown file")
	}
}

func (s *Server) caActivate(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if !s.recentAuth(w, r) {
		return
	}
	if err := s.Core.ActivatePendingCA(s.actor(r), id, formText(r, "pem", "file")); err != nil {
		s.flashErr(r, err)
	} else {
		s.flash(r, "CA activated.")
		ca, _ := s.Core.CA(id)
		if err := s.Core.RefreshCRL(s.actor(r), ca.ID, ""); err != nil {
			s.flashErr(r, err)
		}
	}
	http.Redirect(w, r, "/cas/"+url.PathEscape(id), http.StatusSeeOther)
}

func (s *Server) caImportCRL(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if err := s.Core.ImportCRL(s.actor(r), id, formText(r, "pem", "file")); err != nil {
		s.flashErr(r, err)
	} else {
		s.flash(r, "CRL imported and published.")
	}
	http.Redirect(w, r, "/cas/"+url.PathEscape(id), http.StatusSeeOther)
}

func (s *Server) caRefreshCRL(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if err := s.Core.RefreshCRL(s.actor(r), id, r.PostFormValue("rootpass")); err != nil {
		s.flashErr(r, err)
	} else {
		s.flash(r, "CRL re-signed.")
	}
	http.Redirect(w, r, "/cas/"+url.PathEscape(id), http.StatusSeeOther)
}

func (s *Server) caRevoke(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if !s.recentAuth(w, r) {
		return
	}
	if err := s.Core.RevokeCA(s.actor(r), id, atoi(r.PostFormValue("reason"), 0), r.PostFormValue("rootpass")); err != nil {
		s.flashErr(r, err)
	} else {
		s.flash(r, "CA revoked; the parent CRL was updated.")
	}
	http.Redirect(w, r, "/cas/"+url.PathEscape(id), http.StatusSeeOther)
}

func (s *Server) caRetire(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if !s.recentAuth(w, r) {
		return
	}
	if err := s.Core.RetireCA(s.actor(r), id); err != nil {
		s.flashErr(r, err)
	} else {
		s.flash(r, "CA retired. It keeps publishing CRLs but issues no new certificates.")
	}
	http.Redirect(w, r, "/cas/"+url.PathEscape(id), http.StatusSeeOther)
}

func (s *Server) profilesPage(w http.ResponseWriter, r *http.Request) {
	tid := s.tenantID(r)
	edit := pki.Profile{Usage: pki.UsageServer, KeyTypes: []string{pki.KeyECP256, pki.KeyRSA2048}, DefaultKeyType: pki.KeyECP256, DefaultDays: 397, MaxDays: 397}
	if from := r.URL.Query().Get("from"); from != "" {
		if p, err := s.Core.Profile(tid, from); err == nil {
			edit = p
			if p.Builtin {
				edit.Slug, edit.Name = p.Slug+"-custom", p.Name+" (custom)"
			}
		}
	}
	s.render(w, r, "profiles", "Profiles", "profiles", map[string]any{"Profiles": s.Core.Profiles(tid), "Edit": edit, "KeyTypes": pki.AllKeyTypes, "Presets": pki.Presets, "ExtraEKUs": pki.ExtraEKUs})
}

func (s *Server) profileSave(w http.ResponseWriter, r *http.Request) {
	if !s.recentAuth(w, r) {
		return
	}
	p := pki.Profile{Slug: r.PostFormValue("slug"), Name: strings.TrimSpace(r.PostFormValue("name")), Description: strings.TrimSpace(r.PostFormValue("description")),
		Usage: r.PostFormValue("usage"), KeyTypes: r.PostForm["keytypes"], DefaultKeyType: r.PostFormValue("default_key"),
		DefaultDays: atoi(r.PostFormValue("default_days"), 0), MaxDays: atoi(r.PostFormValue("max_days"), 0),
		AllowWildcard: r.PostFormValue("wildcard") == "on", AllowIP: r.PostFormValue("ip") == "on", AllowEmail: r.PostFormValue("email") == "on",
		AllowURI: r.PostFormValue("uri") == "on", ForcePKCS12: r.PostFormValue("p12") == "on", AllowUPN: r.PostFormValue("upn") == "on",
		ExtraEKUs: r.PostForm["ekus"]}
	saved, err := s.Core.SaveProfile(s.actor(r), s.tenantID(r), p)
	if err != nil {
		s.flashErr(r, err)
	} else {
		s.flash(r, "Profile "+saved.Ref()+" saved.")
	}
	http.Redirect(w, r, "/profiles", http.StatusSeeOther)
}

func (s *Server) profileDisable(w http.ResponseWriter, r *http.Request) {
	if err := s.Core.DisableProfile(s.actor(r), s.tenantID(r), r.PathValue("slug")); err != nil {
		s.flashErr(r, err)
	} else {
		s.flash(r, "Profile disabled.")
	}
	http.Redirect(w, r, "/profiles", http.StatusSeeOther)
}

func lines(s string) []string { return pki.SplitNames(s) }

func (s *Server) tenantsPage(w http.ResponseWriter, r *http.Request) {
	a := s.actor(r)
	if a.Role != core.RoleSuperAdmin {
		s.fail(w, r, http.StatusForbidden, "Only super admins manage tenants.")
		return
	}
	type row struct {
		T     core.Tenant
		Stats core.Stats
		Users int
	}
	var rows []row
	for _, t := range s.Core.Tenants(a) {
		us, _ := s.Core.Users(a, t.ID)
		rows = append(rows, row{T: t, Stats: s.Core.TenantStats(t.ID), Users: len(us)})
	}
	s.render(w, r, "tenants", "Tenants", "tenants", map[string]any{"Rows": rows})
}

func (s *Server) tenantCreate(w http.ResponseWriter, r *http.Request) {
	if !s.recentAuth(w, r) {
		return
	}
	t, err := s.Core.CreateTenant(s.actor(r), core.TenantInput{Slug: r.PostFormValue("slug"), Name: r.PostFormValue("name"), RootMode: r.PostFormValue("root_mode"),
		AllowedDomains: lines(r.PostFormValue("domains")), AllowedIPRanges: lines(r.PostFormValue("ips")), MFAForAll: true})
	if err != nil {
		s.flashErr(r, err)
		http.Redirect(w, r, "/tenants", http.StatusSeeOther)
		return
	}
	sessionFrom(r).TenantID = t.ID
	s.flash(r, "Tenant "+t.Name+" created; you are now working in it. Create its issuing CA next.")
	http.Redirect(w, r, "/cas", http.StatusSeeOther)
}

func (s *Server) tenantSettingsPage(w http.ResponseWriter, r *http.Request) {
	t, err := s.Core.Tenant(s.tenantID(r))
	if err != nil || !s.Core.Can(s.actor(r), core.PermUsers, t.ID) {
		s.fail(w, r, http.StatusForbidden, "permission denied")
		return
	}
	s.render(w, r, "tenant", "Tenant settings", "tenant", map[string]any{"T": t})
}

func (s *Server) tenantSettingsPost(w http.ResponseWriter, r *http.Request) {
	if !s.recentAuth(w, r) {
		return
	}
	t, _ := s.Core.Tenant(s.tenantID(r))
	in := core.TenantInput{Name: r.PostFormValue("name"), AllowedDomains: t.AllowedDomains, AllowedIPRanges: t.AllowedIPRanges,
		MFAForAll: r.PostFormValue("mfa_all") == "on", OperatorCanRevoke: r.PostFormValue("op_revoke") == "on",
		OperatorCanKeygen: r.PostFormValue("op_keygen") == "on", Suspended: r.PostFormValue("suspended") == "on"}
	if s.actor(r).Role == core.RoleSuperAdmin {
		in.AllowedDomains, in.AllowedIPRanges = lines(r.PostFormValue("domains")), lines(r.PostFormValue("ips"))
	}
	in.DefaultSubject = &pki.SubjectFields{Organization: r.PostFormValue("subj_o"), OrgUnit: r.PostFormValue("subj_ou"),
		Locality: r.PostFormValue("subj_l"), Province: r.PostFormValue("subj_st"), Country: r.PostFormValue("subj_c")}
	if err := s.Core.UpdateTenant(s.actor(r), t.ID, in); err != nil {
		s.flashErr(r, err)
	} else {
		s.flash(r, "Tenant settings saved. Existing name-constrained CAs keep their old constraints until re-issued.")
	}
	http.Redirect(w, r, "/tenant/settings", http.StatusSeeOther)
}

func (s *Server) usersPage(w http.ResponseWriter, r *http.Request) {
	a, tid := s.actor(r), s.tenantID(r)
	users, err := s.Core.Users(a, tid)
	if err != nil {
		s.fail(w, r, http.StatusForbidden, err.Error())
		return
	}
	var supers []core.User
	if a.Role == core.RoleSuperAdmin {
		supers, _ = s.Core.Users(a, "")
	}
	s.render(w, r, "users", "Users", "users", map[string]any{"Users": users, "Supers": supers, "Roles": core.Roles})
}

func (s *Server) userCreate(w http.ResponseWriter, r *http.Request) {
	if !s.recentAuth(w, r) {
		return
	}
	in := core.UserInput{TenantID: s.tenantID(r), Username: r.PostFormValue("username"), Email: r.PostFormValue("email"),
		Role: r.PostFormValue("role"), Password: r.PostFormValue("password")}
	if _, err := s.Core.CreateUser(s.actor(r), in); err != nil {
		s.flashErr(r, err)
	} else {
		s.flash(r, "User created. They must change the password and set up two-factor authentication at first login.")
	}
	http.Redirect(w, r, "/users", http.StatusSeeOther)
}

func (s *Server) userAction(w http.ResponseWriter, r *http.Request) {
	if !s.recentAuth(w, r) {
		return
	}
	id, action := r.PathValue("id"), r.PathValue("action")
	value := r.PostFormValue("value")
	if err := s.Core.UserAdminAction(s.actor(r), id, action, value); err != nil {
		s.flashErr(r, err)
	} else {
		if action == "disable" || action == "reset-password" || action == "reset-2fa" {
			s.sessions.dropUser(id)
		}
		s.flash(r, "Done.")
	}
	http.Redirect(w, r, "/users", http.StatusSeeOther)
}

func (s *Server) auditPage(w http.ResponseWriter, r *http.Request) {
	a := s.actor(r)
	q := r.URL.Query()
	f := core.AuditFilter{TenantID: s.tenantID(r), Query: q.Get("q"), Offset: atoi(q.Get("offset"), 0), Limit: 100}
	if a.Role == core.RoleSuperAdmin && q.Get("all") == "1" {
		f.TenantID = ""
	}
	list, total, err := s.Core.AuditList(a, f)
	if err != nil {
		s.fail(w, r, http.StatusForbidden, err.Error())
		return
	}
	v := url.Values{"q": {f.Query}}
	if q.Get("all") == "1" {
		v.Set("all", "1")
	}
	var prev, next string
	if f.Offset > 0 {
		v.Set("offset", fmt.Sprint(max(0, f.Offset-100)))
		prev = "/audit?" + v.Encode()
	}
	if f.Offset+100 < total {
		v.Set("offset", fmt.Sprint(f.Offset+100))
		next = "/audit?" + v.Encode()
	}
	s.render(w, r, "audit", "Audit log", "audit", map[string]any{"List": list, "Total": total, "Q": f.Query, "All": q.Get("all") == "1", "Prev": prev, "Next": next})
}

func (s *Server) auditVerify(w http.ResponseWriter, r *http.Request) {
	if !s.Core.Can(s.actor(r), core.PermAudit, s.tenantID(r)) {
		s.fail(w, r, http.StatusForbidden, "permission denied")
		return
	}
	n, err := s.Core.AuditVerify()
	if err != nil {
		s.flashErr(r, fmt.Errorf("audit chain broken after %d entries: %v", n, err))
	} else {
		s.flash(r, fmt.Sprintf("Audit chain intact: %d entries verified.", n))
	}
	s.Core.Audit(s.actor(r), "audit.verify", "audit", "", map[bool]string{true: "success", false: "failure"}[err == nil], map[string]any{"entries": n})
	http.Redirect(w, r, "/audit", http.StatusSeeOther)
}

func (s *Server) auditExport(w http.ResponseWriter, r *http.Request) {
	a := s.actor(r)
	f := core.AuditFilter{TenantID: s.tenantID(r), Limit: 1 << 30}
	if a.Role == core.RoleSuperAdmin && r.URL.Query().Get("all") == "1" {
		f.TenantID = ""
	}
	list, _, err := s.Core.AuditList(a, f)
	if err != nil {
		s.fail(w, r, http.StatusForbidden, err.Error())
		return
	}
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	for i := len(list) - 1; i >= 0; i-- {
		enc.Encode(list[i])
	}
	s.Core.Audit(a, "audit.export", "audit", "", "success", map[string]any{"entries": len(list)})
	sendFile(w, "application/x-ndjson", "iridium-audit-"+time.Now().Format("20060102")+".jsonl", b.Bytes())
}

func (s *Server) settingsPage(w http.ResponseWriter, r *http.Request) {
	a := s.actor(r)
	if a.Role != core.RoleSuperAdmin {
		s.fail(w, r, http.StatusForbidden, "Only super admins can change global settings.")
		return
	}
	s.render(w, r, "settings", "Settings", "settings", map[string]any{"S": s.Core.Settings(), "Slots": s.Core.Slots(),
		"UnsealedAt": s.Core.Keys.UnsealedAt(), "Cfg": s.Cfg, "Remote": s.Core.RemoteBackupStatus(), "ServiceNames": ServiceNames(s.Cfg), "Update": s.updateStatus()})
}

func (s *Server) settingsPost(w http.ResponseWriter, r *http.Request) {
	if !s.recentAuth(w, r) {
		return
	}
	st := core.Settings{SMTPHost: strings.TrimSpace(r.PostFormValue("smtp_host")), SMTPPort: atoi(r.PostFormValue("smtp_port"), 587),
		SMTPUser: strings.TrimSpace(r.PostFormValue("smtp_user")), SMTPFrom: strings.TrimSpace(r.PostFormValue("smtp_from")),
		SMTPTLS: r.PostFormValue("smtp_tls"), WebhookAllowlist: lines(r.PostFormValue("webhook_allowlist"))}
	if err := s.Core.SaveSettings(s.actor(r), st, r.PostFormValue("smtp_password")); err != nil {
		s.flashErr(r, err)
	} else {
		s.flash(r, "Settings saved.")
	}
	http.Redirect(w, r, "/settings", http.StatusSeeOther)
}

func (s *Server) passphrasePost(w http.ResponseWriter, r *http.Request) {
	if s.actor(r).Role != core.RoleSuperAdmin {
		s.fail(w, r, http.StatusForbidden, "Only super admins can change the unseal passphrase.")
		return
	}
	if !s.recentAuth(w, r) {
		return
	}
	if r.PostFormValue("new") != r.PostFormValue("confirm") {
		s.flashErr(r, errString("The new passphrases do not match."))
	} else if err := s.Core.ChangePassphrase(s.actor(r), r.PostFormValue("old"), r.PostFormValue("new")); err != nil {
		s.flashErr(r, err)
	} else {
		s.flash(r, "Unseal passphrase changed. The recovery key stays valid.")
	}
	http.Redirect(w, r, "/settings", http.StatusSeeOther)
}
