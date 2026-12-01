package web

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"sort"
	"strings"
	"time"

	"github.com/ArgonHC/iridium-ca/internal/acme"
	"github.com/ArgonHC/iridium-ca/internal/buildinfo"
	"github.com/ArgonHC/iridium-ca/internal/core"
	"github.com/ArgonHC/iridium-ca/internal/keystore"
	"github.com/ArgonHC/iridium-ca/internal/pki"
)

type apiCtx struct {
	w      http.ResponseWriter
	r      *http.Request
	actor  core.Actor
	user   core.User
	tenant core.Tenant
}

type apiFunc func(c *apiCtx) (int, any)

func apiErr(status int, msg string) (int, any) { return status, map[string]string{"error": msg} }

func apiFromErr(err error) (int, any) {
	switch {
	case errors.Is(err, core.ErrForbidden):
		return apiErr(403, "permission denied")
	case errors.Is(err, core.ErrNotFound):
		return apiErr(404, "not found")
	case errors.Is(err, keystore.ErrSealed):
		return apiErr(503, "Iridium is sealed")
	}
	return apiErr(400, err.Error())
}

func (s *Server) apiHandler() http.Handler {
	mux := http.NewServeMux()
	h := func(pattern string, f apiFunc) { mux.Handle(pattern, s.apiWrap(f)) }
	h("GET /api/v1/health", s.apiHealth)
	h("GET /api/v1/certs", s.apiCertList)
	h("POST /api/v1/certs", s.apiCertIssue)
	h("GET /api/v1/certs/{id}", s.apiCertGet)
	h("POST /api/v1/certs/{id}/revoke", s.apiCertRevoke)
	h("POST /api/v1/certs/{id}/renew", s.apiCertRenew)
	h("GET /api/v1/cas", s.apiCAs)
	h("GET /api/v1/profiles", s.apiProfiles)
	h("GET /api/v1/acme/directories", s.apiACMEList)
	h("POST /api/v1/acme/directories", s.apiACMECreate)
	h("POST /api/v1/acme/directories/{id}/eab", s.apiACMEEAB)
	h("GET /api/v1/endpoints", s.apiEndpoints)
	h("GET /api/v1/ssh/cas", s.apiSSHCAs)
	h("GET /api/v1/ssh/certs", s.apiSSHCerts)
	h("POST /api/v1/ssh/sign", s.apiSSHSign)
	h("POST /api/v1/ssh/certs/{id}/revoke", s.apiSSHRevoke)
	mux.Handle("GET /api/v1/certs/{id}/fullchain.pem", s.apiWrapRaw(s.apiCertPEM))
	mux.Handle("GET /api/v1/cas/{id}/chain.pem", s.apiWrapRaw(s.apiCAChain))
	mux.Handle("GET /metrics", s.apiWrapRaw(s.metrics))
	mux.HandleFunc("/api/", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(404)
		io.WriteString(w, `{"error":"unknown API endpoint, see docs/API.md"}`)
	})
	return mux
}

func (s *Server) apiAuth(w http.ResponseWriter, r *http.Request) (*apiCtx, bool) {
	h := w.Header()
	h.Set("Cache-Control", "no-store")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'")
	h.Set("Strict-Transport-Security", "max-age=31536000")
	writeJSONErr := func(status int, msg string) {
		h.Set("Content-Type", "application/json")
		if status == 401 {
			h.Set("WWW-Authenticate", `Bearer realm="iridium"`)
		}
		w.WriteHeader(status)
		json.NewEncoder(w).Encode(map[string]string{"error": msg})
	}
	if !s.ipLimit.Allow("api|" + clientIP(r)) {
		writeJSONErr(429, "too many requests")
		return nil, false
	}
	tok := strings.TrimSpace(strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer "))
	u, t, err := s.Core.AuthenticateToken(tok)
	if err != nil {
		if !s.loginLimit.Allow("apifail|" + clientIP(r)) {
			writeJSONErr(429, "too many failed attempts")
			return nil, false
		}
		writeJSONErr(401, "missing or invalid API token (Authorization: Bearer irt_...)")
		return nil, false
	}
	c := &apiCtx{w: w, r: r, user: u}
	c.actor = core.Actor{Type: "api_token", ID: u.ID, Name: u.Username + " (token " + t.Name + ")", TenantID: u.TenantID, Role: u.Role, IP: clientIP(r)}
	slug := r.URL.Query().Get("tenant")
	var tenant core.Tenant
	switch {
	case slug != "":
		tenant, err = s.Core.TenantBySlug(slug)
	case u.TenantID != "":
		tenant, err = s.Core.Tenant(u.TenantID)
	default:
		tenant, err = s.Core.Tenant(core.SystemTenantID)
	}
	if err != nil || (u.Role != core.RoleSuperAdmin && tenant.ID != u.TenantID) {
		writeJSONErr(404, "unknown tenant")
		return nil, false
	}
	c.tenant = tenant
	if r.Method == http.MethodPost {
		r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
	}
	return c, true
}

func (s *Server) apiWrap(f apiFunc) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer func() {
			if rec := recover(); rec != nil {
				s.Log.Error("api panic", "path", r.URL.Path, "err", rec)
				http.Error(w, `{"error":"internal error"}`, 500)
			}
		}()
		c, ok := s.apiAuth(w, r)
		if !ok {
			return
		}
		status, body := f(c)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		enc := json.NewEncoder(w)
		enc.SetIndent("", "  ")
		enc.Encode(body)
	})
}

func (s *Server) apiWrapRaw(f func(c *apiCtx)) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c, ok := s.apiAuth(w, r)
		if !ok {
			return
		}
		f(c)
	})
}

func decodeBody(c *apiCtx, v any) error {
	dec := json.NewDecoder(c.r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return fmt.Errorf("invalid JSON body: %v", err)
	}
	return nil
}

func (s *Server) apiHealth(c *apiCtx) (int, any) {
	return 200, map[string]any{"status": "ok", "version": buildinfo.Version, "sealed": !s.Core.Keys.Unsealed(),
		"user": c.user.Username, "role": c.user.Role, "tenant": c.tenant.Slug}
}

type apiCert struct {
	ID          string    `json:"id"`
	CommonName  string    `json:"common_name"`
	SANs        []string  `json:"sans"`
	Serial      string    `json:"serial"`
	Issuer      string    `json:"issuer_id"`
	Profile     string    `json:"profile"`
	Source      string    `json:"source"`
	Status      string    `json:"status"`
	NotBefore   time.Time `json:"not_before"`
	NotAfter    time.Time `json:"not_after"`
	Fingerprint string    `json:"fingerprint_sha256"`
	Certificate string    `json:"certificate_pem,omitempty"`
	Chain       string    `json:"chain_pem,omitempty"`
	PrivateKey  string    `json:"private_key_pem,omitempty"`
}

func toAPICert(x core.Cert) apiCert {
	return apiCert{ID: x.ID, CommonName: x.CommonName, SANs: x.SANs, Serial: x.SerialHex, Issuer: x.IssuerID, Profile: x.ProfileRef,
		Source: x.Source, Status: x.DisplayStatus(time.Now()), NotBefore: x.NotBefore, NotAfter: x.NotAfter, Fingerprint: x.FingerprintSHA256}
}

func (s *Server) apiCertList(c *apiCtx) (int, any) {
	q := c.r.URL.Query()
	list, total, err := s.Core.Certs(c.actor, core.CertFilter{TenantID: c.tenant.ID, Query: q.Get("q"), Status: q.Get("status"),
		IssuerID: q.Get("ca"), Profile: q.Get("profile"), Sort: q.Get("sort"), Offset: atoi(q.Get("offset"), 0), Limit: min(max(atoi(q.Get("limit"), 100), 1), 1000)})
	if err != nil {
		return apiFromErr(err)
	}
	out := make([]apiCert, 0, len(list))
	for _, x := range list {
		out = append(out, toAPICert(x))
	}
	return 200, map[string]any{"total": total, "certificates": out}
}

func (s *Server) apiCertGet(c *apiCtx) (int, any) {
	x, err := s.Core.Cert(c.actor, c.r.PathValue("id"))
	if err != nil || x.TenantID != c.tenant.ID {
		return apiErr(404, "not found")
	}
	ac := toAPICert(x)
	if leaf, chain, err := s.Core.CertX509(c.actor, x.ID); err == nil {
		ac.Certificate = string(pki.PEMCert(leaf.Raw))
		ac.Chain = string(pemList(chainWithoutRoot(chain)))
	}
	return 200, ac
}

func (s *Server) apiCertPEM(c *apiCtx) {
	pemData, err := s.Core.CertPEMChain(c.actor, c.r.PathValue("id"))
	if err != nil {
		http.Error(c.w, "not found", 404)
		return
	}
	c.w.Header().Set("Content-Type", "application/pem-certificate-chain")
	c.w.Write(pemData)
}

func (s *Server) apiCertIssue(c *apiCtx) (int, any) {
	var req struct {
		CSR        string             `json:"csr"`
		Names      []string           `json:"names"`
		CommonName string             `json:"common_name"`
		Profile    string             `json:"profile"`
		CA         string             `json:"ca"`
		Days       int                `json:"days"`
		KeyType    string             `json:"key_type"` // server-side key generation when no CSR is given
		Subject    *pki.SubjectFields `json:"subject"`
	}
	if err := decodeBody(c, &req); err != nil {
		return apiErr(400, err.Error())
	}
	if req.Profile == "" {
		req.Profile = "builtin:tls-server"
	}
	if req.CA == "" {
		if cas := s.Core.IssuingCAs(c.tenant.ID); len(cas) > 0 {
			req.CA = cas[0].ID
		}
	}
	in := core.IssueInput{TenantID: c.tenant.ID, CAID: req.CA, ProfileID: req.Profile, CommonName: req.CommonName, Names: req.Names, Days: req.Days, Source: "api"}
	if req.Subject != nil {
		in.Subject = *req.Subject
	}
	if strings.TrimSpace(req.CSR) != "" {
		in.CSR = []byte(req.CSR)
	} else {
		in.KeyType = req.KeyType
		if in.KeyType == "" {
			in.KeyType = pki.KeyECP256
		}
	}
	res, err := s.Core.Issue(c.actor, in)
	if err != nil {
		return apiFromErr(err)
	}
	ac := toAPICert(res.Cert)
	ac.Certificate = string(pki.PEMCert(res.X509.Raw))
	ac.Chain = string(pemList(chainWithoutRoot(res.Chain)))
	if res.Key != nil {
		k, _ := pki.PEMPrivateKey(res.Key)
		ac.PrivateKey = string(k)
		s.Core.RecordDownload(c.actor, res.Cert, "api", true)
	}
	return 201, ac
}

func (s *Server) apiCertRevoke(c *apiCtx) (int, any) {
	var req struct {
		Reason int `json:"reason"`
	}
	if c.r.ContentLength != 0 {
		if err := decodeBody(c, &req); err != nil {
			return apiErr(400, err.Error())
		}
	}
	if x, err := s.Core.Cert(c.actor, c.r.PathValue("id")); err != nil || x.TenantID != c.tenant.ID {
		return apiErr(404, "not found")
	}
	if err := s.Core.Revoke(c.actor, c.r.PathValue("id"), req.Reason); err != nil {
		return apiFromErr(err)
	}
	return 200, map[string]string{"status": "revoked"}
}

func (s *Server) apiCertRenew(c *apiCtx) (int, any) {
	id := c.r.PathValue("id")
	x, err := s.Core.Cert(c.actor, id)
	if err != nil || x.TenantID != c.tenant.ID {
		return apiErr(404, "not found")
	}
	if x.Source == "acme" {
		if _, err := s.Core.RequestRenewal(c.actor, []string{id}); err != nil {
			return apiFromErr(err)
		}
		return 202, map[string]string{"status": "renewal requested via ARI; the ACME client renews at its next check"}
	}
	res, err := s.Core.Renew(c.actor, id, "", false)
	if err != nil {
		return apiFromErr(err)
	}
	ac := toAPICert(res.Cert)
	ac.Certificate = string(pki.PEMCert(res.X509.Raw))
	ac.Chain = string(pemList(chainWithoutRoot(res.Chain)))
	if res.Key != nil {
		k, _ := pki.PEMPrivateKey(res.Key)
		ac.PrivateKey = string(k)
	}
	return 201, ac
}

func (s *Server) apiCAs(c *apiCtx) (int, any) {
	cas, err := s.Core.CAs(c.actor, c.tenant.ID)
	if err != nil {
		return apiFromErr(err)
	}
	type row struct {
		ID, Name, Slug, Kind, Mode, Status string
		NotAfter                           time.Time
		IssuesCertificates                 bool
		CRLURL, CertURL                    string
	}
	var out []row
	for _, ca := range cas {
		out = append(out, row{ca.ID, ca.Name, ca.Slug, ca.Kind, ca.Mode, ca.Status, ca.NotAfter, ca.Kind == core.KindIntermediate || ca.IssuesLeaves,
			s.Core.CRLURL(ca), s.Core.CertURL(ca)})
	}
	return 200, map[string]any{"cas": out}
}

func (s *Server) apiCAChain(c *apiCtx) {
	ca, err := s.Core.CA(c.r.PathValue("id"))
	if err != nil || (ca.TenantID != c.tenant.ID && ca.TenantID != core.SystemTenantID) {
		http.Error(c.w, "not found", 404)
		return
	}
	chain, err := s.Core.Chain(ca.ID)
	if err != nil {
		http.Error(c.w, "not found", 404)
		return
	}
	c.w.Header().Set("Content-Type", "application/x-pem-file")
	for _, x := range chain {
		c.w.Write(pki.PEMCert(x.Raw))
	}
}

func (s *Server) apiProfiles(c *apiCtx) (int, any) {
	type row struct {
		ID, Slug, Name, Usage string
		DefaultDays, MaxDays  int
		KeyTypes              []string
	}
	var out []row
	for _, p := range s.Core.Profiles(c.tenant.ID) {
		out = append(out, row{p.ID, p.Slug, p.Name, p.Usage, p.DefaultDays, p.MaxDays, p.KeyTypes})
	}
	return 200, map[string]any{"profiles": out}
}

func (s *Server) apiACMEList(c *apiCtx) (int, any) {
	if s.ACME == nil || !s.Core.Can(c.actor, core.PermPolicy, c.tenant.ID) {
		return apiErr(403, "permission denied")
	}
	type row struct {
		acme.Provisioner
		Directory string `json:"directory"`
	}
	var out []row
	for _, p := range s.ACME.Provisioners(c.tenant.ID) {
		out = append(out, row{p, s.ACME.DirectoryURL(p)})
	}
	return 200, map[string]any{"directories": out}
}

func (s *Server) apiACMECreate(c *apiCtx) (int, any) {
	if s.ACME == nil {
		return apiErr(404, "ACME is not enabled")
	}
	var req struct {
		Name           string   `json:"name"`
		Slug           string   `json:"slug"`
		CA             string   `json:"ca"`
		Profile        string   `json:"profile"`
		RequireEAB     *bool    `json:"require_eab"`
		DNS01          bool     `json:"dns01"`
		AllowIP        bool     `json:"allow_ip"`
		AllowedDomains []string `json:"allowed_domains"`
		SourceCIDRs    []string `json:"source_cidrs"`
		ValidityDays   int      `json:"validity_days"`
		SubjectFields  bool     `json:"subject_from_tenant"`
	}
	if err := decodeBody(c, &req); err != nil {
		return apiErr(400, err.Error())
	}
	eab := true
	if req.RequireEAB != nil {
		eab = *req.RequireEAB
	}
	if req.CA == "" {
		if cas := s.Core.IssuingCAs(c.tenant.ID); len(cas) > 0 {
			req.CA = cas[0].ID
		}
	}
	if req.Profile == "" {
		req.Profile = "builtin:acme-default"
	}
	p, err := s.ACME.CreateProvisioner(c.actor, acme.ProvisionerInput{TenantID: c.tenant.ID, Name: req.Name, Slug: req.Slug, CAID: req.CA, ProfileID: req.Profile,
		RequireEAB: eab, DNS01: req.DNS01, AllowIP: req.AllowIP, AllowedDomains: req.AllowedDomains, SourceCIDRs: req.SourceCIDRs, ValidityDays: req.ValidityDays, SubjectFromTenant: req.SubjectFields})
	if err != nil {
		return apiFromErr(err)
	}
	return 201, map[string]any{"id": p.ID, "slug": p.Slug, "directory": s.ACME.DirectoryURL(p)}
}

func (s *Server) apiACMEEAB(c *apiCtx) (int, any) {
	if s.ACME == nil {
		return apiErr(404, "ACME is not enabled")
	}
	var req struct {
		Label string `json:"label"`
		Days  int    `json:"days"`
	}
	if err := decodeBody(c, &req); err != nil {
		return apiErr(400, err.Error())
	}
	p, ok := s.ACME.ProvisionerBySlug(c.tenant.ID, c.r.PathValue("id"))
	if !ok {
		return apiErr(404, "unknown ACME directory")
	}
	kid, key, err := s.ACME.CreateEAB(c.actor, p.ID, req.Label, req.Days)
	if err != nil {
		return apiFromErr(err)
	}
	return 201, map[string]string{"directory": s.ACME.DirectoryURL(p), "eab_kid": kid, "eab_hmac_key": key}
}

func (s *Server) apiEndpoints(c *apiCtx) (int, any) {
	if s.Monitor == nil || !s.Core.Can(c.actor, core.PermView, c.tenant.ID) {
		return apiErr(403, "permission denied")
	}
	return 200, map[string]any{"endpoints": s.Monitor.List(c.tenant.ID)}
}

// ---------------------------------------------------------------------------
// Prometheus metrics (text exposition format 0.0.4)

func (s *Server) metrics(c *apiCtx) {
	w := c.w
	w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
	esc := func(v string) string { return strings.NewReplacer(`\`, `\\`, `"`, `\"`, "\n", `\n`).Replace(v) }
	type metric struct {
		name, help, typ string
		lines           []string
	}
	ms := map[string]*metric{}
	var order []string
	add := func(name, help, typ string, labels map[string]string, v float64) {
		m := ms[name]
		if m == nil {
			m = &metric{name: name, help: help, typ: typ}
			ms[name] = m
			order = append(order, name)
		}
		var ls []string
		keys := make([]string, 0, len(labels))
		for k := range labels {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			ls = append(ls, fmt.Sprintf(`%s="%s"`, k, esc(labels[k])))
		}
		lbl := ""
		if len(ls) > 0 {
			lbl = "{" + strings.Join(ls, ",") + "}"
		}
		m.lines = append(m.lines, fmt.Sprintf("%s%s %g", name, lbl, v))
	}
	b2f := func(b bool) float64 {
		if b {
			return 1
		}
		return 0
	}
	add("iridium_up", "Iridium is running.", "gauge", nil, 1)
	add("iridium_sealed", "1 if the CA keys are sealed.", "gauge", nil, b2f(!s.Core.Keys.Unsealed()))
	add("iridium_build_info", "Build information.", "gauge", map[string]string{"version": buildinfo.Version}, 1)
	now := time.Now()
	tenants := []core.Tenant{c.tenant}
	if c.user.Role == core.RoleSuperAdmin {
		tenants = s.Core.Tenants(c.actor)
	}
	for _, t := range tenants {
		st := s.Core.TenantStats(t.ID)
		for k, v := range map[string]int{"active": st.Active, "expiring": st.Expiring, "expired": st.Expired, "revoked": st.Revoked} {
			add("iridium_certificates", "Certificates by status.", "gauge", map[string]string{"tenant": t.Slug, "status": k}, float64(v))
		}
		for _, x := range s.Core.ExpiringCerts(t.ID, 400*24*time.Hour) {
			add("iridium_certificate_expiry_seconds", "Seconds until active, non-renewed certificates expire.", "gauge",
				map[string]string{"tenant": t.Slug, "cn": x.CommonName, "serial": x.SerialHex, "source": x.Source}, x.NotAfter.Sub(now).Seconds())
		}
		for _, ca := range s.Core.CAsOf(t.ID) {
			if ca.Status != core.StatusActive {
				continue
			}
			add("iridium_ca_expiry_seconds", "Seconds until CA certificates expire.", "gauge", map[string]string{"tenant": t.Slug, "ca": ca.Slug}, ca.NotAfter.Sub(now).Seconds())
			if crl, ok := s.Core.LatestCRL(ca.ID); ok {
				add("iridium_crl_next_update_seconds", "Seconds until the CRL's nextUpdate.", "gauge", map[string]string{"tenant": t.Slug, "ca": ca.Slug}, crl.NextUpdate.Sub(now).Seconds())
			}
		}
		if s.Monitor != nil {
			for _, e := range s.Monitor.List(t.ID) {
				add("iridium_endpoint_ok", "1 if a monitored endpoint serves a current Iridium certificate.", "gauge",
					map[string]string{"tenant": t.Slug, "endpoint": e.Addr(), "status": e.Status}, b2f(!e.Problem()))
			}
		}
	}
	if c.user.Role == core.RoleSuperAdmin {
		if _, at := core.LatestBackup(s.Cfg.BackupDir); !at.IsZero() {
			add("iridium_backup_last_timestamp_seconds", "Time of the newest local backup.", "gauge", nil, float64(at.Unix()))
		}
		if rs := s.Core.RemoteBackupStatus(); !rs.LastSuccess.IsZero() {
			add("iridium_backup_remote_last_success_timestamp_seconds", "Time of the last successful remote backup copy.", "gauge", nil, float64(rs.LastSuccess.Unix()))
		}
		add("iridium_audit_entries", "Number of audit log entries.", "counter", nil, float64(s.Core.AuditHeadSeq()))
		if st := s.updateStatus(); st.Enabled && !st.Checked.IsZero() && st.Err == "" {
			add("iridium_update_available", "1 if a newer release is published on GitHub.", "gauge", map[string]string{"latest": st.Latest.Tag}, b2f(st.Available))
		}
		if rep, ok := s.hostReport(); ok {
			m := rep.Counts()
			for _, k := range []string{"pass", "warn", "fail", "info"} {
				add("iridium_host_check_findings", "Findings of the last host security check by status.", "gauge", map[string]string{"status": k}, float64(m[k]))
			}
			add("iridium_host_check_timestamp_seconds", "Time of the last host security check.", "gauge", nil, float64(rep.Generated.Unix()))
		}
	}
	for _, n := range order {
		m := ms[n]
		fmt.Fprintf(w, "# HELP %s %s\n# TYPE %s %s\n%s\n", m.name, m.help, m.name, m.typ, strings.Join(m.lines, "\n"))
	}
}

// ---------------------------------------------------------------------------
// SSH certificates

func (s *Server) apiSSHCAs(c *apiCtx) (int, any) {
	if !s.Core.Can(c.actor, core.PermView, c.tenant.ID) {
		return apiErr(403, "permission denied")
	}
	return 200, map[string]any{"cas": s.Core.SSHCAs(c.tenant.ID)}
}

func (s *Server) apiSSHCerts(c *apiCtx) (int, any) {
	list, err := s.Core.SSHCerts(c.actor, c.tenant.ID)
	if err != nil {
		return apiFromErr(err)
	}
	return 200, map[string]any{"certificates": list}
}

func (s *Server) apiSSHSign(c *apiCtx) (int, any) {
	var req struct {
		CA            string   `json:"ca"` // CA ID, or "host" / "user" for the tenant's first active CA of that kind
		PublicKey     string   `json:"public_key"`
		Principals    []string `json:"principals"`
		KeyID         string   `json:"key_id"`
		Days          int      `json:"days"`
		Hours         int      `json:"hours"`
		ForceCommand  string   `json:"force_command"`
		SourceAddress string   `json:"source_address"`
		Extensions    []string `json:"extensions"`
	}
	if err := decodeBody(c, &req); err != nil {
		return apiErr(400, err.Error())
	}
	caID := req.CA
	if caID == "host" || caID == "user" {
		caID = ""
		for _, ca := range s.Core.SSHCAs(c.tenant.ID) {
			if ca.Kind == req.CA && ca.Status == core.StatusActive {
				caID = ca.ID
				break
			}
		}
		if caID == "" {
			return apiErr(404, "this tenant has no active SSH "+req.CA+" CA")
		}
	}
	cert, err := s.Core.SignSSH(c.actor, core.SSHSignInput{TenantID: c.tenant.ID, CAID: caID, PublicKey: req.PublicKey, KeyID: req.KeyID,
		Principals: req.Principals, Days: req.Days, Hours: req.Hours, ForceCommand: req.ForceCommand, SourceAddress: req.SourceAddress, Extensions: req.Extensions})
	if err != nil {
		return apiFromErr(err)
	}
	return 201, cert
}

func (s *Server) apiSSHRevoke(c *apiCtx) (int, any) {
	if x, err := s.Core.SSHCert(c.actor, c.r.PathValue("id")); err != nil || x.TenantID != c.tenant.ID {
		return apiErr(404, "not found")
	}
	if err := s.Core.RevokeSSH(c.actor, c.r.PathValue("id")); err != nil {
		return apiFromErr(err)
	}
	return 200, map[string]string{"status": "revoked"}
}
