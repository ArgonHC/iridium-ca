package web

import (
	"archive/zip"
	"bytes"
	"crypto/x509"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/ArgonHC/iridium-ca/internal/auth"
	"github.com/ArgonHC/iridium-ca/internal/core"
	"github.com/ArgonHC/iridium-ca/internal/pkcs12"
	"github.com/ArgonHC/iridium-ca/internal/pki"
)

func (s *Server) dashboard(w http.ResponseWriter, r *http.Request) {
	a, tid := s.actor(r), s.tenantID(r)
	stats := s.Core.TenantStats(tid)
	expiring := s.Core.ExpiringCerts(tid, core.ExpiringWindow)
	if len(expiring) > 10 {
		expiring = expiring[:10]
	}
	type caRow struct {
		CA      core.CA
		CRL     core.CRLRecord
		HasCRL  bool
		Warning string
	}
	var cas []caRow
	now := time.Now()
	for _, ca := range s.Core.CAsOf(tid) {
		row := caRow{CA: ca}
		row.CRL, row.HasCRL = s.Core.LatestCRL(ca.ID)
		switch {
		case ca.Status == core.StatusPending:
			row.Warning = "waiting for the signed certificate"
		case ca.Status == core.StatusActive && ca.NotAfter.Sub(now) < 90*24*time.Hour:
			row.Warning = fmt.Sprintf("CA certificate expires in %d days", int(ca.NotAfter.Sub(now).Hours()/24))
		case ca.Status == core.StatusActive && !row.HasCRL:
			row.Warning = "no CRL published yet"
		case ca.Status == core.StatusActive && row.CRL.NextUpdate.Sub(now) < 14*24*time.Hour:
			row.Warning = fmt.Sprintf("CRL expires in %d days", int(row.CRL.NextUpdate.Sub(now).Hours()/24))
		}
		cas = append(cas, row)
	}
	recent, _, _ := s.Core.AuditList(a, core.AuditFilter{TenantID: tid, Limit: 8})
	timeline := s.Core.ExpiryTimeline(tid, 12)
	peak := 1
	for _, n := range timeline {
		peak = max(peak, n)
	}
	var heights []int
	var labels []string
	for i, n := range timeline {
		heights = append(heights, n*100/peak)
		labels = append(labels, now.AddDate(0, 0, 7*i).Format("02.01."))
	}
	var warnings []string
	if s.Monitor != nil {
		if p := s.Monitor.Problems(tid); len(p) > 0 {
			warnings = append(warnings, fmt.Sprintf("%d monitored endpoints need attention (see Endpoints).", len(p)))
		}
	}
	if a.Role == core.RoleSuperAdmin {
		if _, at := core.LatestBackup(s.Cfg.BackupDir); at.IsZero() || now.Sub(at) > 36*time.Hour {
			warnings = append(warnings, "No local backup in the last 36 hours. Check the journal: journalctl -u iridium.")
		}
		if n := s.hostFails(); n > 0 {
			warnings = append(warnings, fmt.Sprintf("The host security check found %d problem(s) that need action (see Host security).", n))
		}
		if st := s.Core.Settings(); st.RemoteURL != "" {
			if rs := s.Core.RemoteBackupStatus(); rs.LastSuccess.IsZero() || now.Sub(rs.LastSuccess) > 48*time.Hour {
				warnings = append(warnings, "The last remote backup copy is older than 48 hours. "+rs.LastError)
			}
		}
	}
	s.render(w, r, "dashboard", "Dashboard", "dashboard", map[string]any{"Stats": stats, "Expiring": expiring, "CAs": cas, "Recent": recent,
		"Timeline": timeline, "TimelineH": heights, "TimelineLabels": labels, "Warnings": warnings})
}

func atoi(s string, def int) int {
	n, err := strconv.Atoi(s)
	if err != nil || n < 0 {
		return def
	}
	return n
}

func (s *Server) certList(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	f := core.CertFilter{TenantID: s.tenantID(r), Query: q.Get("q"), Status: q.Get("status"), IssuerID: q.Get("ca"),
		Profile: q.Get("profile"), Sort: q.Get("sort"), Offset: atoi(q.Get("offset"), 0), Limit: 50}
	list, total, err := s.Core.Certs(s.actor(r), f)
	if err != nil {
		s.fail(w, r, http.StatusForbidden, err.Error())
		return
	}
	cas := map[string]string{}
	for _, ca := range s.Core.CAsOf(f.TenantID) {
		cas[ca.ID] = ca.Name
	}
	link := func(over map[string]string) string {
		v := url.Values{}
		for k, val := range map[string]string{"q": f.Query, "status": f.Status, "ca": f.IssuerID, "profile": f.Profile, "sort": f.Sort} {
			if val != "" {
				v.Set(k, val)
			}
		}
		for k, val := range over {
			if val == "" {
				v.Del(k)
			} else {
				v.Set(k, val)
			}
		}
		return "/certs?" + v.Encode()
	}
	sortLink := func(col string) string {
		if f.Sort == col {
			return link(map[string]string{"sort": "-" + col, "offset": ""})
		}
		return link(map[string]string{"sort": col, "offset": ""})
	}
	var prev, next string
	if f.Offset > 0 {
		prev = link(map[string]string{"offset": strconv.Itoa(max(0, f.Offset-50))})
	}
	if f.Offset+50 < total {
		next = link(map[string]string{"offset": strconv.Itoa(f.Offset + 50)})
	}
	s.render(w, r, "certs", "Certificates", "certs", map[string]any{
		"List": list, "Total": total, "F": f, "CANames": cas, "CAs": s.Core.CAsOf(f.TenantID), "Profiles": s.Core.Profiles(f.TenantID),
		"SortCN": sortLink("cn"), "SortExpiry": sortLink("expiry"), "SortIssued": sortLink("issued"), "Prev": prev, "Next": next,
		"From": f.Offset + 1, "To": f.Offset + len(list), "Now": time.Now(), "CSV": csvLink(f), "Reasons": pki.RevocationReasons,
	})
}

func (s *Server) certDetail(w http.ResponseWriter, r *http.Request) {
	a := s.actor(r)
	rec, err := s.Core.Cert(a, r.PathValue("id"))
	if err != nil || rec.TenantID != s.tenantID(r) {
		s.fail(w, r, http.StatusNotFound, "Certificate not found in this tenant.")
		return
	}
	x, chain, _ := s.Core.CertX509(a, rec.ID)
	ca, _ := s.Core.CA(rec.IssuerID)
	var presets []pki.Preset
	for _, p := range pki.Presets {
		if strings.HasPrefix(rec.ProfileRef, p.Profile+"@") && p.Snippet != "" {
			presets = append(presets, p)
		}
	}
	var chainNames []string
	for _, c := range chain {
		chainNames = append(chainNames, c.Subject.CommonName)
	}
	s.render(w, r, "cert", rec.CommonName, "certs", map[string]any{"C": rec, "X": x, "CA": ca, "Chain": chainNames,
		"Status": rec.DisplayStatus(time.Now()), "Reasons": pki.RevocationReasons, "Presets": presets,
		"PEM": string(pki.PEMCert(x.Raw)), "KeyTypes": pki.AllKeyTypes})
}

// certDownload serves certificate material (never private keys).
func (s *Server) certDownload(w http.ResponseWriter, r *http.Request) {
	a := s.actor(r)
	rec, err := s.Core.Cert(a, r.PathValue("id"))
	if err != nil || rec.TenantID != s.tenantID(r) {
		s.fail(w, r, http.StatusNotFound, "Certificate not found.")
		return
	}
	x, chain, err := s.Core.CertX509(a, rec.ID)
	if err != nil {
		s.fail(w, r, http.StatusInternalServerError, err.Error())
		return
	}
	name := fileBase(rec.CommonName)
	format := r.URL.Query().Get("format")
	var body []byte
	var ctype, fname string
	intermediates := chainWithoutRoot(chain)
	switch format {
	case "pem", "":
		body, ctype, fname = pki.PEMCert(x.Raw), "application/x-pem-file", name+".crt"
	case "fullchain":
		body, ctype, fname = append(pki.PEMCert(x.Raw), pemList(intermediates)...), "application/x-pem-file", name+"-fullchain.pem"
	case "chain":
		body, ctype, fname = pemList(intermediates), "application/x-pem-file", name+"-chain.pem"
	case "bundle":
		body, ctype, fname = pemList(chain), "application/x-pem-file", name+"-ca-bundle.pem"
	case "der":
		body, ctype, fname = x.Raw, "application/pkix-cert", name+".cer"
	default:
		s.fail(w, r, http.StatusBadRequest, "unknown format")
		return
	}
	s.Core.RecordDownload(a, rec, format, false)
	sendFile(w, ctype, fname, body)
}

func chainWithoutRoot(chain []*x509.Certificate) []*x509.Certificate {
	if len(chain) > 0 {
		last := chain[len(chain)-1]
		if bytes.Equal(last.RawIssuer, last.RawSubject) {
			return chain[:len(chain)-1]
		}
	}
	return chain
}

func pemList(certs []*x509.Certificate) []byte {
	var b bytes.Buffer
	for _, c := range certs {
		b.Write(pki.PEMCert(c.Raw))
	}
	return b.Bytes()
}

func fileBase(cn string) string {
	out := strings.Map(func(r rune) rune {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '.', r == '-', r == '_':
			return r
		case r == '*':
			return 'w'
		}
		return '_'
	}, cn)
	if out == "" {
		return "certificate"
	}
	return out
}

func sendFile(w http.ResponseWriter, ctype, name string, body []byte) error {
	w.Header().Set("Content-Type", ctype)
	w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=%q", name))
	w.Header().Set("Content-Length", strconv.Itoa(len(body)))
	_, err := w.Write(body)
	return err
}

func (s *Server) certRevoke(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	reason := atoi(r.PostFormValue("reason"), 0)
	if err := s.Core.Revoke(s.actor(r), id, reason); err != nil {
		s.flashErr(r, err)
	} else {
		s.flash(r, "Certificate revoked and CRL updated.")
	}
	http.Redirect(w, r, "/certs/"+url.PathEscape(id), http.StatusSeeOther)
}

func (s *Server) certRenew(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	a := s.actor(r)
	old, err := s.Core.Cert(a, id)
	if err != nil {
		s.fail(w, r, http.StatusNotFound, "not found")
		return
	}
	if old.Source == "ui_keygen" {
		// A new key is needed: send the user to the issuance form, prefilled.
		v := url.Values{"mode": {"keygen"}, "names": {strings.Join(old.SANs, "\n")}, "cn": {old.CommonName},
			"profile": {old.ProfileID}, "ca": {old.IssuerID}, "renew": {old.ID}}
		http.Redirect(w, r, "/issue?"+v.Encode(), http.StatusSeeOther)
		return
	}
	res, err := s.Core.Renew(a, id, "", r.PostFormValue("revoke_old") == "on")
	if err != nil {
		s.flashErr(r, err)
		http.Redirect(w, r, "/certs/"+url.PathEscape(id), http.StatusSeeOther)
		return
	}
	s.flash(r, "Renewed with the same public key. Download the new certificate below.")
	http.Redirect(w, r, "/certs/"+res.Cert.ID, http.StatusSeeOther)
}

func (s *Server) issuePage(w http.ResponseWriter, r *http.Request) {
	tid := s.tenantID(r)
	q := r.URL.Query()
	mode := q.Get("mode")
	if mode != "keygen" {
		mode = "csr"
	}
	t, _ := s.Core.Tenant(tid)
	s.render(w, r, "issue", "Issue certificate", "issue", map[string]any{
		"CAs": s.Core.IssuingCAs(tid), "Profiles": s.Core.Profiles(tid), "Presets": pki.Presets, "KeyTypes": pki.AllKeyTypes,
		"Mode": mode, "Names": q.Get("names"), "CN": q.Get("cn"), "Profile": q.Get("profile"), "CA": q.Get("ca"), "Renew": q.Get("renew"),
		"P12Password": auth.RandomToken(18), "Tenant": t, "CanKeygen": s.Core.Can(s.actor(r), core.PermKeygen, tid),
	})
}

func (s *Server) issuePost(w http.ResponseWriter, r *http.Request) {
	a, tid := s.actor(r), s.tenantID(r)
	in := core.IssueInput{TenantID: tid, CAID: r.PostFormValue("ca"), ProfileID: r.PostFormValue("profile"),
		CommonName: r.PostFormValue("cn"), Subject: pki.SubjectFields{Organization: r.PostFormValue("org"), OrgUnit: r.PostFormValue("ou"),
			Locality: r.PostFormValue("locality"), Province: r.PostFormValue("province"), Country: r.PostFormValue("country")},
		Names: pki.SplitNames(r.PostFormValue("names")), Days: atoi(r.PostFormValue("days"), 0), RenewedFrom: r.PostFormValue("renew")}
	mode := r.PostFormValue("mode")
	if mode == "csr" {
		csr := []byte(r.PostFormValue("csr"))
		if f, _, err := r.FormFile("csrfile"); err == nil {
			csr, _ = io.ReadAll(io.LimitReader(f, 64<<10))
			f.Close()
		}
		if len(bytes.TrimSpace(csr)) == 0 {
			s.flashErr(r, errString("Paste or upload a CSR."))
			s.back(w, r, "/issue")
			return
		}
		in.CSR, in.Source = csr, "ui_csr"
		res, err := s.Core.Issue(a, in)
		if err != nil {
			s.flashErr(r, err)
			s.back(w, r, "/issue")
			return
		}
		s.flash(r, "Certificate issued.")
		http.Redirect(w, r, "/certs/"+res.Cert.ID, http.StatusSeeOther)
		return
	}
	// Server-side key generation: the key exists only in this response.
	format := r.PostFormValue("format")
	pw := r.PostFormValue("p12password")
	if (format == "p12" || format == "p12-legacy") && len(pw) < 12 {
		s.flashErr(r, errString("The PKCS#12 password needs at least 12 characters."))
		s.back(w, r, "/issue")
		return
	}
	in.KeyType, in.Source = r.PostFormValue("keytype"), "ui_keygen"
	presetID := r.PostFormValue("preset")
	keyFormat := pki.PresetKeyFormat(presetID)
	if keyFormat == "pkcs1" && !strings.HasPrefix(in.KeyType, "rsa-") {
		in.KeyType = pki.KeyRSA2048 // appliances need RSA
	}
	prof, err := s.Core.Profile(tid, in.ProfileID)
	if err == nil && prof.ForcePKCS12 && format == "pem-zip" {
		format = "p12"
		if len(pw) < 12 {
			s.flashErr(r, errString("This profile requires PKCS#12: set a password of at least 12 characters."))
			s.back(w, r, "/issue")
			return
		}
	}
	res, err := s.Core.Issue(a, in)
	if err != nil {
		s.flashErr(r, err)
		s.back(w, r, "/issue")
		return
	}
	name := fileBase(res.Cert.CommonName)
	inter := chainWithoutRoot(res.Chain)
	var body []byte
	var ctype, fname string
	switch format {
	case "p12", "p12-legacy":
		mode := pkcs12.Modern
		if format == "p12-legacy" {
			mode = pkcs12.Legacy
		}
		body, err = pkcs12.Encode(res.Key, res.X509, res.Chain, pw, res.Cert.CommonName, mode)
		ctype, fname = "application/x-pkcs12", name+".p12"
	default:
		body, err = pemZip(res, inter, name, presetID)
		ctype, fname = "application/zip", name+".zip"
	}
	if err == nil {
		err = sendFile(w, ctype, fname, body)
	}
	if err != nil {
		// The key never reached the user: revoke the certificate.
		s.Log.Error("key delivery failed, revoking", "cert", res.Cert.ID, "err", err)
		s.Core.Revoke(core.Actor{Type: "system", Name: "keygen-delivery"}, res.Cert.ID, 5)
		return
	}
	s.Core.RecordDownload(a, res.Cert, format, true)
}

func pemZip(res *core.IssueResult, inter []*x509.Certificate, name, presetID string) ([]byte, error) {
	keyPEM, err := pki.PEMPrivateKey(res.Key)
	if err != nil {
		return nil, err
	}
	pkcs1 := pki.PresetKeyFormat(presetID) == "pkcs1"
	keyNote := "private key (unencrypted PKCS#8)"
	var pkcs8 []byte
	if pkcs1 {
		pkcs8 = keyPEM
		if keyPEM, err = pki.PEMPrivateKeyPKCS1(res.Key); err != nil {
			return nil, err
		}
		keyNote = "private key (unencrypted PKCS#1, BEGIN RSA PRIVATE KEY)"
	}
	fullchain := append(pki.PEMCert(res.X509.Raw), pemList(inter)...)
	readme := fmt.Sprintf("Issued by Iridium for %s\n\nprivkey.pem     %s - keep it secret, chmod 600\ncert.pem        certificate\nfullchain.pem   certificate + intermediate CA (use this for nginx, Apache, Proxmox)\nchain.pem       intermediate CA(s); empty for a single-tier CA\nca-bundle.pem   intermediates + root (trust anchor for clients)\n", res.Cert.CommonName, keyNote)
	files := []struct {
		name string
		data []byte
	}{
		{"privkey.pem", keyPEM},
		{"cert.pem", pki.PEMCert(res.X509.Raw)},
		{"fullchain.pem", fullchain},
		{"chain.pem", pemList(inter)},
		{"ca-bundle.pem", pemList(res.Chain)},
	}
	if pkcs1 {
		files = append(files, struct {
			name string
			data []byte
		}{"privkey-pkcs8.pem", pkcs8})
		readme += "privkey-pkcs8.pem  the same key in PKCS#8 form\n"
	}
	switch presetID {
	case "fritzbox", "appliance":
		combinedName := name + "-combined.pem"
		if presetID == "fritzbox" {
			combinedName = name + "-fritzbox.pem"
		}
		files = append(files, struct {
			name string
			data []byte
		}{combinedName, append(append([]byte{}, keyPEM...), fullchain...)})
		readme += combinedName + "  private key + certificate + chain in one file\n"
	}
	if p, ok := pki.PresetByID(presetID); ok && p.Snippet != "" {
		readme += "\n" + p.Name + ":\n" + p.Snippet + "\n"
	}
	readme += "\nIridium did not keep a copy of the private key.\n"
	files = append(files, struct {
		name string
		data []byte
	}{"README.txt", []byte(readme)})
	var buf bytes.Buffer
	z := zip.NewWriter(&buf)
	for _, f := range files {
		h := &zip.FileHeader{Name: name + "/" + f.name, Method: zip.Deflate, Modified: time.Now()}
		h.SetMode(0o600)
		wr, err := z.CreateHeader(h)
		if err != nil {
			return nil, err
		}
		wr.Write(f.data)
	}
	if err := z.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}
