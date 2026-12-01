package core

import (
	"crypto"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/ArgonHC/iridium-ca/internal/pki"
	"github.com/ArgonHC/iridium-ca/internal/store"
)

// IssueInput requests a leaf certificate. Supply either CSR or KeyType.
type IssueInput struct {
	TenantID     string
	CAID         string
	ProfileID    string
	CSR          []byte
	KeyType      string
	CommonName   string
	Organization string // deprecated: use Subject
	Subject      pki.SubjectFields
	// SubjectMode: "" = explicit fields, then CSR subject, then tenant
	// defaults; "tenant" = tenant defaults only; "minimal" = common name only.
	SubjectMode   string
	Names         []string
	Days          int
	Source        string // ui_csr, ui_keygen, acme, api, renew
	RenewedFrom   string
	ACMEAccountID string
}

// IssueResult is a freshly issued certificate.
type IssueResult struct {
	Cert  Cert
	X509  *x509.Certificate
	Key   crypto.Signer // only for server-side key generation; never stored
	Chain []*x509.Certificate
}

// Issue runs the issuance pipeline.
func (c *Core) Issue(a Actor, in IssueInput) (*IssueResult, error) {
	perm := PermIssue
	if len(in.CSR) == 0 {
		perm = PermKeygen
	}
	if err := c.require(a, perm, in.TenantID); err != nil {
		return nil, err
	}
	t, err := c.Tenant(in.TenantID)
	if err != nil {
		return nil, err
	}
	if t.Status != "active" {
		return nil, errors.New("tenant is suspended")
	}
	ca, err := c.CA(in.CAID)
	if err != nil || ca.TenantID != in.TenantID {
		return nil, errors.New("issuing CA not found in this tenant")
	}
	if ca.Status != StatusActive || !(ca.Kind == KindIntermediate || ca.IssuesLeaves) {
		return nil, errors.New("this CA cannot issue certificates")
	}
	prof, err := c.Profile(in.TenantID, in.ProfileID)
	if err != nil {
		return nil, err
	}
	var pub crypto.PublicKey
	var key crypto.Signer
	cn := strings.TrimSpace(in.CommonName)
	names := in.Names
	subject := in.Subject.Clean()
	if subject.Organization == "" {
		subject.Organization = strings.TrimSpace(in.Organization)
	}
	if len(in.CSR) > 0 {
		csr, err := pki.ParseCSR(in.CSR)
		if err != nil {
			return nil, err
		}
		if in.SubjectMode == "" {
			subject = subject.Merge(pki.FromName(csr.Subject))
		}
		pub = csr.PublicKey
		if len(names) == 0 {
			names = pki.CSRSANs(csr)
			if csr.Subject.CommonName != "" && prof.ServerAuth() {
				names = append(names, csr.Subject.CommonName)
			}
		}
		if cn == "" {
			cn = csr.Subject.CommonName
		}
	} else {
		kt := in.KeyType
		if kt == "" {
			kt = prof.DefaultKeyType
		}
		if !slices.Contains(prof.KeyTypes, kt) {
			return nil, fmt.Errorf("profile %s does not allow %s keys", prof.Name, pki.KeyTypeLabel(kt))
		}
		if key, err = pki.GenerateKey(kt); err != nil {
			return nil, err
		}
		pub = key.Public()
	}
	sans, err := pki.ParseSANList(names)
	if err != nil {
		return nil, err
	}
	if prof.ServerAuth() && cn != "" && !sans.ContainsName(cn) {
		cn = sans.FirstName()
	}
	if err := pki.CheckNames(sans, prof, t.NamePolicy()); err != nil {
		return nil, err
	}
	if err := pki.CheckNameConstraints(sans, ca.NameConstraints); err != nil {
		return nil, err
	}
	signer, err := c.Signer(ca, "")
	if err != nil {
		return nil, err
	}
	switch in.SubjectMode {
	case "minimal":
		subject = pki.SubjectFields{}
	case "tenant":
		subject = t.DefaultSubject
	default:
		subject = subject.Merge(t.DefaultSubject)
	}
	x, err := pki.IssueLeaf(pki.LeafRequest{PublicKey: pub, CommonName: cn, Subject: subject, SANs: sans, Profile: prof,
		Days: in.Days, Issuer: ca.Cert(), Signer: signer, CRLURL: c.CRLURL(ca), IssuerURL: c.CertURL(ca)}, c.Now())
	if err != nil {
		return nil, err
	}
	kt, _ := pki.KeyTypeOf(pub)
	spki, _ := pki.SPKIHash(pub)
	rec := Cert{ID: newID(), TenantID: in.TenantID, IssuerID: ca.ID, ProfileID: prof.ID, ProfileRef: prof.Ref(), SerialHex: pki.SerialHex(x.SerialNumber),
		CommonName: x.Subject.CommonName, SANs: sans.Strings(), SANSetHash: sanSetHash(sans.Strings()), KeyType: kt,
		SPKISHA256: hex.EncodeToString(spki), FingerprintSHA256: hex.EncodeToString(pki.CertFingerprint(x.Raw)),
		NotBefore: x.NotBefore, NotAfter: x.NotAfter, Status: CertActive, Source: in.Source, RequestedBy: a.Name,
		ACMEAccountID: in.ACMEAccountID, RenewedFrom: in.RenewedFrom, Created: c.Now().UTC()}
	err = c.DB.Update(func(tx *store.Tx) error {
		if err := tx.Put(tCerts, rec.ID, rec); err != nil {
			return err
		}
		if err := tx.Put(tCertDER, rec.ID, certDER{DER: x.Raw}); err != nil {
			return err
		}
		return c.auditTx(tx, a, "cert.issue", "certificate", rec.ID, "success", map[string]any{"tenant": rec.TenantID, "cn": rec.CommonName,
			"sans": rec.SANs, "profile": rec.ProfileRef, "ca": ca.Name, "source": rec.Source, "key_generated_server_side": key != nil,
			"serial": rec.SerialHex, "fingerprint": rec.FingerprintSHA256})
	})
	if err != nil {
		return nil, err
	}
	chain, _ := c.Chain(ca.ID)
	return &IssueResult{Cert: rec, X509: x, Key: key, Chain: chain}, nil
}

func sanSetHash(names []string) string {
	s := append([]string{}, names...)
	sort.Strings(s)
	h := sha256.Sum256([]byte(strings.ToLower(strings.Join(s, "\n"))))
	return hex.EncodeToString(h[:])
}

// Cert loads a certificate visible to a.
func (c *Core) Cert(a Actor, id string) (Cert, error) {
	var x Cert
	var ok bool
	c.DB.View(func(tx *store.Tx) error { ok, _ = tx.Get(tCerts, id, &x); return nil })
	if !ok {
		return x, ErrNotFound
	}
	if err := c.require(a, PermView, x.TenantID); err != nil {
		return x, err
	}
	return x, nil
}

// CertX509 returns the parsed certificate and its chain (issuer first, root last).
func (c *Core) CertX509(a Actor, id string) (*x509.Certificate, []*x509.Certificate, error) {
	rec, err := c.Cert(a, id)
	if err != nil {
		return nil, nil, err
	}
	var d certDER
	c.DB.View(func(tx *store.Tx) error { tx.Get(tCertDER, id, &d); return nil })
	x, err := x509.ParseCertificate(d.DER)
	if err != nil {
		return nil, nil, err
	}
	chain, err := c.Chain(rec.IssuerID)
	return x, chain, err
}

// CertFilter selects certificates for the table view.
type CertFilter struct {
	TenantID string
	Query    string
	Status   string // active, expiring, expired, revoked
	IssuerID string
	Profile  string
	Sort     string // expiry, -expiry, cn, -cn, issued, -issued
	Offset   int
	Limit    int
}

// ExpiringWindow is the dashboard's "expiring soon" window.
const ExpiringWindow = 30 * 24 * time.Hour

// Certs returns matching certificates and the total count.
func (c *Core) Certs(a Actor, f CertFilter) ([]Cert, int, error) {
	if err := c.require(a, PermView, f.TenantID); err != nil {
		return nil, 0, err
	}
	now := c.Now()
	q := strings.ToLower(strings.TrimSpace(f.Query))
	var list []Cert
	err := c.DB.View(func(tx *store.Tx) error {
		var err error
		list, err = store.All[Cert](tx, tCerts, func(x *Cert) bool {
			if x.TenantID != f.TenantID {
				return false
			}
			if f.IssuerID != "" && x.IssuerID != f.IssuerID {
				return false
			}
			if f.Profile != "" && !strings.HasPrefix(x.ProfileRef, f.Profile+"@") {
				return false
			}
			switch f.Status {
			case "active":
				if x.Status != CertActive || now.After(x.NotAfter) {
					return false
				}
			case "expiring":
				if x.Status != CertActive || now.After(x.NotAfter) || x.NotAfter.Sub(now) > ExpiringWindow {
					return false
				}
			case "expired":
				if x.Status != CertActive || !now.After(x.NotAfter) {
					return false
				}
			case "revoked":
				if x.Status != CertRevoked {
					return false
				}
			}
			if q != "" {
				hay := strings.ToLower(x.CommonName + " " + strings.Join(x.SANs, " ") + " " + x.SerialHex + " " + x.RequestedBy)
				if !strings.Contains(hay, q) {
					return false
				}
			}
			return true
		})
		return err
	})
	less := map[string]func(i, j int) bool{
		"expiry":  func(i, j int) bool { return list[i].NotAfter.Before(list[j].NotAfter) },
		"-expiry": func(i, j int) bool { return list[i].NotAfter.After(list[j].NotAfter) },
		"cn":      func(i, j int) bool { return list[i].CommonName < list[j].CommonName },
		"-cn":     func(i, j int) bool { return list[i].CommonName > list[j].CommonName },
		"issued":  func(i, j int) bool { return list[i].Created.Before(list[j].Created) },
		"-issued": func(i, j int) bool { return list[i].Created.After(list[j].Created) },
	}
	fn, ok := less[f.Sort]
	if !ok {
		fn = less["-issued"]
	}
	sort.SliceStable(list, fn)
	total := len(list)
	if f.Limit <= 0 {
		f.Limit = 50
	}
	if f.Offset > total {
		f.Offset = total
	}
	end := min(f.Offset+f.Limit, total)
	return list[f.Offset:end], total, err
}

// Stats are dashboard counters.
type Stats struct {
	Active, Expiring, Expired, Revoked, CAs, ACMEIssued30d int
}

// TenantStats computes dashboard counters.
func (c *Core) TenantStats(tenantID string) Stats {
	var s Stats
	now := c.Now()
	c.DB.View(func(tx *store.Tx) error {
		certs, _ := store.All[Cert](tx, tCerts, func(x *Cert) bool { return x.TenantID == tenantID })
		for _, x := range certs {
			switch {
			case x.Status == CertRevoked:
				s.Revoked++
			case now.After(x.NotAfter):
				s.Expired++
			case x.NotAfter.Sub(now) <= ExpiringWindow:
				s.Expiring++
				s.Active++
			default:
				s.Active++
			}
			if x.Source == "acme" && now.Sub(x.Created) < 30*24*time.Hour {
				s.ACMEIssued30d++
			}
		}
		return nil
	})
	s.CAs = len(c.CAsOf(tenantID))
	return s
}

// Revoke revokes a leaf certificate and re-signs the issuer's CRL.
func (c *Core) Revoke(a Actor, certID string, reason int) error {
	var x Cert
	var ok bool
	c.DB.View(func(tx *store.Tx) error { ok, _ = tx.Get(tCerts, certID, &x); return nil })
	if !ok {
		return ErrNotFound
	}
	if err := c.require(a, PermRevoke, x.TenantID); err != nil {
		return err
	}
	if x.Status == CertRevoked {
		return errors.New("already revoked")
	}
	if !pki.ValidReason(reason, false) {
		return errors.New("invalid revocation reason")
	}
	err := c.DB.Update(func(tx *store.Tx) error {
		x.Status, x.RevokedAt, x.RevocationReason, x.RevokedBy = CertRevoked, c.Now().UTC(), reason, a.Name
		if err := tx.Put(tCerts, x.ID, x); err != nil {
			return err
		}
		var ca CA
		if ok, _ := tx.Get(tCAs, x.IssuerID, &ca); ok {
			ca.CRLDirty = true
			tx.Put(tCAs, ca.ID, ca)
		}
		return c.auditTx(tx, a, "cert.revoke", "certificate", x.ID, "success", map[string]any{"tenant": x.TenantID, "cn": x.CommonName,
			"serial": x.SerialHex, "reason": pki.ReasonLabel(reason)})
	})
	if err != nil {
		return err
	}
	ca, err := c.CA(x.IssuerID)
	if err != nil {
		return err
	}
	if err := c.RefreshCRL(Actor{Type: "system", Name: "revocation"}, ca.ID, ""); err != nil {
		c.Log.Warn("CRL not re-signed yet; it will be once the CA key is available", "ca", ca.Name, "err", err)
	}
	return nil
}

// Renew issues a successor. CSR-based certificates keep their public key
// (re-sign); server-generated keys are always replaced, so keyType is used.
func (c *Core) Renew(a Actor, certID string, keyType string, revokeOld bool) (*IssueResult, error) {
	old, err := c.Cert(a, certID)
	if err != nil {
		return nil, err
	}
	in := IssueInput{TenantID: old.TenantID, CAID: old.IssuerID, ProfileID: old.ProfileID, CommonName: old.CommonName,
		Names: stripSANPrefixes(old.SANs), Source: "renew", RenewedFrom: old.ID, SubjectMode: "minimal"}
	if x, _, err := c.CertX509(a, certID); err == nil {
		in.Subject, in.SubjectMode = pki.FromName(x.Subject), ""
	}
	if ca, err := c.CA(old.IssuerID); err != nil || ca.Status != StatusActive || (ca.Kind == KindRoot && !ca.IssuesLeaves) {
		if cas := c.IssuingCAs(old.TenantID); len(cas) > 0 {
			in.CAID = cas[0].ID
		}
	}
	if old.Source == "ui_keygen" || keyType != "" {
		in.KeyType = keyType
		if in.KeyType == "" {
			in.KeyType = old.KeyType
		}
	} else {
		x, _, err := c.CertX509(a, certID)
		if err != nil {
			return nil, err
		}
		// Re-sign the existing public key by building a minimal CSR-less request.
		res, err := c.issueForKey(a, in, x.PublicKey)
		if err != nil {
			return nil, err
		}
		if revokeOld {
			c.Revoke(a, old.ID, 4)
		}
		return res, nil
	}
	res, err := c.Issue(a, in)
	if err == nil && revokeOld {
		c.Revoke(a, old.ID, 4)
	}
	return res, err
}

// issueForKey issues for an existing public key (renewal without a new CSR).
func (c *Core) issueForKey(a Actor, in IssueInput, pub crypto.PublicKey) (*IssueResult, error) {
	if err := c.require(a, PermIssue, in.TenantID); err != nil {
		return nil, err
	}
	t, err := c.Tenant(in.TenantID)
	if err != nil {
		return nil, err
	}
	ca, err := c.CA(in.CAID)
	if err != nil {
		return nil, err
	}
	prof, err := c.Profile(in.TenantID, in.ProfileID)
	if err != nil {
		return nil, err
	}
	sans, err := pki.ParseSANList(in.Names)
	if err != nil {
		return nil, err
	}
	if err := pki.CheckNames(sans, prof, t.NamePolicy()); err != nil {
		return nil, err
	}
	signer, err := c.Signer(ca, "")
	if err != nil {
		return nil, err
	}
	x, err := pki.IssueLeaf(pki.LeafRequest{PublicKey: pub, CommonName: in.CommonName, Subject: in.Subject, SANs: sans, Profile: prof, Issuer: ca.Cert(),
		Signer: signer, CRLURL: c.CRLURL(ca), IssuerURL: c.CertURL(ca)}, c.Now())
	if err != nil {
		return nil, err
	}
	kt, _ := pki.KeyTypeOf(pub)
	spki, _ := pki.SPKIHash(pub)
	rec := Cert{ID: newID(), TenantID: in.TenantID, IssuerID: ca.ID, ProfileID: prof.ID, ProfileRef: prof.Ref(), SerialHex: pki.SerialHex(x.SerialNumber),
		CommonName: x.Subject.CommonName, SANs: sans.Strings(), SANSetHash: sanSetHash(sans.Strings()), KeyType: kt,
		SPKISHA256: hex.EncodeToString(spki), FingerprintSHA256: hex.EncodeToString(pki.CertFingerprint(x.Raw)), NotBefore: x.NotBefore,
		NotAfter: x.NotAfter, Status: CertActive, Source: "renew", RequestedBy: a.Name, RenewedFrom: in.RenewedFrom, Created: c.Now().UTC()}
	err = c.DB.Update(func(tx *store.Tx) error {
		if err := tx.Put(tCerts, rec.ID, rec); err != nil {
			return err
		}
		if err := tx.Put(tCertDER, rec.ID, certDER{DER: x.Raw}); err != nil {
			return err
		}
		return c.auditTx(tx, a, "cert.renew", "certificate", rec.ID, "success", map[string]any{"tenant": rec.TenantID, "cn": rec.CommonName,
			"renewed_from": in.RenewedFrom, "serial": rec.SerialHex})
	})
	if err != nil {
		return nil, err
	}
	chain, _ := c.Chain(ca.ID)
	return &IssueResult{Cert: rec, X509: x, Chain: chain}, nil
}

func stripSANPrefixes(sans []string) []string {
	out := make([]string, 0, len(sans))
	for _, s := range sans {
		out = append(out, s) // ParseSANList understands the DNS:/IP:/email:/URI: prefixes
	}
	return out
}

// IsSuperseded reports whether a newer active certificate with the same
// names exists (used to silence expiry notifications after renewals).
func (c *Core) IsSuperseded(tx *store.Tx, x Cert) bool {
	newer, _ := store.All[Cert](tx, tCerts, func(o *Cert) bool {
		return o.TenantID == x.TenantID && o.SANSetHash == x.SANSetHash && o.Status == CertActive && o.NotAfter.After(x.NotAfter) && o.ID != x.ID
	})
	return len(newer) > 0
}

// ExpiringCerts returns active, non-superseded certificates of a tenant that
// expire within d.
func (c *Core) ExpiringCerts(tenantID string, d time.Duration) []Cert {
	now := c.Now()
	var out []Cert
	c.DB.View(func(tx *store.Tx) error {
		list, _ := store.All[Cert](tx, tCerts, func(x *Cert) bool {
			return x.TenantID == tenantID && x.Status == CertActive && x.NotAfter.After(now) && x.NotAfter.Sub(now) <= d
		})
		for _, x := range list {
			if !c.IsSuperseded(tx, x) {
				out = append(out, x)
			}
		}
		return nil
	})
	sort.Slice(out, func(i, j int) bool { return out[i].NotAfter.Before(out[j].NotAfter) })
	return out
}

// RecordDownload audits a certificate download.
func (c *Core) RecordDownload(a Actor, x Cert, format string, keyIncluded bool) {
	c.Audit(a, "cert.download", "certificate", x.ID, "success", map[string]any{"tenant": x.TenantID, "format": format, "key_included": keyIncluded})
}
