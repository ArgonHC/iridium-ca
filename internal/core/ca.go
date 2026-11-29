package core

import (
	"bytes"
	"crypto"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"fmt"
	"math/big"
	"sort"
	"strings"
	"time"

	"github.com/ArgonHC/iridium-ca/internal/pki"
	"github.com/ArgonHC/iridium-ca/internal/store"
)

// CA loads a CA.
func (c *Core) CA(id string) (CA, error) {
	var ca CA
	var ok bool
	c.DB.View(func(tx *store.Tx) error { ok, _ = tx.Get(tCAs, id, &ca); return nil })
	if !ok {
		return ca, ErrNotFound
	}
	return ca, nil
}

// CAsOf lists the CAs of a tenant (pass "" for all).
func (c *Core) CAsOf(tenantID string) []CA {
	var out []CA
	c.DB.View(func(tx *store.Tx) error {
		out, _ = store.All[CA](tx, tCAs, func(ca *CA) bool { return tenantID == "" || ca.TenantID == tenantID })
		return nil
	})
	sort.Slice(out, func(i, j int) bool {
		if out[i].Kind != out[j].Kind {
			return out[i].Kind == KindRoot
		}
		return out[i].Created.Before(out[j].Created)
	})
	return out
}

// CAs lists CAs visible to a within tenantID.
func (c *Core) CAs(a Actor, tenantID string) ([]CA, error) {
	if err := c.require(a, PermView, tenantID); err != nil {
		return nil, err
	}
	return c.CAsOf(tenantID), nil
}

// IssuingCAs returns active CAs of the tenant that may sign leaf certificates.
func (c *Core) IssuingCAs(tenantID string) []CA {
	var out []CA
	for _, ca := range c.CAsOf(tenantID) {
		if ca.Status == StatusActive && (ca.Kind == KindIntermediate || ca.IssuesLeaves) {
			out = append(out, ca)
		}
	}
	return out
}

func (c *Core) slugFor(tx *store.Tx, tenantID, name string) string {
	base := strings.Trim(strings.Map(func(r rune) rune {
		switch {
		case r >= 'a' && r <= 'z', r >= '0' && r <= '9':
			return r
		case r >= 'A' && r <= 'Z':
			return r + 32
		}
		return '-'
	}, name), "-")
	for strings.Contains(base, "--") {
		base = strings.ReplaceAll(base, "--", "-")
	}
	if len(base) > 24 {
		base = strings.Trim(base[:24], "-")
	}
	if base == "" {
		base = "ca"
	}
	slug := base
	for i := 2; ; i++ {
		all, _ := store.All[CA](tx, tCAs, func(x *CA) bool { return x.TenantID == tenantID && x.Slug == slug })
		if len(all) == 0 {
			return slug
		}
		slug = fmt.Sprintf("%s-%d", base, i)
	}
}

// CRLURL returns the CRL distribution point of a CA.
func (c *Core) CRLURL(ca CA) string {
	t, _ := c.Tenant(ca.TenantID)
	return fmt.Sprintf("%s/crl/%s/%s.crl", c.Cfg.RepoBaseURL, t.Slug, ca.Slug)
}

// CertURL returns the AIA caIssuers URL of a CA certificate.
func (c *Core) CertURL(ca CA) string {
	t, _ := c.Tenant(ca.TenantID)
	return fmt.Sprintf("%s/ca/%s/%s.crt", c.Cfg.RepoBaseURL, t.Slug, ca.Slug)
}

// CreateRootInput creates an online root.
type CreateRootInput struct {
	TenantID       string
	Name           string
	Subject        pkix.Name
	KeyType        string
	Days           int
	SingleTier     bool   // root issues leaves itself (key unlocked while unsealed)
	RootPassphrase string // required unless SingleTier
}

// CreateRoot creates a self-signed root CA.
func (c *Core) CreateRoot(a Actor, in CreateRootInput) (CA, error) {
	if err := c.require(a, PermCAs, in.TenantID); err != nil {
		return CA{}, err
	}
	t, err := c.Tenant(in.TenantID)
	if err != nil {
		return CA{}, err
	}
	if t.RootMode == "shared" && t.ID != SystemTenantID {
		return CA{}, errors.New("this tenant uses the shared system root; switch it to a dedicated root first")
	}
	if strings.TrimSpace(in.Subject.CommonName) == "" {
		return CA{}, errors.New("a common name is required")
	}
	backend := BackendSoftwareRoot
	if in.SingleTier {
		backend = BackendSoftware
	} else if len([]rune(in.RootPassphrase)) < 16 {
		return CA{}, errors.New("the root passphrase needs at least 16 characters")
	}
	if in.Days == 0 {
		in.Days = 7300
	}
	key, signer, err := c.newCAKey(in.TenantID, in.KeyType, backend, in.RootPassphrase)
	if err != nil {
		return CA{}, err
	}
	pathLen := 1
	if in.SingleTier {
		pathLen = 0
	}
	cert, err := pki.IssueCA(pki.CARequest{Subject: in.Subject, PublicKey: signer.Public(), Days: in.Days, PathLen: pathLen, Signer: signer}, c.Now())
	if err != nil {
		return CA{}, err
	}
	ca := CA{ID: newID(), TenantID: in.TenantID, Name: strings.TrimSpace(in.Name), Kind: KindRoot, Mode: ModeOnline, Status: StatusActive,
		KeyID: key.ID, KeyAlgorithm: in.KeyType, CertDER: cert.Raw, SubjectDN: cert.Subject.String(), SerialHex: pki.SerialHex(cert.SerialNumber),
		NotBefore: cert.NotBefore, NotAfter: cert.NotAfter, PathLen: pathLen, IssuesLeaves: in.SingleTier, CRLValidityDays: 7, Created: c.Now().UTC()}
	if !in.SingleTier {
		ca.CRLValidityDays = 180
	}
	if ca.Name == "" {
		ca.Name = cert.Subject.CommonName
	}
	err = c.DB.Update(func(tx *store.Tx) error {
		ca.Slug = c.slugFor(tx, in.TenantID, ca.Name)
		if err := tx.Put(tCAKeys, key.ID, key); err != nil {
			return err
		}
		if err := tx.Put(tCAs, ca.ID, ca); err != nil {
			return err
		}
		return c.auditTx(tx, a, "ca.create_root", "ca", ca.ID, "success", map[string]any{"tenant": ca.TenantID, "name": ca.Name,
			"key": in.KeyType, "single_tier": in.SingleTier, "fingerprint": pki.Fingerprint(pki.CertFingerprint(cert.Raw))})
	})
	if err != nil {
		return CA{}, err
	}
	return ca, c.signCRL(a, ca, signer)
}

// CreateIntermediateInput creates an issuing CA signed by an online parent.
type CreateIntermediateInput struct {
	TenantID       string
	Name           string
	Subject        pkix.Name
	KeyType        string
	Days           int
	ParentID       string
	RootPassphrase string
}

// CreateIntermediate creates an issuing CA under an online root.
func (c *Core) CreateIntermediate(a Actor, in CreateIntermediateInput) (CA, error) {
	if err := c.require(a, PermCAs, in.TenantID); err != nil {
		return CA{}, err
	}
	t, err := c.Tenant(in.TenantID)
	if err != nil {
		return CA{}, err
	}
	parent, err := c.CA(in.ParentID)
	if err != nil {
		return CA{}, fmt.Errorf("parent CA: %w", err)
	}
	if parent.Status != StatusActive {
		return CA{}, errors.New("the parent CA is not active")
	}
	shared := parent.TenantID != in.TenantID
	if shared {
		if parent.TenantID != SystemTenantID || t.RootMode != "shared" {
			return CA{}, errors.New("the parent CA belongs to another tenant")
		}
		if !c.Can(a, PermSystem, "") {
			return CA{}, errors.New("only a super admin can sign with the shared system root")
		}
	}
	if strings.TrimSpace(in.Subject.CommonName) == "" {
		return CA{}, errors.New("a common name is required")
	}
	parentSigner, err := c.Signer(parent, in.RootPassphrase)
	if err != nil {
		return CA{}, err
	}
	if in.Days == 0 {
		in.Days = 1825
	}
	key, signer, err := c.newCAKey(in.TenantID, in.KeyType, BackendSoftware, "")
	if err != nil {
		return CA{}, err
	}
	var nc *pki.NameConstraints
	if shared || len(t.AllowedDomains) > 0 {
		nc = &pki.NameConstraints{DNS: t.AllowedDomains, IPs: t.AllowedIPRanges}
	}
	parentCert := parent.Cert()
	cert, err := pki.IssueCA(pki.CARequest{Subject: in.Subject, PublicKey: signer.Public(), Days: in.Days, PathLen: 0, NameConstraints: nc,
		Parent: parentCert, Signer: parentSigner, CRLURL: c.CRLURL(parent), IssuerURL: c.CertURL(parent)}, c.Now())
	if err != nil {
		return CA{}, err
	}
	ca := CA{ID: newID(), TenantID: in.TenantID, Name: strings.TrimSpace(in.Name), ParentID: parent.ID, Kind: KindIntermediate,
		Mode: ModeOnline, Status: StatusActive, KeyID: key.ID, KeyAlgorithm: in.KeyType, CertDER: cert.Raw, SubjectDN: cert.Subject.String(),
		SerialHex: pki.SerialHex(cert.SerialNumber), NotBefore: cert.NotBefore, NotAfter: cert.NotAfter, NameConstraints: nc,
		CRLValidityDays: 7, Created: c.Now().UTC()}
	if ca.Name == "" {
		ca.Name = cert.Subject.CommonName
	}
	err = c.DB.Update(func(tx *store.Tx) error {
		ca.Slug = c.slugFor(tx, in.TenantID, ca.Name)
		if err := tx.Put(tCAKeys, key.ID, key); err != nil {
			return err
		}
		if err := tx.Put(tCAs, ca.ID, ca); err != nil {
			return err
		}
		return c.auditTx(tx, a, "ca.create_intermediate", "ca", ca.ID, "success", map[string]any{"tenant": ca.TenantID, "name": ca.Name,
			"parent": parent.Name, "key": in.KeyType, "name_constraints": nc})
	})
	if err != nil {
		return CA{}, err
	}
	return ca, c.signCRL(a, ca, signer)
}

// ImportRoot registers an offline root certificate (no key).
func (c *Core) ImportRoot(a Actor, tenantID, name, slug string, pemData []byte) (CA, error) {
	if err := c.require(a, PermCAs, tenantID); err != nil {
		return CA{}, err
	}
	certs, err := pki.ParseCerts(pemData)
	if err != nil {
		return CA{}, err
	}
	root := certs[0]
	if !root.IsCA || !root.BasicConstraintsValid {
		return CA{}, errors.New("this is not a CA certificate")
	}
	if err := root.CheckSignatureFrom(root); err != nil || !bytes.Equal(root.RawIssuer, root.RawSubject) {
		return CA{}, errors.New("a root certificate must be self-signed")
	}
	kt, err := pki.KeyTypeOf(root.PublicKey)
	if err != nil {
		return CA{}, err
	}
	pub, _ := x509.MarshalPKIXPublicKey(root.PublicKey)
	spki, _ := pki.SPKIHash(root.PublicKey)
	key := CAKey{ID: newID(), TenantID: tenantID, Algorithm: kt, Backend: BackendNone, PublicKey: pub, SPKISHA256: spki, Created: c.Now().UTC()}
	ca := CA{ID: newID(), TenantID: tenantID, Name: strings.TrimSpace(name), Kind: KindRoot, Mode: ModeOffline, Status: StatusActive,
		KeyID: key.ID, KeyAlgorithm: kt, CertDER: root.Raw, SubjectDN: root.Subject.String(), SerialHex: pki.SerialHex(root.SerialNumber),
		NotBefore: root.NotBefore, NotAfter: root.NotAfter, PathLen: root.MaxPathLen, CRLValidityDays: 180, Created: c.Now().UTC()}
	if ca.Name == "" {
		ca.Name = root.Subject.CommonName
	}
	err = c.DB.Update(func(tx *store.Tx) error {
		dupe, _ := store.All[CA](tx, tCAs, func(x *CA) bool { return bytes.Equal(x.CertDER, root.Raw) && x.TenantID == tenantID })
		if len(dupe) > 0 {
			return errors.New("this root is already imported")
		}
		ca.Slug = c.slugFor(tx, tenantID, ca.Name)
		if slug = strings.TrimSpace(slug); slug != "" {
			if err := validSlug(slug); err != nil {
				return fmt.Errorf("slug: %w", err)
			}
			if taken, _ := store.All[CA](tx, tCAs, func(x *CA) bool { return x.TenantID == tenantID && x.Slug == slug }); len(taken) > 0 {
				return errors.New("this slug is already used in the tenant")
			}
			ca.Slug = slug
		}
		if err := tx.Put(tCAKeys, key.ID, key); err != nil {
			return err
		}
		if err := tx.Put(tCAs, ca.ID, ca); err != nil {
			return err
		}
		return c.auditTx(tx, a, "ca.import_root", "ca", ca.ID, "success", map[string]any{"tenant": tenantID, "name": ca.Name,
			"fingerprint": pki.Fingerprint(pki.CertFingerprint(root.Raw))})
	})
	return ca, err
}

// CreatePendingCA generates a key and CSR for an intermediate that an
// offline root will sign.
func (c *Core) CreatePendingCA(a Actor, tenantID, name string, subject pkix.Name, keyType, parentID string) (CA, error) {
	if err := c.require(a, PermCAs, tenantID); err != nil {
		return CA{}, err
	}
	parent, err := c.CA(parentID)
	if err != nil {
		return CA{}, fmt.Errorf("parent CA: %w", err)
	}
	if parent.TenantID != tenantID && parent.TenantID != SystemTenantID {
		return CA{}, errors.New("the parent CA belongs to another tenant")
	}
	if strings.TrimSpace(subject.CommonName) == "" {
		return CA{}, errors.New("a common name is required")
	}
	key, signer, err := c.newCAKey(tenantID, keyType, BackendSoftware, "")
	if err != nil {
		return CA{}, err
	}
	csr, err := pki.CreateCSR(signer, subject)
	if err != nil {
		return CA{}, err
	}
	ca := CA{ID: newID(), TenantID: tenantID, Name: strings.TrimSpace(name), ParentID: parent.ID, Kind: KindIntermediate, Mode: ModeOnline,
		Status: StatusPending, KeyID: key.ID, KeyAlgorithm: keyType, CSRDER: csr, SubjectDN: subject.String(), CRLValidityDays: 7, Created: c.Now().UTC()}
	if ca.Name == "" {
		ca.Name = subject.CommonName
	}
	err = c.DB.Update(func(tx *store.Tx) error {
		ca.Slug = c.slugFor(tx, tenantID, ca.Name)
		if err := tx.Put(tCAKeys, key.ID, key); err != nil {
			return err
		}
		if err := tx.Put(tCAs, ca.ID, ca); err != nil {
			return err
		}
		spki, _ := pki.SPKIHash(signer.Public())
		return c.auditTx(tx, a, "ca.create_pending", "ca", ca.ID, "success", map[string]any{"tenant": tenantID, "name": ca.Name,
			"spki_sha256": pki.Fingerprint(spki)})
	})
	return ca, err
}

// ActivatePendingCA imports the certificate signed by the offline root.
func (c *Core) ActivatePendingCA(a Actor, caID string, pemData []byte) error {
	ca, err := c.CA(caID)
	if err != nil {
		return err
	}
	if err := c.require(a, PermCAs, ca.TenantID); err != nil {
		return err
	}
	if ca.Status != StatusPending {
		return errors.New("this CA is not waiting for a certificate")
	}
	certs, err := pki.ParseCerts(pemData)
	if err != nil {
		return err
	}
	cert := certs[0]
	var key CAKey
	c.DB.View(func(tx *store.Tx) error { tx.Get(tCAKeys, ca.KeyID, &key); return nil })
	pub, _ := x509.MarshalPKIXPublicKey(cert.PublicKey)
	if !bytes.Equal(pub, key.PublicKey) {
		return errors.New("the certificate does not match this CA's key")
	}
	if !cert.IsCA || !cert.BasicConstraintsValid || cert.KeyUsage&x509.KeyUsageCertSign == 0 {
		return errors.New("the certificate is not a CA certificate with keyCertSign")
	}
	parent, err := c.CA(ca.ParentID)
	if err != nil {
		return err
	}
	pc := parent.Cert()
	if err := cert.CheckSignatureFrom(pc); err != nil {
		return fmt.Errorf("not signed by %s: %v", parent.Name, err)
	}
	if cert.NotAfter.After(pc.NotAfter) || cert.NotAfter.Before(c.Now()) {
		return errors.New("validity is outside the parent's validity or already expired")
	}
	return c.DB.Update(func(tx *store.Tx) error {
		ca.CertDER, ca.SubjectDN, ca.SerialHex = cert.Raw, cert.Subject.String(), pki.SerialHex(cert.SerialNumber)
		ca.NotBefore, ca.NotAfter, ca.Status, ca.CRLDirty = cert.NotBefore, cert.NotAfter, StatusActive, true
		if len(cert.PermittedDNSDomains) > 0 || len(cert.PermittedIPRanges) > 0 {
			nc := &pki.NameConstraints{DNS: cert.PermittedDNSDomains}
			for _, r := range cert.PermittedIPRanges {
				nc.IPs = append(nc.IPs, r.String())
			}
			ca.NameConstraints = nc
		}
		if cert.MaxPathLen >= 0 {
			ca.PathLen = cert.MaxPathLen
		}
		if err := tx.Put(tCAs, ca.ID, ca); err != nil {
			return err
		}
		return c.auditTx(tx, a, "ca.activate", "ca", ca.ID, "success", map[string]any{"tenant": ca.TenantID,
			"fingerprint": pki.Fingerprint(pki.CertFingerprint(cert.Raw))})
	})
}

// ImportCRL stores a CRL signed elsewhere (offline root).
func (c *Core) ImportCRL(a Actor, caID string, data []byte) error {
	ca, err := c.CA(caID)
	if err != nil {
		return err
	}
	if err := c.require(a, PermCAs, ca.TenantID); err != nil {
		return err
	}
	rl, err := pki.ParseCRL(data)
	if err != nil {
		return fmt.Errorf("invalid CRL: %w", err)
	}
	if err := rl.CheckSignatureFrom(ca.Cert()); err != nil {
		return fmt.Errorf("CRL not signed by %s: %v", ca.Name, err)
	}
	if rl.NextUpdate.Before(c.Now()) {
		return errors.New("this CRL has already expired")
	}
	cur, _ := c.LatestCRL(caID)
	if rl.Number == nil || rl.Number.Int64() <= cur.Number {
		return errors.New("the CRL number must be higher than the current one")
	}
	rec := CRLRecord{CAID: caID, Number: rl.Number.Int64(), ThisUpdate: rl.ThisUpdate, NextUpdate: rl.NextUpdate, DER: rl.Raw, Source: "imported"}
	return c.DB.Update(func(tx *store.Tx) error {
		if err := tx.Put(tCRLs, caID, rec); err != nil {
			return err
		}
		return c.auditTx(tx, a, "crl.import", "ca", caID, "success", map[string]any{"tenant": ca.TenantID, "number": rec.Number,
			"next_update": rec.NextUpdate, "revoked": len(rl.RevokedCertificateEntries)})
	})
}

// LatestCRL returns the stored CRL of a CA.
func (c *Core) LatestCRL(caID string) (CRLRecord, bool) {
	var r CRLRecord
	var ok bool
	c.DB.View(func(tx *store.Tx) error { ok, _ = tx.Get(tCRLs, caID, &r); return nil })
	return r, ok
}

// RefreshCRL re-signs the CRL of an online CA. Roots protected by a root
// passphrase need rootPass.
func (c *Core) RefreshCRL(a Actor, caID, rootPass string) error {
	ca, err := c.CA(caID)
	if err != nil {
		return err
	}
	if a.Type == "user" {
		if err := c.require(a, PermCAs, ca.TenantID); err != nil {
			return err
		}
	}
	signer, err := c.Signer(ca, rootPass)
	if err != nil {
		return err
	}
	return c.signCRL(a, ca, signer)
}

func (c *Core) signCRL(a Actor, ca CA, signer crypto.Signer) error {
	now := c.Now()
	cert := ca.Cert()
	if cert == nil {
		return errors.New("CA has no certificate")
	}
	return c.DB.Update(func(tx *store.Tx) error {
		var cur CRLRecord
		tx.Get(tCRLs, ca.ID, &cur)
		entries := c.revokedEntries(tx, ca, now)
		num := nextCRLNumber(cur.Number, now)
		days := ca.CRLValidityDays
		if days <= 0 {
			days = 7
		}
		next := now.Add(time.Duration(days) * 24 * time.Hour)
		der, err := pki.BuildCRL(cert, signer, entries, big.NewInt(num), now, next)
		if err != nil {
			return err
		}
		if err := tx.Put(tCRLs, ca.ID, CRLRecord{CAID: ca.ID, Number: num, ThisUpdate: now.UTC(), NextUpdate: next.UTC(), DER: der, Source: "generated"}); err != nil {
			return err
		}
		var stored CA
		if ok, _ := tx.Get(tCAs, ca.ID, &stored); ok && stored.CRLDirty {
			stored.CRLDirty = false
			if err := tx.Put(tCAs, ca.ID, stored); err != nil {
				return err
			}
		}
		return c.auditTx(tx, a, "crl.publish", "ca", ca.ID, "success", map[string]any{"tenant": ca.TenantID, "number": num, "revoked": len(entries)})
	})
}

// revokedEntries collects unexpired revoked certificates and CAs issued by ca.
func (c *Core) revokedEntries(tx *store.Tx, ca CA, now time.Time) []pki.RevokedEntry {
	var out []pki.RevokedEntry
	certs, _ := store.All[Cert](tx, tCerts, func(x *Cert) bool {
		return x.IssuerID == ca.ID && x.Status == CertRevoked && x.NotAfter.After(now)
	})
	for _, x := range certs {
		if n, ok := pki.ParseSerialHex(x.SerialHex); ok {
			out = append(out, pki.RevokedEntry{Serial: n, RevokedAt: x.RevokedAt, Reason: x.RevocationReason})
		}
	}
	cas, _ := store.All[CA](tx, tCAs, func(x *CA) bool {
		return x.ParentID == ca.ID && x.Status == StatusRevoked && x.NotAfter.After(now)
	})
	for _, x := range cas {
		if n, ok := pki.ParseSerialHex(x.SerialHex); ok {
			out = append(out, pki.RevokedEntry{Serial: n, RevokedAt: x.RevokedAt, Reason: x.RevocationCode})
		}
	}
	return out
}

func nextCRLNumber(prev int64, now time.Time) int64 {
	n := now.Unix()
	if n <= prev {
		n = prev + 1
	}
	return n
}

// Chain returns the CA's certificate followed by its parents up to the root.
func (c *Core) Chain(caID string) ([]*x509.Certificate, error) {
	var out []*x509.Certificate
	seen := map[string]bool{}
	for id := caID; id != "" && !seen[id]; {
		seen[id] = true
		ca, err := c.CA(id)
		if err != nil {
			return nil, err
		}
		cert := ca.Cert()
		if cert == nil {
			return nil, fmt.Errorf("%s has no certificate yet", ca.Name)
		}
		out = append(out, cert)
		id = ca.ParentID
	}
	return out, nil
}

// RootOf returns the root CA at the top of caID's chain.
func (c *Core) RootOf(caID string) (CA, error) {
	ca, err := c.CA(caID)
	for err == nil && ca.ParentID != "" {
		ca, err = c.CA(ca.ParentID)
	}
	return ca, err
}

// RevokeCA revokes an intermediate; its parent signs a new CRL.
func (c *Core) RevokeCA(a Actor, caID string, reason int, rootPass string) error {
	ca, err := c.CA(caID)
	if err != nil {
		return err
	}
	if err := c.require(a, PermCAs, ca.TenantID); err != nil {
		return err
	}
	if ca.Kind != KindIntermediate || ca.Status != StatusActive {
		return errors.New("only active intermediate CAs can be revoked here")
	}
	if !pki.ValidReason(reason, true) {
		return errors.New("invalid reason")
	}
	parent, err := c.CA(ca.ParentID)
	if err != nil {
		return err
	}
	if parent.Mode == ModeOffline {
		return errors.New("the parent is an offline root: revoke with 'iridium offline revoke' and import the new root CRL")
	}
	signer, err := c.Signer(parent, rootPass)
	if err != nil {
		return err
	}
	err = c.DB.Update(func(tx *store.Tx) error {
		ca.Status, ca.RevokedAt, ca.RevocationCode = StatusRevoked, c.Now().UTC(), reason
		if err := tx.Put(tCAs, ca.ID, ca); err != nil {
			return err
		}
		return c.auditTx(tx, a, "ca.revoke", "ca", ca.ID, "success", map[string]any{"tenant": ca.TenantID, "reason": pki.ReasonLabel(reason)})
	})
	if err != nil {
		return err
	}
	return c.signCRL(a, parent, signer)
}

// RetireCA stops a CA from issuing (it keeps publishing CRLs until expiry).
func (c *Core) RetireCA(a Actor, caID string) error {
	ca, err := c.CA(caID)
	if err != nil {
		return err
	}
	if err := c.require(a, PermCAs, ca.TenantID); err != nil {
		return err
	}
	if ca.Status != StatusActive {
		return errors.New("only active CAs can be retired")
	}
	return c.DB.Update(func(tx *store.Tx) error {
		ca.Status = StatusRetired
		if err := tx.Put(tCAs, ca.ID, ca); err != nil {
			return err
		}
		return c.auditTx(tx, a, "ca.retire", "ca", ca.ID, "success", map[string]any{"tenant": ca.TenantID})
	})
}
