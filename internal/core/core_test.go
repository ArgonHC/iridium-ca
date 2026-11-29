package core

import (
	"bytes"
	"crypto/x509"
	"crypto/x509/pkix"
	"io"
	"log/slog"
	"testing"

	"github.com/ArgonHC/iridium-ca/internal/config"
	"github.com/ArgonHC/iridium-ca/internal/keystore"
	"github.com/ArgonHC/iridium-ca/internal/pki"
	"github.com/ArgonHC/iridium-ca/internal/store"
)

func newTestCore(t *testing.T) (*Core, string) {
	t.Helper()
	dir := t.TempDir()
	db, err := store.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	cfg := config.Defaults()
	cfg.PKIHost = "pki.home.arpa"
	cfg.Finalize()
	c, err := New(db, cfg, keystore.RandomKey(), slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	if err := c.Migrate(); err != nil {
		t.Fatal(err)
	}
	return c, dir
}

func TestEndToEndTwoTier(t *testing.T) {
	c, _ := newTestCore(t)
	rk, err := c.Setup(SetupParams{AdminUsername: "admin", AdminPassword: "Correct-Horse-42!", Passphrase: "unseal passphrase 123",
		RootPassphrase: "root passphrase 4567", Topology: TopologyTwoTier, OrgName: "Homelab"})
	if err != nil {
		t.Fatal(err)
	}
	sys := Actor{Type: "cli", Name: "test"}
	admin, _ := c.UserByName("admin")
	sa := Actor{Type: "user", ID: admin.ID, Name: admin.Username, Role: admin.Role}

	// seal and unseal with the recovery key
	c.Seal(sys)
	if _, err := c.Issue(sa, IssueInput{TenantID: SystemTenantID}); err == nil {
		t.Fatal("issued while sealed")
	}
	if err := c.Unseal(sa, "wrong"); err == nil {
		t.Fatal("wrong passphrase unsealed")
	}
	if err := c.Unseal(sa, rk); err != nil {
		t.Fatal("recovery key did not unseal:", err)
	}

	// shared-root tenant with name constraints
	ten, err := c.CreateTenant(sa, TenantInput{Slug: "lab", Name: "Lab", RootMode: "shared", AllowedDomains: []string{"lab.home.arpa"}})
	if err != nil {
		t.Fatal(err)
	}
	var root CA
	for _, ca := range c.CAsOf(SystemTenantID) {
		if ca.Kind == KindRoot {
			root = ca
		}
	}
	if _, err := c.CreateIntermediate(sa, CreateIntermediateInput{TenantID: ten.ID, Name: "Lab CA", Subject: pkix.Name{CommonName: "Lab CA"},
		KeyType: pki.KeyECP256, ParentID: root.ID, RootPassphrase: "wrong root passphrase"}); err == nil {
		t.Fatal("wrong root passphrase accepted")
	}
	inter, err := c.CreateIntermediate(sa, CreateIntermediateInput{TenantID: ten.ID, Name: "Lab CA", Subject: pkix.Name{CommonName: "Lab CA"},
		KeyType: pki.KeyECP256, ParentID: root.ID, RootPassphrase: "root passphrase 4567"})
	if err != nil {
		t.Fatal(err)
	}
	if inter.NameConstraints.Empty() {
		t.Fatal("shared-root intermediate has no name constraints")
	}

	// tenant admin with operator restrictions
	ta, err := c.CreateUser(sa, UserInput{TenantID: ten.ID, Username: "labadmin", Role: RoleTenantAdmin, Password: "Lab-Admin-Pass-9"})
	if err != nil {
		t.Fatal(err)
	}
	ta2 := Actor{Type: "user", ID: ta.ID, Name: ta.Username, TenantID: ten.ID, Role: RoleTenantAdmin}
	if _, err := c.CAs(ta2, SystemTenantID); err == nil {
		t.Fatal("tenant admin can see the system tenant")
	}

	// CSR issuance
	key, _ := pki.GenerateKey(pki.KeyECP256)
	csr, _ := x509.CreateCertificateRequest(nil, &x509.CertificateRequest{Subject: pkix.Name{CommonName: "nas.lab.home.arpa"}, DNSNames: []string{"nas.lab.home.arpa"}}, key)
	res, err := c.Issue(ta2, IssueInput{TenantID: ten.ID, CAID: inter.ID, ProfileID: "builtin:tls-server", CSR: pki.PEMCSR(csr), Source: "ui_csr"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.Issue(ta2, IssueInput{TenantID: ten.ID, CAID: inter.ID, ProfileID: "builtin:tls-server", Names: []string{"evil.example.com"}, KeyType: pki.KeyECP256}); err == nil {
		t.Fatal("name outside tenant domains issued")
	}
	kg, err := c.Issue(ta2, IssueInput{TenantID: ten.ID, CAID: inter.ID, ProfileID: "builtin:pkcs12-server", Names: []string{"plex.lab.home.arpa"}, Source: "ui_keygen"})
	if err != nil || kg.Key == nil {
		t.Fatal("server-side keygen failed:", err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(root.Cert())
	inters := x509.NewCertPool()
	inters.AddCert(inter.Cert())
	if _, err := res.X509.Verify(x509.VerifyOptions{Roots: roots, Intermediates: inters, DNSName: "nas.lab.home.arpa"}); err != nil {
		t.Fatal(err)
	}

	// revoke and check the CRL
	if err := c.Revoke(ta2, res.Cert.ID, 1); err != nil {
		t.Fatal(err)
	}
	crl, ok := c.LatestCRL(inter.ID)
	if !ok {
		t.Fatal("no CRL")
	}
	rl, _ := x509.ParseRevocationList(crl.DER)
	if len(rl.RevokedCertificateEntries) != 1 || rl.RevokedCertificateEntries[0].SerialNumber.Cmp(res.X509.SerialNumber) != 0 {
		t.Fatal("revoked serial missing from CRL")
	}
	list, total, _ := c.Certs(ta2, CertFilter{TenantID: ten.ID, Status: "revoked"})
	if total != 1 || list[0].ID != res.Cert.ID {
		t.Fatal("revoked filter wrong")
	}

	// renewal keeps the key for CSR-based certificates
	kg2, err := c.Renew(ta2, kg.Cert.ID, "", true)
	if err != nil || kg2.Key == nil {
		t.Fatal("renew of server-generated cert must create a new key:", err)
	}

	// audit chain verifies, tampering is detected
	n, err := c.AuditVerify()
	if err != nil || n < 5 {
		t.Fatalf("audit verify: %d %v", n, err)
	}
	c.DB.Update(func(tx *store.Tx) error {
		var e AuditEntry
		tx.Get(tAudit, auditKey(2), &e)
		e.Outcome = "tampered"
		return tx.Put(tAudit, auditKey(2), e)
	})
	if _, err := c.AuditVerify(); err == nil {
		t.Fatal("tampered audit log verified")
	}

	// backup round trip
	var buf bytes.Buffer
	if err := WriteBackup(c.DB, &buf, "test", "pki.home.arpa", nil); err != nil {
		t.Fatal(err)
	}
	m, files, err := ReadBackup(&buf)
	if err != nil || m.Schema != SchemaVersion || len(files["snapshot.json"]) == 0 {
		t.Fatal("backup unreadable:", err)
	}
	if _, err := RecoverAppKey(c.DB, "unseal passphrase 123"); err != nil {
		t.Fatal("app key recovery failed:", err)
	}
}

func TestPassphraseResetWithRecoveryKey(t *testing.T) {
	c, _ := newTestCore(t)
	rk, err := c.Setup(SetupParams{AdminUsername: "admin", AdminPassword: "Correct-Horse-42!", Passphrase: "first unseal passphrase",
		Topology: TopologySingleTier})
	if err != nil {
		t.Fatal(err)
	}
	a := Actor{Type: "cli", Name: "test"}
	if err := c.ChangePassphrase(a, "wrong", "second unseal passphrase"); err == nil {
		t.Fatal("wrong passphrase accepted")
	}
	if err := c.ChangePassphrase(a, rk, "second unseal passphrase"); err != nil {
		t.Fatal(err)
	}
	c.Seal(a)
	if err := c.Unseal(a, "first unseal passphrase"); err == nil {
		t.Fatal("old passphrase still works")
	}
	if err := c.Unseal(a, "second unseal passphrase"); err != nil {
		t.Fatal(err)
	}
}
