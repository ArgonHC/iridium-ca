package offline_test

import (
	"crypto/x509"
	"crypto/x509/pkix"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"testing"

	"github.com/ArgonHC/iridium-ca/internal/config"
	"github.com/ArgonHC/iridium-ca/internal/core"
	"github.com/ArgonHC/iridium-ca/internal/keystore"
	"github.com/ArgonHC/iridium-ca/internal/offline"
	"github.com/ArgonHC/iridium-ca/internal/pki"
	"github.com/ArgonHC/iridium-ca/internal/store"
)

func TestOfflineRootWorkflow(t *testing.T) {
	vdir := t.TempDir()
	v, err := offline.Init(offline.InitParams{Dir: vdir, Subject: pkix.Name{CommonName: "Offline Root R1"}, KeyType: pki.KeyECP384,
		Days: 7300, PathLen: 1, Passphrase: "vault passphrase 12345", RepoURL: "http://pki.home.arpa", TenantSlug: "system", CASlug: "root-r1"})
	if err != nil {
		t.Fatal(err)
	}

	db, _ := store.Open(t.TempDir())
	defer db.Close()
	cfg := config.Defaults()
	cfg.PKIHost = "pki.home.arpa"
	cfg.Finalize()
	c, _ := core.New(db, cfg, keystore.RandomKey(), slog.New(slog.NewTextHandler(io.Discard, nil)))
	c.Migrate()
	if _, err := c.Setup(core.SetupParams{AdminUsername: "admin", AdminPassword: "Correct-Horse-42!", Passphrase: "unseal passphrase 123",
		Topology: core.TopologyOffline}); err != nil {
		t.Fatal(err)
	}
	cli := core.Actor{Type: "cli", Name: "test"}
	rootPEM, _ := os.ReadFile(filepath.Join(vdir, "out", "root.crt"))
	root, err := c.ImportRoot(cli, core.SystemTenantID, "Offline Root R1", "root-r1", rootPEM)
	if err != nil {
		t.Fatal(err)
	}
	if c.CRLURL(root) != v.State.CRLURL {
		t.Fatalf("URL mismatch: %s vs %s", c.CRLURL(root), v.State.CRLURL)
	}
	pending, err := c.CreatePendingCA(cli, core.SystemTenantID, "Issuing CA 1", pkix.Name{CommonName: "Issuing CA 1"}, pki.KeyECP256, root.ID)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := v.Sign(offline.SignParams{CSR: pki.PEMCSR(pending.CSRDER), Passphrase: "wrong passphrase 999999", Days: 1825}); err == nil {
		t.Fatal("wrong vault passphrase accepted")
	}
	_, out, err := v.Sign(offline.SignParams{CSR: pki.PEMCSR(pending.CSRDER), Passphrase: "vault passphrase 12345", Days: 1825, PathLen: 0, PermitDNS: []string{"home.arpa"}})
	if err != nil {
		t.Fatal(err)
	}
	signed, _ := os.ReadFile(out)
	if err := c.ActivatePendingCA(cli, pending.ID, signed); err != nil {
		t.Fatal(err)
	}
	crlPEM, _ := os.ReadFile(filepath.Join(vdir, "out", "root.crl"))
	if err := c.ImportCRL(cli, root.ID, crlPEM); err != nil {
		t.Fatal(err)
	}
	inter, _ := c.CA(pending.ID)
	res, err := c.Issue(cli, core.IssueInput{TenantID: core.SystemTenantID, CAID: inter.ID, ProfileID: "builtin:tls-server", Names: []string{"pve.home.arpa", "10.0.0.2"}, KeyType: pki.KeyECP256})
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(root.Cert())
	inters := x509.NewCertPool()
	inters.AddCert(inter.Cert())
	if _, err := res.X509.Verify(x509.VerifyOptions{Roots: roots, Intermediates: inters, DNSName: "pve.home.arpa"}); err != nil {
		t.Fatal(err)
	}
	// revoke the intermediate offline; the new CRL must import with a higher number
	if err := v.Revoke(inter.SerialHex, 2, "vault passphrase 12345"); err != nil {
		t.Fatal(err)
	}
	crl2, _ := os.ReadFile(filepath.Join(vdir, "out", "root.crl"))
	if err := c.ImportCRL(cli, root.ID, crl2); err != nil {
		t.Fatal(err)
	}
	if err := c.ImportCRL(cli, root.ID, crlPEM); err == nil {
		t.Fatal("older CRL accepted")
	}
}
