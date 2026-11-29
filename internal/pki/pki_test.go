package pki

import (
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestHierarchyAndCRLWithOpenSSL(t *testing.T) {
	now := time.Now()
	rootKey, _ := GenerateKey(KeyECP384)
	root, err := IssueCA(CARequest{Subject: pkix.Name{CommonName: "Test Root R1"}, PublicKey: rootKey.Public(), Days: 3650, PathLen: 1, Signer: rootKey}, now)
	if err != nil {
		t.Fatal(err)
	}
	intKey, _ := GenerateKey(KeyECP256)
	inter, err := IssueCA(CARequest{
		Subject: pkix.Name{CommonName: "Test Issuing CA"}, PublicKey: intKey.Public(), Days: 1825, PathLen: 0,
		NameConstraints: &NameConstraints{DNS: []string{"home.arpa"}, IPs: []string{"10.0.0.0/8"}},
		Parent:          root, Signer: rootKey, CRLURL: "http://pki.home.arpa/crl/system/root.crl", IssuerURL: "http://pki.home.arpa/ca/system/root.crt",
	}, now)
	if err != nil {
		t.Fatal(err)
	}
	leafKey, _ := GenerateKey(KeyRSA2048)
	sans, err := ParseSANList([]string{"nas.home.arpa", "10.0.0.5"})
	if err != nil {
		t.Fatal(err)
	}
	prof := BuiltinProfiles()[0]
	np := NamePolicy{AllowedDomains: []string{"home.arpa"}, AllowedIPRanges: []string{"10.0.0.0/8"}}
	if err := CheckNames(sans, prof, np); err != nil {
		t.Fatal(err)
	}
	bad, _ := ParseSANList([]string{"evil.example.com"})
	if err := CheckNames(bad, prof, np); err == nil {
		t.Fatal("name outside allowed domains accepted")
	}
	leaf, err := IssueLeaf(LeafRequest{PublicKey: leafKey.Public(), SANs: sans, Profile: prof, Issuer: inter, Signer: intKey,
		CRLURL: "http://pki.home.arpa/crl/system/issuing.crl"}, now)
	if err != nil {
		t.Fatal(err)
	}
	if leaf.Subject.CommonName != "nas.home.arpa" || leaf.NotAfter.Sub(leaf.NotBefore) > 398*24*time.Hour {
		t.Fatalf("unexpected leaf: %s %v", leaf.Subject.CommonName, leaf.NotAfter)
	}
	// Go verification incl. name constraints
	roots, inters := x509.NewCertPool(), x509.NewCertPool()
	roots.AddCert(root)
	inters.AddCert(inter)
	if _, err := leaf.Verify(x509.VerifyOptions{Roots: roots, Intermediates: inters, DNSName: "nas.home.arpa"}); err != nil {
		t.Fatalf("Go verify: %v", err)
	}
	crl, err := BuildCRL(inter, intKey, []RevokedEntry{{Serial: big.NewInt(42), RevokedAt: now, Reason: 1}}, big.NewInt(now.Unix()), now, now.Add(7*24*time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	rootCRL, _ := BuildCRL(root, rootKey, nil, big.NewInt(1), now, now.Add(180*24*time.Hour))

	if _, err := exec.LookPath("openssl"); err != nil {
		t.Skip("openssl not installed")
	}
	dir := t.TempDir()
	w := func(name string, b []byte) string {
		p := filepath.Join(dir, name)
		os.WriteFile(p, b, 0o600)
		return p
	}
	ca := w("ca.pem", append(PEMCert(root.Raw), PEMCert(inter.Raw)...))
	lf := w("leaf.pem", PEMCert(leaf.Raw))
	crls := w("crls.pem", append(PEMCRL(crl), PEMCRL(rootCRL)...))
	out, err := exec.Command("openssl", "verify", "-x509_strict", "-crl_check_all", "-CAfile", ca, "-CRLfile", crls, lf).CombinedOutput()
	if err != nil || !strings.Contains(string(out), "OK") {
		t.Fatalf("openssl verify failed: %v\n%s", err, out)
	}
}

func TestSANValidation(t *testing.T) {
	for _, bad := range []string{"-a.example", "a..b", "ex ample", "*.com", "ünicode.de", "a_b.example"} {
		if _, err := NormalizeDNSName(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
	for _, good := range []string{"nas", "*.int.example.com", "xn--bcher-kva.de", "Proxmox.Home.Arpa."} {
		if _, err := NormalizeDNSName(good); err != nil {
			t.Errorf("%q rejected: %v", good, err)
		}
	}
	for _, p := range BuiltinProfiles() {
		if err := p.Validate(); err != nil {
			t.Errorf("builtin profile %s invalid: %v", p.Slug, err)
		}
	}
}

func TestLeafRejectsCSRWithCAKey(t *testing.T) {
	k, _ := GenerateKey(KeyECP256)
	ca, _ := IssueCA(CARequest{Subject: pkix.Name{CommonName: "x"}, PublicKey: k.Public(), Days: 10, PathLen: 0, Signer: k}, time.Now())
	sans, _ := ParseSANList([]string{"a.example"})
	if _, err := IssueLeaf(LeafRequest{PublicKey: k.Public(), SANs: sans, Profile: BuiltinProfiles()[0], Issuer: ca, Signer: k}, time.Now()); err == nil {
		t.Fatal("leaf with the CA's own key was issued")
	}
}
