package pkcs12

import (
	"crypto/x509"
	"crypto/x509/pkix"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ArgonHC/iridium-ca/internal/pki"
)

func TestEncodeReadableByOpenSSL(t *testing.T) {
	if _, err := exec.LookPath("openssl"); err != nil {
		t.Skip("openssl not installed")
	}
	now := time.Now()
	caKey, _ := pki.GenerateKey(pki.KeyECP256)
	ca, err := pki.IssueCA(pki.CARequest{Subject: pkix.Name{CommonName: "P12 Test CA"}, PublicKey: caKey.Public(), Days: 30, PathLen: 0, Signer: caKey}, now)
	if err != nil {
		t.Fatal(err)
	}
	for _, kt := range []string{pki.KeyRSA2048, pki.KeyECP256} {
		key, _ := pki.GenerateKey(kt)
		sans, _ := pki.ParseSANList([]string{"plex.home.arpa"})
		leaf, err := pki.IssueLeaf(pki.LeafRequest{PublicKey: key.Public(), SANs: sans, Profile: pki.BuiltinProfiles()[3], Issuer: ca, Signer: caKey}, now)
		if err != nil {
			t.Fatal(err)
		}
		for _, mode := range []Mode{Modern, Legacy} {
			data, err := Encode(key, leaf, []*x509.Certificate{ca}, "Sup3r-Secret-Pässword", "plex.home.arpa", mode)
			if err != nil {
				t.Fatal(err)
			}
			p := filepath.Join(t.TempDir(), "t.p12")
			os.WriteFile(p, data, 0o600)
			out, err := exec.Command("openssl", "pkcs12", "-in", p, "-passin", "pass:Sup3r-Secret-Pässword", "-nodes", "-info").CombinedOutput()
			s := string(out)
			if err != nil || !strings.Contains(s, "BEGIN PRIVATE KEY") || strings.Count(s, "BEGIN CERTIFICATE") != 2 {
				t.Fatalf("%s mode %d: openssl could not read PKCS#12: %v\n%s", kt, mode, err, s)
			}
			if mode == Modern && !strings.Contains(s, "sha256") {
				t.Fatalf("modern mode should use a SHA-256 MAC:\n%s", s)
			}
			// wrong password must fail the MAC check
			if err := exec.Command("openssl", "pkcs12", "-in", p, "-passin", "pass:wrong", "-nodes", "-noout").Run(); err == nil {
				t.Fatal("wrong password accepted")
			}
		}
	}
}
