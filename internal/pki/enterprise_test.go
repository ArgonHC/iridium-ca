package pki

import (
	"crypto/x509/pkix"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestEnterpriseProfilesWithOpenSSL(t *testing.T) {
	now := time.Now()
	rootKey, _ := GenerateKey(KeyECP256)
	root, err := IssueCA(CARequest{Subject: pkix.Name{CommonName: "Corp Root"}, PublicKey: rootKey.Public(), Days: 3650, PathLen: 0, Signer: rootKey}, now)
	if err != nil {
		t.Fatal(err)
	}
	profiles := map[string]Profile{}
	for _, p := range BuiltinProfiles() {
		if err := p.Validate(); err != nil {
			t.Fatalf("%s: %v", p.Slug, err)
		}
		profiles[p.Slug] = p
	}
	subj := SubjectFields{Country: "de", Province: "Bayern", Locality: "München", Organization: "Example GmbH", OrgUnit: "IT"}

	// user certificate with e-mail and UPN
	userKey, _ := GenerateKey(KeyRSA2048)
	sans, err := ParseSANList([]string{"email:jane.doe@example.com", "upn:jdoe@corp.example.com"})
	if err != nil {
		t.Fatal(err)
	}
	if err := CheckNames(sans, profiles["user"], NamePolicy{AllowedDomains: []string{"example.com"}}); err != nil {
		t.Fatal(err)
	}
	user, err := IssueLeaf(LeafRequest{PublicKey: userKey.Public(), CommonName: "Jane Doe", Subject: subj, SANs: sans,
		Profile: profiles["user"], Issuer: root, Signer: rootKey}, now)
	if err != nil {
		t.Fatal(err)
	}
	if upns := UPNsFromCert(user); len(upns) != 1 || upns[0] != "jdoe@corp.example.com" {
		t.Fatalf("UPN not found: %v", upns)
	}
	if len(user.EmailAddresses) != 1 || user.Subject.Country[0] != "DE" || user.Subject.Locality[0] != "München" {
		t.Fatalf("subject/SAN wrong: %v %v", user.EmailAddresses, user.Subject)
	}

	// Windows computer (RDP) and domain controller EKUs
	winKey, _ := GenerateKey(KeyRSA2048)
	wsans, _ := ParseSANList([]string{"ws01.corp.example.com"})
	win, err := IssueLeaf(LeafRequest{PublicKey: winKey.Public(), SANs: wsans, Subject: subj, Profile: profiles["windows-computer"], Issuer: root, Signer: rootKey}, now)
	if err != nil {
		t.Fatal(err)
	}
	dcKey, _ := GenerateKey(KeyRSA2048)
	dsans, _ := ParseSANList([]string{"dc01.corp.example.com", "corp.example.com"})
	dc, err := IssueLeaf(LeafRequest{PublicKey: dcKey.Public(), SANs: dsans, Profile: profiles["domain-controller"], Issuer: root, Signer: rootKey}, now)
	if err != nil {
		t.Fatal(err)
	}
	if (SubjectFields{Country: "Germany"}).Validate() == nil {
		t.Fatal("invalid country accepted")
	}

	if _, err := exec.LookPath("openssl"); err != nil {
		t.Skip("openssl not installed")
	}
	dir := t.TempDir()
	write := func(name string, der []byte) string {
		p := filepath.Join(dir, name)
		os.WriteFile(p, PEMCert(der), 0o644)
		return p
	}
	rootPath := write("root.pem", root.Raw)
	for name, der := range map[string][]byte{"user": user.Raw, "win": win.Raw, "dc": dc.Raw} {
		p := write(name+".pem", der)
		out, err := exec.Command("openssl", "x509", "-in", p, "-noout", "-text").CombinedOutput()
		if err != nil {
			t.Fatalf("%s: %v %s", name, err, out)
		}
		txt := string(out)
		want := map[string][]string{
			"user": {"othername: UPN::jdoe@corp.example.com", "email:jane.doe@example.com", "E-mail Protection", "TLS Web Client Authentication", "C = DE", "OU = IT"},
			"win":  {"1.3.6.1.4.1.311.54.1.2", "TLS Web Server Authentication", "DNS:ws01.corp.example.com"},
			"dc":   {"Signing KDC Response", "Microsoft Smartcard Login", "DNS:corp.example.com"},
		}[name]
		for _, w := range want {
			if !strings.Contains(txt, w) {
				t.Errorf("%s: %q missing in\n%s", name, w, txt)
			}
		}
		if out, err := exec.Command("openssl", "verify", "-x509_strict", "-CAfile", rootPath, p).CombinedOutput(); err != nil {
			t.Errorf("%s: verify failed: %s", name, out)
		}
	}
}
