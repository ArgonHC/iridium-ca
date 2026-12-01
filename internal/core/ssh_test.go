package core

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ArgonHC/iridium-ca/internal/sshca"
)

func TestSSHCertificates(t *testing.T) {
	c, _ := newTestCore(t)
	if _, err := c.Setup(SetupParams{AdminUsername: "admin", AdminPassword: "Correct-Horse-42!", Passphrase: "first unseal passphrase",
		Topology: TopologySingleTier, AllowedDomains: []string{"example.internal"}}); err != nil {
		t.Fatal(err)
	}
	a := Actor{Type: "cli", Name: "test", Role: RoleSuperAdmin}
	hostCA, err := c.CreateSSHCA(a, SystemTenantID, "", "host")
	if err != nil {
		t.Fatal(err)
	}
	userCA, _ := c.CreateSSHCA(a, SystemTenantID, "", "user")
	pub, _, _ := ed25519.GenerateKey(rand.Reader)
	k, _ := sshca.MarshalPublicKey(pub, "host@test")
	if _, err := c.SignSSH(a, SSHSignInput{TenantID: SystemTenantID, CAID: hostCA.ID, PublicKey: k.Line(), Principals: []string{"web.other.org"}}); err == nil {
		t.Fatal("host principal outside the allowed domains accepted")
	}
	hc, err := c.SignSSH(a, SSHSignInput{TenantID: SystemTenantID, CAID: hostCA.ID, PublicKey: k.Line(), Principals: []string{"web.example.internal", "web"}})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(hc.Certificate, "ssh-ed25519-cert-v01@openssh.com ") || hc.ValidBefore.Sub(hc.ValidAfter).Hours() < 24*364 {
		t.Fatalf("host certificate: %+v", hc)
	}
	if _, err := c.SignSSH(a, SSHSignInput{TenantID: SystemTenantID, CAID: hostCA.ID, PublicKey: k.Line(), Principals: []string{"web"}, ForceCommand: "x"}); err == nil {
		t.Fatal("critical options accepted on a host certificate")
	}
	uc, err := c.SignSSH(a, SSHSignInput{TenantID: SystemTenantID, CAID: userCA.ID, PublicKey: k.Line(), Principals: []string{"alice"}, Hours: 8,
		SourceAddress: "10.0.0.0/8"})
	if err != nil {
		t.Fatal(err)
	}
	blob, _ := base64.StdEncoding.DecodeString(strings.Fields(uc.Certificate)[1])
	if !strings.Contains(string(blob), "source-address") || !strings.Contains(string(blob), "permit-pty") {
		t.Fatal("user certificate misses options or extensions")
	}
	if err := c.RevokeSSH(a, uc.ID); err != nil {
		t.Fatal(err)
	}
	if rk := c.SSHRevokedKeys(SystemTenantID); !strings.Contains(rk, strings.Fields(k.Line())[1]) {
		t.Fatalf("revoked key missing: %s", rk)
	}
}

// TestSSHKeygenInterop lets OpenSSH parse (and thereby verify the CA
// signature of) certificates for Ed25519, ECDSA and RSA keys. It runs where
// ssh-keygen is installed (CI) and is skipped otherwise.
func TestSSHKeygenInterop(t *testing.T) {
	if _, err := exec.LookPath("ssh-keygen"); err != nil {
		t.Skip("ssh-keygen not installed")
	}
	c, _ := newTestCore(t)
	if _, err := c.Setup(SetupParams{AdminUsername: "admin", AdminPassword: "Correct-Horse-42!", Passphrase: "first unseal passphrase",
		Topology: TopologySingleTier, AllowedDomains: []string{"example.internal"}}); err != nil {
		t.Fatal(err)
	}
	a := Actor{Type: "cli", Name: "test", Role: RoleSuperAdmin}
	hostCA, _ := c.CreateSSHCA(a, SystemTenantID, "", "host")
	userCA, _ := c.CreateSSHCA(a, SystemTenantID, "", "user")
	dir := t.TempDir()
	for _, kt := range [][]string{{"-t", "ed25519"}, {"-t", "ecdsa", "-b", "384"}, {"-t", "rsa", "-b", "3072"}} {
		key := filepath.Join(dir, "id_"+kt[1])
		if out, err := exec.Command("ssh-keygen", append(kt, "-q", "-N", "", "-C", "test", "-f", key)...).CombinedOutput(); err != nil {
			t.Fatalf("ssh-keygen: %v %s", err, out)
		}
		pub, _ := os.ReadFile(key + ".pub")
		hc, err := c.SignSSH(a, SSHSignInput{TenantID: SystemTenantID, CAID: hostCA.ID, PublicKey: string(pub), Principals: []string{"web.example.internal", "web"}})
		if err != nil {
			t.Fatal(err)
		}
		uc, err := c.SignSSH(a, SSHSignInput{TenantID: SystemTenantID, CAID: userCA.ID, PublicKey: string(pub), Principals: []string{"alice"},
			SourceAddress: "10.0.0.0/8", ForceCommand: "/usr/bin/true", Extensions: []string{"permit-pty"}})
		if err != nil {
			t.Fatal(err)
		}
		for name, cert := range map[string]SSHCert{"host": hc, "user": uc} {
			f := key + "-" + name + "-cert.pub"
			os.WriteFile(f, []byte(cert.Certificate+"\n"), 0o644)
			out, err := exec.Command("ssh-keygen", "-L", "-f", f).CombinedOutput()
			if err != nil {
				t.Fatalf("%s %s: ssh-keygen -L failed: %v\n%s", kt[1], name, err, out)
			}
			o := string(out)
			want := []string{name + " certificate", "Principals:"}
			if name == "host" {
				want = append(want, "web.example.internal", "web")
			} else {
				want = append(want, "alice", "source-address 10.0.0.0/8", "force-command /usr/bin/true", "permit-pty")
			}
			for _, w := range want {
				if !strings.Contains(o, w) {
					t.Errorf("%s %s: %q missing in\n%s", kt[1], name, w, o)
				}
			}
		}
	}
}
