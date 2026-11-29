package config

import (
	"os"
	"path/filepath"
	"testing"
)

func TestLoad(t *testing.T) {
	p := filepath.Join(t.TempDir(), "iridium.toml")
	os.WriteFile(p, []byte(`
# comment
[server]
data_dir = "/tmp/x"   # trailing comment
pki_host = 'pki.home.arpa'
acme_listen = ":443"
repo_listen = ":8080"

[acme]
dns_resolvers = ["10.0.0.53:53", "10.0.0.54:53"]
allow_loopback = true
http01_port = 5002
`), 0o600)
	c, err := Load(p)
	if err != nil {
		t.Fatal(err)
	}
	if c.DataDir != "/tmp/x" || c.PKIHost != "pki.home.arpa" || len(c.ACMEDNSResolvers) != 2 || !c.ACMEAllowLoopback || c.ACMEHTTP01Port != 5002 {
		t.Fatalf("unexpected config: %+v", c)
	}
	if c.ACMEBaseURL != "https://pki.home.arpa" || c.RepoBaseURL != "http://pki.home.arpa:8080" || c.AdminBaseURL != "https://pki.home.arpa:8443" {
		t.Fatalf("derived URLs wrong: %s %s %s", c.ACMEBaseURL, c.RepoBaseURL, c.AdminBaseURL)
	}
}

func TestUnknownKeyRejected(t *testing.T) {
	p := filepath.Join(t.TempDir(), "c.toml")
	os.WriteFile(p, []byte("[server]\ntypo = 1\n"), 0o600)
	if _, err := Load(p); err == nil {
		t.Fatal("unknown key accepted")
	}
}
