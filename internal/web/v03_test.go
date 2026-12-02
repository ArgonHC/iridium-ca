package web

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/ArgonHC/iridium-ca/internal/auth"
	"github.com/ArgonHC/iridium-ca/internal/config"
	"github.com/ArgonHC/iridium-ca/internal/core"
	"github.com/ArgonHC/iridium-ca/internal/hostcheck"
	"github.com/ArgonHC/iridium-ca/internal/keystore"
	"github.com/ArgonHC/iridium-ca/internal/sshca"
	"github.com/ArgonHC/iridium-ca/internal/store"
	"github.com/ArgonHC/iridium-ca/internal/update"
)

// TestV03 covers SSH certificates (UI, API, repository), subject fields,
// enterprise profiles, the update banner and the host security page.
func TestV03(t *testing.T) {
	db, _ := store.Open(t.TempDir())
	defer db.Close()
	cfg := config.Defaults()
	cfg.PKIHost = "pki.corp.example"
	cfg.DataDir = t.TempDir()
	cfg.BackupDir = t.TempDir()
	cfg.Finalize()
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	c, _ := core.New(db, cfg, keystore.RandomKey(), log)
	c.Migrate()
	if _, err := c.Setup(core.SetupParams{AdminUsername: "admin", AdminPassword: "Correct-Horse-42!", Passphrase: "unseal passphrase 123",
		RootPassphrase: "root passphrase 12345", Topology: core.TopologyTwoTier, OrgName: "Example Corp", AllowedDomains: []string{"corp.example"}}); err != nil {
		t.Fatal(err)
	}
	srv, _ := New(c, cfg, log)
	// fake GitHub
	gh := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`{"tag_name":"v9.9.9","html_url":"https://github.com/ArgonHC/iridium-ca/releases/tag/v9.9.9","published_at":"2026-12-01T10:00:00Z"}`))
	}))
	defer gh.Close()
	srv.Updates = update.New("ArgonHC/iridium-ca", "v0.3.0", true)
	srv.Updates.API = gh.URL
	ts := httptest.NewTLSServer(srv.Handler())
	defer ts.Close()
	repo := httptest.NewServer(RepoHandler(c))
	defer repo.Close()
	jar, _ := cookiejar.New(nil)
	hc := ts.Client()
	hc.Jar = jar
	cl := &client{t: t, base: ts.URL, hc: hc}
	cl.get("/login")
	cl.post("/login", url.Values{"username": {"admin"}, "password": {"Correct-Horse-42!"}})
	u, _ := c.UserByName("admin")
	srv.mu.Lock()
	secret := srv.pending[u.ID].secret
	srv.mu.Unlock()
	code, _ := auth.TOTPCode(secret, time.Now().Unix()/30)
	cl.post("/account/totp", url.Values{"code": {code}})

	// update banner
	if _, body := cl.get("/"); strings.Contains(body, "Update available!") {
		t.Fatal("banner before the first check")
	}
	cl.get("/settings")
	cl.post("/settings/update-check", url.Values{})
	_, body := cl.get("/settings")
	if !strings.Contains(body, "Update available!</span> v9.9.9") || !strings.Contains(body, "update.sh --version v9.9.9") {
		t.Fatal("update banner or command missing")
	}

	// host security page
	if _, body := cl.get("/host"); !strings.Contains(body, "No host check report yet") {
		t.Fatal("host page without report")
	}
	rep := hostcheck.Report{Generated: time.Now(), Host: "pki", OS: hostcheck.OS{Name: "Debian GNU/Linux 13"}, Root: true, Checks: []hostcheck.Check{
		{ID: "ssh.root", Category: "SSH", Title: "Root login over SSH", Status: hostcheck.Fail, Detail: "root may log in with a password.", Fix: "PermitRootLogin no"},
		{ID: "ssh.password", Category: "SSH", Title: "Password logins over SSH", Status: hostcheck.Warn, Detail: "x"},
		{ID: "system.os", Category: "System", Title: "Operating system", Status: hostcheck.Pass, Detail: "Debian"},
	}}
	if _, err := hostcheck.Write(rep, cfg.DataDir); err != nil {
		t.Fatal(err)
	}
	_, body = cl.get("/host")
	if !strings.Contains(body, "Action required") || !strings.Contains(body, "PermitRootLogin no") {
		t.Fatal("host report not rendered")
	}
	if _, body := cl.get("/"); !strings.Contains(body, "host security check found 1 problem") || !strings.Contains(body, `Host security <span class="badge warn">2</span>`) {
		t.Fatal("dashboard/nav host warning missing")
	}

	// enterprise profile + subject fields via the UI
	cl.get("/tenant/settings")
	cl.post("/tenant/settings", url.Values{"name": {"System"}, "domains": {"corp.example"}, "subj_o": {"Example Corp"}, "subj_c": {"de"}, "subj_l": {"Munich"}})
	tn, _ := c.Tenant(core.SystemTenantID)
	if tn.DefaultSubject.Country != "DE" || tn.DefaultSubject.Locality != "Munich" {
		t.Fatalf("default subject not saved: %+v", tn.DefaultSubject)
	}
	_, body = cl.get("/issue")
	if !strings.Contains(body, `value="Munich"`) || !strings.Contains(body, "windows-computer") {
		t.Fatal("issue form misses subject defaults or the windows-computer profile")
	}
	resp, body := cl.post("/issue", url.Values{"mode": {"keygen"}, "ca": {c.IssuingCAs(core.SystemTenantID)[0].ID}, "profile": {"user"}, "cn": {"Jane Doe"},
		"names": {"email:jane@corp.example\nupn:jane@corp.example"}, "keytype": {"rsa-3072"}, "days": {"365"}, "org": {"Example Corp"}, "ou": {"Finance"},
		"country": {"DE"}, "locality": {"Munich"}, "province": {"Bavaria"}, "format": {"p12"}, "p12password": {"export-pass-123"}})
	if resp.StatusCode != 200 || strings.Contains(body, `class="flash bad"`) || resp.Header.Get("Content-Type") == "text/html; charset=utf-8" {
		t.Fatalf("user certificate: %d %s", resp.StatusCode, firstMatch(body, `class="flash bad"[^<]*<`))
	}
	var leaf *x509.Certificate
	certs, _, _ := c.Certs(core.Actor{Type: "cli", Role: core.RoleSuperAdmin}, core.CertFilter{TenantID: core.SystemTenantID, Query: "Jane"})
	for _, cert := range certs {
		if cert.CommonName == "Jane Doe" {
			leaf, _, _ = c.CertX509(core.Actor{Type: "cli", Role: core.RoleSuperAdmin}, cert.ID)
		}
	}
	if leaf == nil || len(leaf.Subject.OrganizationalUnit) != 1 || leaf.Subject.OrganizationalUnit[0] != "Finance" || leaf.Subject.Province[0] != "Bavaria" {
		t.Fatalf("subject: %+v", leaf)
	}

	// SSH: CA creation and signing in the UI
	cl.get("/ssh")
	cl.post("/ssh/cas", url.Values{"kind": {"host"}, "name": {"Hosts"}})
	cl.post("/ssh/cas", url.Values{"kind": {"user"}, "name": {"Users"}})
	cas := c.SSHCAs(core.SystemTenantID)
	if len(cas) != 2 {
		t.Fatalf("SSH CAs: %d", len(cas))
	}
	var hostCA core.SSHCA
	for _, ca := range cas {
		if ca.Kind == "host" {
			hostCA = ca
		}
	}
	pub, _, _ := ed25519.GenerateKey(rand.Reader)
	k, _ := sshca.MarshalPublicKey(pub, "root@web")
	_, body = cl.post("/ssh/sign", url.Values{"ca": {hostCA.ID}, "public_key": {k.Line()}, "principals": {"web.corp.example, web"}})
	if !strings.Contains(body, "ssh-ed25519-cert-v01@openssh.com") {
		t.Fatalf("host certificate not shown: %s", firstMatch(body, `class="flash bad"[^<]*<`))
	}
	if !strings.Contains(body, "/etc/ssh/ssh_host_ed25519_key-cert.pub") || !strings.Contains(body, "HostCertificate") {
		t.Fatal("host certificate page misses the install commands")
	}
	if _, page := cl.get("/ssh"); !strings.Contains(page, "TrustedUserCAKeys") || !strings.Contains(page, "@cert-authority *.corp.example,corp.example ssh-ed25519 ") {
		t.Fatal("guide misses the server block or the known_hosts line with inline CA keys")
	}
	_, body = cl.post("/ssh/sign", url.Values{"ca": {hostCA.ID}, "public_key": {k.Line()}, "principals": {"evil.example.org"}})
	if !strings.Contains(body, "flash bad") {
		t.Fatal("host principal outside the tenant domains accepted")
	}

	// SSH via API
	tok, _, _ := c.CreateAPIToken(core.Actor{Type: "cli"}, u.ID, "ci", 0)
	req, _ := http.NewRequest("POST", ts.URL+"/api/v1/ssh/sign", strings.NewReader(`{"ca":"user","public_key":"`+k.Line()+`","principals":["alice"],"hours":8}`))
	req.Header.Set("Authorization", "Bearer "+tok)
	res, err := ts.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	var sc core.SSHCert
	json.NewDecoder(res.Body).Decode(&sc)
	res.Body.Close()
	if res.StatusCode != 201 || sc.Kind != "user" || sc.ValidBefore.Sub(sc.ValidAfter) > 9*time.Hour {
		t.Fatalf("API sign: %d %+v", res.StatusCode, sc)
	}
	if _, page := cl.get("/ssh/certs/" + sc.ID); !strings.Contains(page, "~/.ssh/id_ed25519-cert.pub") || !strings.Contains(page, "Set-Content") {
		t.Fatal("user certificate page misses the save commands")
	}
	req, _ = http.NewRequest("POST", ts.URL+"/api/v1/ssh/sign", strings.NewReader(`{"ca":"user","public_key":"`+k.Line()+`","principals":["alice"],"key_id":"evil
ssh-ed25519 AAAA"}`))
	req.Header.Set("Authorization", "Bearer "+tok)
	if res, err := ts.Client().Do(req); err != nil || res.StatusCode == 201 {
		t.Fatal("key ID with a line break accepted")
	}
	req, _ = http.NewRequest("POST", ts.URL+"/api/v1/ssh/certs/"+sc.ID+"/revoke", nil)
	req.Header.Set("Authorization", "Bearer "+tok)
	if res, err := ts.Client().Do(req); err != nil || res.StatusCode != 200 {
		t.Fatal("API revoke", err)
	}

	// repository endpoints
	get := func(p string) string {
		r, err := http.Get(repo.URL + p)
		if err != nil || r.StatusCode != 200 {
			t.Fatalf("GET %s: %v %v", p, err, r)
		}
		b, _ := io.ReadAll(r.Body)
		r.Body.Close()
		return string(b)
	}
	if kh := get("/ssh/system/known_hosts"); !strings.HasPrefix(kh, "@cert-authority *.corp.example,corp.example ssh-ed25519 ") {
		t.Fatalf("known_hosts: %q", kh)
	}
	if !strings.HasPrefix(get("/ssh/system/user-ca.pub"), "ssh-ed25519 ") {
		t.Fatal("user-ca.pub")
	}
	if rk := get("/ssh/system/revoked_keys"); !strings.Contains(rk, strings.Fields(k.Line())[1]) {
		t.Fatalf("revoked_keys: %q", rk)
	}

	// German UI for the new pages
	for path, want := range map[string]string{"/ssh": "Schritt-für-Schritt-Anleitung", "/host": "Handlungsbedarf", "/settings": "Jetzt prüfen", "/": "Update verfügbar!"} {
		req, _ := http.NewRequest("GET", ts.URL+path, nil)
		req.Header.Set("Accept-Language", "de-DE,de;q=0.9")
		res, err := hc.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		b, _ := io.ReadAll(res.Body)
		res.Body.Close()
		if !strings.Contains(string(b), want) {
			t.Errorf("German %s: %q missing", path, want)
		}
	}

	// metrics include update and host check
	req, _ = http.NewRequest("GET", ts.URL+"/metrics", nil)
	req.Header.Set("Authorization", "Bearer "+tok)
	res, _ = ts.Client().Do(req)
	m, _ := io.ReadAll(res.Body)
	res.Body.Close()
	if !strings.Contains(string(m), `iridium_update_available{latest="v9.9.9"} 1`) || !strings.Contains(string(m), `iridium_host_check_findings{status="fail"} 1`) {
		t.Fatalf("metrics:\n%s", m)
	}
}

func firstMatch(s, pat string) string {
	i := strings.Index(s, strings.Split(pat, "[")[0])
	if i < 0 {
		return ""
	}
	end := i + 300
	if end > len(s) {
		end = len(s)
	}
	return s[i:end]
}

func TestIsLocalPath(t *testing.T) {
	for p, want := range map[string]bool{"/": true, "/certs?x=1": true, "/ssh": true, "": false, "//evil.example": false, "/\\evil.example": false,
		"https://evil.example": false, "/a\\b": false, "/a\nb": false, "evil": false} {
		if got := isLocalPath(p); got != want {
			t.Errorf("isLocalPath(%q) = %v", p, got)
		}
	}
}
