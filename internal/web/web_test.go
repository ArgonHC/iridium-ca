package web

import (
	"archive/zip"
	"bytes"
	"crypto/x509"
	"crypto/x509/pkix"
	"io"
	"log/slog"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/ArgonHC/iridium-ca/internal/acme"
	"github.com/ArgonHC/iridium-ca/internal/auth"
	"github.com/ArgonHC/iridium-ca/internal/config"
	"github.com/ArgonHC/iridium-ca/internal/core"
	"github.com/ArgonHC/iridium-ca/internal/keystore"
	"github.com/ArgonHC/iridium-ca/internal/notify"
	"github.com/ArgonHC/iridium-ca/internal/pki"
	"github.com/ArgonHC/iridium-ca/internal/store"
)

var csrfRe = regexp.MustCompile(`name="csrf" value="([^"]+)"`)

type client struct {
	t    *testing.T
	base string
	hc   *http.Client
	csrf string
}

func (c *client) get(path string) (int, string) {
	c.t.Helper()
	resp, err := c.hc.Get(c.base + path)
	if err != nil {
		c.t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	if m := csrfRe.FindSubmatch(b); m != nil {
		c.csrf = string(m[1])
	}
	return resp.StatusCode, string(b)
}

func (c *client) post(path string, v url.Values) (*http.Response, string) {
	c.t.Helper()
	v.Set("csrf", c.csrf)
	req, _ := http.NewRequest("POST", c.base+path, strings.NewReader(v.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Origin", c.base)
	resp, err := c.hc.Do(req)
	if err != nil {
		c.t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	if m := csrfRe.FindSubmatch(b); m != nil {
		c.csrf = string(m[1])
	}
	return resp, string(b)
}

func TestAdminUI(t *testing.T) {
	db, _ := store.Open(t.TempDir())
	defer db.Close()
	cfg := config.Defaults()
	cfg.PKIHost = "pki.home.arpa"
	cfg.Finalize()
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	c, _ := core.New(db, cfg, keystore.RandomKey(), log)
	c.Migrate()
	if _, err := c.Setup(core.SetupParams{AdminUsername: "admin", AdminPassword: "Correct-Horse-42!", Passphrase: "unseal passphrase 123",
		RootPassphrase: "root passphrase 4567", Topology: core.TopologyTwoTier}); err != nil {
		t.Fatal(err)
	}
	srv, err := New(c, cfg, log)
	if err != nil {
		t.Fatal(err)
	}
	srv.ACME = &acme.Service{Core: c, Base: "https://pki.home.arpa:9443"}
	srv.Notify = notify.New(c, log)
	ts := httptest.NewTLSServer(srv.Handler())
	defer ts.Close()
	repo := httptest.NewServer(RepoHandler(c))
	defer repo.Close()
	jar, _ := cookiejar.New(nil)
	hc := ts.Client()
	hc.Jar = jar
	cl := &client{t: t, base: ts.URL, hc: hc}

	// CSRF: a POST without token must fail
	if resp, _ := cl.post("/login", url.Values{"username": {"admin"}}); resp.StatusCode != http.StatusForbidden {
		t.Fatalf("POST without session/CSRF accepted: %d", resp.StatusCode)
	}
	cl.get("/login")
	resp, body := cl.post("/login", url.Values{"username": {"admin"}, "password": {"Correct-Horse-42!"}})
	if !strings.Contains(resp.Request.URL.Path, "/account/totp") {
		t.Fatalf("expected TOTP enrolment, got %s", resp.Request.URL.Path)
	}
	m := regexp.MustCompile(`id="totp-secret">([A-Z2-7 ]+)<`).FindStringSubmatch(body)
	if m == nil {
		t.Fatal("secret not shown")
	}
	code, _ := auth.TOTPCode(m[1], time.Now().Unix()/30)
	resp, body = cl.post("/account/totp", url.Values{"code": {code}})
	if !strings.Contains(body, "recovery codes") {
		t.Fatalf("no recovery codes page: %d %s", resp.StatusCode, body[:min(300, len(body))])
	}

	var interID string
	for _, ca := range c.CAsOf(core.SystemTenantID) {
		if ca.Kind == core.KindIntermediate {
			interID = ca.ID
		}
	}
	pages := []string{"/", "/certs", "/certs?status=expiring&sort=cn", "/issue", "/issue?mode=keygen", "/cas", "/cas/" + interID, "/profiles",
		"/profiles?from=builtin:tls-server", "/tenants", "/tenant/settings", "/users", "/audit", "/settings", "/unseal", "/account", "/account/password", "/acme", "/notifications"}
	for _, p := range pages {
		st, b := cl.get(p)
		if st != 200 || !strings.Contains(b, "</html>") {
			t.Fatalf("GET %s: status %d, body tail %q", p, st, b[max(0, len(b)-300):])
		}
	}

	// issue from CSR
	key, _ := pki.GenerateKey(pki.KeyECP256)
	csr, _ := x509.CreateCertificateRequest(nil, &x509.CertificateRequest{Subject: pkix.Name{CommonName: "nas.home.arpa"}, DNSNames: []string{"nas.home.arpa"}}, key)
	cl.get("/issue")
	resp, body = cl.post("/issue", url.Values{"mode": {"csr"}, "ca": {interID}, "profile": {"builtin:tls-server"}, "csr": {string(pki.PEMCSR(csr))}})
	if !strings.HasPrefix(resp.Request.URL.Path, "/certs/") || !strings.Contains(body, "nas.home.arpa") {
		t.Fatalf("CSR issuance failed: %s %s", resp.Request.URL.Path, body[:min(2000, len(body))])
	}
	certPath := resp.Request.URL.Path
	if st, b := cl.get(certPath + "/download?format=fullchain"); st != 200 || strings.Count(b, "BEGIN CERTIFICATE") != 2 {
		t.Fatalf("fullchain download: %d", st)
	}

	// server-side keygen as ZIP
	cl.get("/issue?mode=keygen")
	resp, body = cl.post("/issue", url.Values{"mode": {"keygen"}, "ca": {interID}, "profile": {"builtin:tls-server"}, "names": {"grafana.home.arpa\n10.0.0.9"},
		"keytype": {pki.KeyECP256}, "format": {"pem-zip"}})
	if resp.Header.Get("Content-Type") != "application/zip" {
		t.Fatalf("keygen did not return a zip: %s", resp.Header.Get("Content-Type"))
	}
	zr, err := zip.NewReader(bytes.NewReader([]byte(body)), int64(len(body)))
	if err != nil || len(zr.File) != 6 {
		t.Fatalf("bad zip: %v", err)
	}

	// revoke (sensitive form with reason) and fetch the CRL from the repository
	cl.get(certPath)
	cl.post(certPath+"/revoke", url.Values{"reason": {"1"}})
	ca, _ := c.CA(interID)
	r2, err := http.Get(repo.URL + "/crl/system/" + ca.Slug + ".crl")
	if err != nil || r2.StatusCode != 200 {
		t.Fatalf("repository CRL: %v %d", err, r2.StatusCode)
	}
	der, _ := io.ReadAll(r2.Body)
	rl, err := x509.ParseRevocationList(der)
	if err != nil || len(rl.RevokedCertificateEntries) != 1 {
		t.Fatalf("CRL should list one revoked cert: %v", err)
	}
	if st, b := cl.get("/certs?status=revoked"); st != 200 || !strings.Contains(b, "nas.home.arpa") {
		t.Fatal("revoked filter does not list the certificate")
	}

	// ACME directory + EAB credentials page
	cl.get("/acme")
	cl.post("/acme/provisioners", url.Values{"name": {"Servers"}, "slug": {"servers"}, "ca": {interID}, "profile": {"builtin:acme-default"}, "days": {"90"}, "eab": {"on"}})
	provs := srv.ACME.Provisioners(core.SystemTenantID)
	if len(provs) != 1 {
		t.Fatal("provisioner not created")
	}
	cl.get("/acme")
	if resp, b := cl.post("/acme/provisioners/"+provs[0].ID+"/eab", url.Values{"label": {"pve01"}}); resp.StatusCode != 200 || !strings.Contains(b, "kid-") || !strings.Contains(b, "pvenode acme account register") {
		t.Fatalf("EAB page: %d", resp.StatusCode)
	}
	if st, b := cl.get("/acme"); st != 200 || !strings.Contains(b, "pve01") {
		t.Fatal("ACME page does not list the EAB key")
	}
	cl.get("/notifications")
	cl.post("/notifications/channels", url.Values{"name": {"ops"}, "kind": {"email"}, "target": {"ops@home.arpa"}})
	if st, b := cl.get("/notifications"); st != 200 || !strings.Contains(b, "ops@home.arpa") {
		t.Fatal("channel not listed")
	}

	// tenant creation requires recent auth (we logged in < 5 min ago)
	cl.get("/tenants")
	resp, _ = cl.post("/tenants", url.Values{"name": {"Lab"}, "slug": {"lab"}, "root_mode": {"dedicated"}, "domains": {"lab.home.arpa"}})
	if resp.Request.URL.Path != "/cas" {
		t.Fatalf("tenant creation: ended at %s", resp.Request.URL.Path)
	}
	if st, _ := cl.get("/cas"); st != 200 {
		t.Fatal("CA page in new tenant failed")
	}
}
