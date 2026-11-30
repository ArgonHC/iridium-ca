package web

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ArgonHC/iridium-ca/internal/acme"
	"github.com/ArgonHC/iridium-ca/internal/auth"
	"github.com/ArgonHC/iridium-ca/internal/config"
	"github.com/ArgonHC/iridium-ca/internal/core"
	"github.com/ArgonHC/iridium-ca/internal/keystore"
	"github.com/ArgonHC/iridium-ca/internal/monitor"
	"github.com/ArgonHC/iridium-ca/internal/notify"
	"github.com/ArgonHC/iridium-ca/internal/pki"
	"github.com/ArgonHC/iridium-ca/internal/store"
)

// TestV02 covers the single-tier → two-tier migration, API tokens, the REST
// API, metrics, the German UI, endpoint monitoring, trust installers, bulk
// actions and the CSV export.
func TestV02(t *testing.T) {
	db, _ := store.Open(t.TempDir())
	defer db.Close()
	cfg := config.Defaults()
	cfg.PKIHost = "pki.home.arpa"
	cfg.BackupDir = t.TempDir()
	cfg.Finalize()
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	c, _ := core.New(db, cfg, keystore.RandomKey(), log)
	c.Migrate()
	if _, err := c.Setup(core.SetupParams{AdminUsername: "admin", AdminPassword: "Correct-Horse-42!", Passphrase: "unseal passphrase 123",
		Topology: core.TopologySingleTier, OrgName: "Orbitals"}); err != nil {
		t.Fatal(err)
	}
	srv, _ := New(c, cfg, log)
	srv.ACME = &acme.Service{Core: c, Base: "https://pki.home.arpa:9443"}
	srv.Notify = notify.New(c, log)
	srv.Monitor = monitor.New(c)
	ts := httptest.NewTLSServer(srv.Handler())
	defer ts.Close()
	repo := httptest.NewServer(RepoHandler(c))
	defer repo.Close()
	jar, _ := cookiejar.New(nil)
	hc := ts.Client()
	hc.Jar = jar
	hc.CheckRedirect = func(*http.Request, []*http.Request) error { return nil }
	cl := &client{t: t, base: ts.URL, hc: hc}

	// login + TOTP enrolment
	cl.get("/login")
	resp, body := cl.post("/login", url.Values{"username": {"admin"}, "password": {"Correct-Horse-42!"}})
	if !strings.Contains(resp.Request.URL.Path, "/account/totp") {
		t.Fatalf("expected TOTP enrolment, got %s", resp.Request.URL)
	}
	if !strings.Contains(body, "<svg") {
		t.Fatal("TOTP page has no QR code")
	}
	u, _ := c.UserByName("admin")
	srv.mu.Lock()
	secret := srv.pending[u.ID].secret
	srv.mu.Unlock()
	code, _ := auth.TOTPCode(secret, time.Now().Unix()/30)
	cl.post("/account/totp", url.Values{"code": {code}})

	// single-tier warning and migration
	if _, b := cl.get("/cas"); !strings.Contains(b, "/cas/migrate") {
		t.Fatal("no migration hint for a single-tier CA")
	}
	admin := core.Actor{Type: "cli", Name: "test", Role: core.RoleSuperAdmin}
	oldRoot := c.IssuingCAs(core.SystemTenantID)[0]
	prov, err := srv.ACME.CreateProvisioner(admin, acme.ProvisionerInput{TenantID: core.SystemTenantID, Name: "Servers", Slug: "servers",
		CAID: oldRoot.ID, ProfileID: "builtin:acme-default", RequireEAB: true, ValidityDays: 90})
	if err != nil {
		t.Fatal(err)
	}
	cl.post("/reauth", url.Values{"password": {"Correct-Horse-42!"}, "next": {"/cas/migrate"}})
	cl.get("/cas/migrate")
	resp, _ = cl.post("/cas/migrate", url.Values{"org": {"Orbitals"}, "rootkey": {"ecdsa-p384"}, "issuingkey": {"ecdsa-p256"},
		"rootpass": {"root passphrase 4567"}, "rootpass2": {"root passphrase 4567"}, "move_acme": {"on"}})
	cas := c.IssuingCAs(core.SystemTenantID)
	if len(cas) != 1 || cas[0].Kind != core.KindIntermediate {
		t.Fatalf("after migration the only issuing CA should be the new intermediate, got %+v (%s)", cas, resp.Request.URL)
	}
	if p, _ := srv.ACME.Provisioner(prov.ID); p.CAID != cas[0].ID {
		t.Fatal("ACME directory was not moved to the new issuing CA")
	}

	// trust installers, landing page, mobileconfig
	newRoot, _ := c.RootOf(cas[0].ID)
	if st, b := cl.get("/cas/" + newRoot.ID + "/trust/fedora"); st != 200 || !strings.Contains(b, "update-ca-trust") || !strings.Contains(b, "EXPECTED=") {
		t.Fatalf("fedora installer: %d", st)
	}
	if _, b := cl.get("/cas/" + newRoot.ID); !strings.Contains(b, "<svg") {
		t.Fatal("CA page has no QR code")
	}
	r2, _ := http.Get(repo.URL + "/ca/system/" + newRoot.Slug + ".mobileconfig")
	mc, _ := io.ReadAll(r2.Body)
	r2.Body.Close()
	if r2.StatusCode != 200 || !strings.Contains(string(mc), "com.apple.security.root") {
		t.Fatalf("mobileconfig: %d", r2.StatusCode)
	}
	r3, _ := http.Get(repo.URL + "/trust/system/" + newRoot.Slug)
	lp, _ := io.ReadAll(r3.Body)
	r3.Body.Close()
	if !strings.Contains(string(lp), ".mobileconfig") {
		t.Fatal("landing page missing")
	}

	// API token + REST API
	tok, _, err := c.CreateAPIToken(core.Actor{Type: "cli"}, u.ID, "ci", 0)
	if err != nil {
		t.Fatal(err)
	}
	api := func(method, path, body string) (int, map[string]any, string) {
		req, _ := http.NewRequest(method, ts.URL+path, strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+tok)
		res, err := ts.Client().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		raw, _ := io.ReadAll(res.Body)
		var m map[string]any
		json.Unmarshal(raw, &m)
		return res.StatusCode, m, string(raw)
	}
	if st, _, _ := api("GET", "/api/v1/health", ""); st != 200 {
		t.Fatalf("health %d", st)
	}
	req, _ := http.NewRequest("GET", ts.URL+"/api/v1/certs", nil)
	if res, _ := ts.Client().Do(req); res.StatusCode != 401 {
		t.Fatal("API without token not rejected")
	}
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	csrDER, _ := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{DNSNames: []string{"nas.home.arpa"}}, key)
	csrJSON, _ := json.Marshal(map[string]any{"csr": string(pki.PEMCSR(csrDER)), "names": []string{"nas.home.arpa"}})
	st, issued, raw := api("POST", "/api/v1/certs", string(csrJSON))
	if st != 201 || !strings.Contains(raw, "BEGIN CERTIFICATE") {
		t.Fatalf("API issue: %d %s", st, raw)
	}
	certID := issued["id"].(string)
	if st, m, _ := api("GET", "/api/v1/certs?q=nas", ""); st != 200 || m["total"].(float64) != 1 {
		t.Fatalf("API list: %d %v", st, m)
	}
	if st, _, raw := api("POST", "/api/v1/acme/directories/servers/eab", `{"label":"api"}`); st != 201 || !strings.Contains(raw, "eab_hmac_key") {
		t.Fatalf("API EAB: %d %s", st, raw)
	}
	req, _ = http.NewRequest("GET", ts.URL+"/metrics", nil)
	req.Header.Set("Authorization", "Bearer "+tok)
	mres, _ := ts.Client().Do(req)
	metrics, _ := io.ReadAll(mres.Body)
	mres.Body.Close()
	if !strings.Contains(string(metrics), "iridium_certificate_expiry_seconds{") || !strings.Contains(string(metrics), "iridium_sealed 0") {
		t.Fatalf("metrics:\n%s", metrics)
	}

	// endpoint monitoring: a server presenting the issued certificate
	leafPEM, _ := c.CertPEMChain(core.Actor{Type: "cli"}, certID)
	keyPEM, _ := pki.PEMPrivateKey(key)
	pair, err := tls.X509KeyPair(leafPEM, keyPEM)
	if err != nil {
		t.Fatal(err)
	}
	nas := httptest.NewUnstartedServer(http.NotFoundHandler())
	nas.TLS = &tls.Config{Certificates: []tls.Certificate{pair}}
	nas.StartTLS()
	defer nas.Close()
	nasURL, _ := url.Parse(nas.URL)
	host, port := nasURL.Hostname(), nasURL.Port()
	cl.get("/endpoints")
	cl.post("/endpoints", url.Values{"host": {host + ":" + port}, "sni": {"nas.home.arpa"}, "label": {"NAS"}})
	eps := srv.Monitor.List(core.SystemTenantID)
	if len(eps) != 1 || eps[0].Status != monitor.StatusOK {
		t.Fatalf("endpoint after add: %+v", eps)
	}
	// renew in Iridium without deploying -> outdated
	if _, err := c.Renew(core.Actor{Type: "cli"}, certID, "", false); err != nil {
		t.Fatal(err)
	}
	if e := srv.Monitor.Check(eps[0]); e.Status != monitor.StatusOutdated {
		t.Fatalf("expected outdated, got %s (%s)", e.Status, e.Detail)
	}
	if _, b := cl.get("/endpoints"); !strings.Contains(b, "outdated") {
		t.Fatal("endpoints page does not show the outdated status")
	}

	// CSV export and bulk revoke
	if st, b := cl.get("/certs/export.csv"); st != 200 || !strings.Contains(b, "nas.home.arpa") {
		t.Fatalf("csv export: %d", st)
	}
	cl.get("/certs")
	cl.post("/certs/bulk", url.Values{"action": {"revoke"}, "reason": {"4"}, "ids": {certID}})
	if x, _ := c.Cert(core.Actor{Type: "cli"}, certID); x.Status != core.CertRevoked {
		t.Fatal("bulk revoke did not revoke")
	}

	// German UI
	req, _ = http.NewRequest("GET", ts.URL+"/", nil)
	req.Header.Set("Accept-Language", "de-DE,de;q=0.9,en;q=0.8")
	gres, _ := hc.Do(req)
	gb, _ := io.ReadAll(gres.Body)
	gres.Body.Close()
	if !strings.Contains(string(gb), "Zertifikate") || !strings.Contains(string(gb), `lang="de"`) {
		t.Fatal("German UI not rendered for Accept-Language: de")
	}
	cl.post("/account/language", url.Values{"lang": {"en"}})
	gres, _ = hc.Do(req)
	gb, _ = io.ReadAll(gres.Body)
	gres.Body.Close()
	if strings.Contains(string(gb), "Zertifikate ausstellen") || !strings.Contains(string(gb), "Certificates") {
		t.Fatal("explicit language choice not honoured")
	}

	// pages render
	if dir := os.Getenv("IRIDIUM_DUMP_DE"); dir != "" {
		cl.post("/account/language", url.Values{"lang": {"de"}})
		for _, p := range []string{"/", "/settings", "/account", "/acme", "/notifications", "/endpoints", "/certs", "/cas", "/issue", "/profiles", "/users", "/audit", "/tenants", "/cas/" + newRoot.ID} {
			_, b := cl.get(p)
			os.WriteFile(filepath.Join(dir, strings.ReplaceAll(strings.Trim(p, "/"), "/", "_")+".html"), []byte(b), 0o644)
		}
		cl.post("/account/language", url.Values{"lang": {"en"}})
	}
	for _, p := range []string{"/", "/settings", "/account", "/acme", "/notifications", "/endpoints", "/certs", "/cas"} {
		if st, b := cl.get(p); st != 200 || strings.Contains(b, "template error") {
			t.Fatalf("%s: %d", p, st)
		}
	}
}
