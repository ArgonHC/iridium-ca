package acme

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ArgonHC/iridium-ca/internal/config"
	"github.com/ArgonHC/iridium-ca/internal/core"
	"github.com/ArgonHC/iridium-ca/internal/keystore"
	"github.com/ArgonHC/iridium-ca/internal/store"
)

// testClient is a tiny ACME client used to exercise the server.
type testClient struct {
	t     *testing.T
	hc    *http.Client
	dir   map[string]any
	key   *ecdsa.PrivateKey
	kid   string
	nonce string
}

func (c *testClient) jwk() map[string]string {
	return map[string]string{"kty": "EC", "crv": "P-256",
		"x": b64.EncodeToString(padBytes(c.key.X.Bytes(), 32)), "y": b64.EncodeToString(padBytes(c.key.Y.Bytes(), 32))}
}

func (c *testClient) sign(url string, payload any, withJWK bool) []byte {
	if c.nonce == "" {
		resp, _ := c.hc.Head(c.dir["newNonce"].(string))
		c.nonce = resp.Header.Get("Replay-Nonce")
	}
	h := map[string]any{"alg": "ES256", "nonce": c.nonce, "url": url}
	if withJWK {
		h["jwk"] = c.jwk()
	} else {
		h["kid"] = c.kid
	}
	hb, _ := json.Marshal(h)
	var pb []byte
	if payload != nil {
		if raw, ok := payload.([]byte); ok {
			pb = raw
		} else {
			pb, _ = json.Marshal(payload)
		}
	}
	prot, pl := b64.EncodeToString(hb), b64.EncodeToString(pb)
	d := sha256.Sum256([]byte(prot + "." + pl))
	r, s, _ := ecdsa.Sign(rand.Reader, c.key, d[:])
	sig := append(padBytes(r.Bytes(), 32), padBytes(s.Bytes(), 32)...)
	out, _ := json.Marshal(map[string]string{"protected": prot, "payload": pl, "signature": b64.EncodeToString(sig)})
	return out
}

func (c *testClient) post(url string, payload any, withJWK bool) (*http.Response, []byte) {
	c.t.Helper()
	req, _ := http.NewRequest("POST", url, bytes.NewReader(c.sign(url, payload, withJWK)))
	req.Header.Set("Content-Type", "application/jose+json")
	resp, err := c.hc.Do(req)
	if err != nil {
		c.t.Fatal(err)
	}
	defer resp.Body.Close()
	c.nonce = resp.Header.Get("Replay-Nonce")
	b, _ := io.ReadAll(resp.Body)
	return resp, b
}

func TestACMEFlowWithEAB(t *testing.T) {
	db, _ := store.Open(t.TempDir())
	defer db.Close()
	cfg := config.Defaults()
	cfg.PKIHost = "pki.home.arpa"
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	ts := httptest.NewUnstartedServer(nil)
	ts.StartTLS()
	defer ts.Close()
	cfg.ACMEBaseURL = ts.URL
	cfg.Finalize()
	c, _ := core.New(db, cfg, keystore.RandomKey(), log)
	c.Migrate()
	if _, err := c.Setup(core.SetupParams{AdminUsername: "admin", AdminPassword: "Correct-Horse-42!", Passphrase: "unseal passphrase 123",
		RootPassphrase: "root passphrase 4567", Topology: core.TopologyTwoTier}); err != nil {
		t.Fatal(err)
	}
	var issuing core.CA
	for _, ca := range c.CAsOf(core.SystemTenantID) {
		if ca.Kind == core.KindIntermediate {
			issuing = ca
		}
	}
	// HTTP-01 responder on loopback
	var mu sync.Mutex
	tokens := map[string]string{}
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	go http.Serve(ln, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		tok := strings.TrimPrefix(r.URL.Path, "/.well-known/acme-challenge/")
		if v, ok := tokens[tok]; ok {
			fmt.Fprint(w, v)
			return
		}
		http.NotFound(w, r)
	}))
	port := ln.Addr().(*net.TCPAddr).Port

	svc := &Service{Core: c, Base: cfg.ACMEBaseURL}
	admin := core.Actor{Type: "cli", Name: "test"}
	prov, err := svc.CreateProvisioner(admin, ProvisionerInput{TenantID: core.SystemTenantID, Name: "Homelab", Slug: "homelab", CAID: issuing.ID,
		RequireEAB: true, AllowIP: true, ValidityDays: 30})
	if err != nil {
		t.Fatal(err)
	}
	kid, hmacKey, _ := svc.CreateEAB(admin, prov.ID, "pve01", 0)
	srv := NewServer(svc, NewValidator(port, nil, true), log)
	ts.Config.Handler = srv.Handler()

	cl := &testClient{t: t, hc: ts.Client()}
	cl.key, _ = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	resp, err := cl.hc.Get(svc.DirectoryURL(prov))
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("directory: %v", err)
	}
	json.NewDecoder(resp.Body).Decode(&cl.dir)
	resp.Body.Close()

	// without EAB: refused
	r1, b1 := cl.post(cl.dir["newAccount"].(string), map[string]any{"termsOfServiceAgreed": true}, true)
	if r1.StatusCode != 400 || !strings.Contains(string(b1), "externalAccountRequired") {
		t.Fatalf("account without EAB: %d %s", r1.StatusCode, b1)
	}
	// with EAB
	jwkJSON, _ := json.Marshal(cl.jwk())
	eh, _ := json.Marshal(map[string]string{"alg": "HS256", "kid": kid, "url": cl.dir["newAccount"].(string)})
	ep, epl := b64.EncodeToString(eh), b64.EncodeToString(jwkJSON)
	key, _ := b64.DecodeString(hmacKey)
	m := hmac.New(sha256.New, key)
	m.Write([]byte(ep + "." + epl))
	eab := map[string]string{"protected": ep, "payload": epl, "signature": b64.EncodeToString(m.Sum(nil))}
	r2, b2 := cl.post(cl.dir["newAccount"].(string), map[string]any{"termsOfServiceAgreed": true, "contact": []string{"mailto:ops@home.arpa"},
		"externalAccountBinding": eab}, true)
	if r2.StatusCode != 201 {
		t.Fatalf("newAccount: %d %s", r2.StatusCode, b2)
	}
	cl.kid = r2.Header.Get("Location")

	// replayed nonce must fail
	old := cl.nonce
	cl.post(cl.dir["newOrder"].(string), map[string]any{"identifiers": []Identifier{{"dns", "localhost"}}}, false)
	cl.nonce = old
	if r, b := cl.post(cl.dir["newOrder"].(string), map[string]any{"identifiers": []Identifier{{"dns", "localhost"}}}, false); r.StatusCode != 400 || !strings.Contains(string(b), "badNonce") {
		t.Fatalf("replayed nonce accepted: %d", r.StatusCode)
	}

	r3, b3 := cl.post(cl.dir["newOrder"].(string), map[string]any{"identifiers": []Identifier{{"dns", "localhost"}, {"ip", "127.0.0.1"}}}, false)
	if r3.StatusCode != 201 {
		t.Fatalf("newOrder: %d %s", r3.StatusCode, b3)
	}
	orderURL := r3.Header.Get("Location")
	var order struct {
		Status         string   `json:"status"`
		Authorizations []string `json:"authorizations"`
		Finalize       string   `json:"finalize"`
		Certificate    string   `json:"certificate"`
	}
	json.Unmarshal(b3, &order)
	tp, _ := thumbprint(cl.key.Public())
	for _, az := range order.Authorizations {
		_, ab := cl.post(az, []byte{}, false)
		var a struct {
			Challenges []struct{ Type, URL, Token string } `json:"challenges"`
		}
		json.Unmarshal(ab, &a)
		for _, ch := range a.Challenges {
			if ch.Type == "http-01" {
				mu.Lock()
				tokens[ch.Token] = ch.Token + "." + tp
				mu.Unlock()
				cl.post(ch.URL, map[string]any{}, false)
			}
		}
	}
	deadline := time.Now().Add(10 * time.Second)
	for order.Status != "ready" && time.Now().Before(deadline) {
		time.Sleep(100 * time.Millisecond)
		_, ob := cl.post(orderURL, []byte{}, false)
		json.Unmarshal(ob, &order)
		if order.Status == "invalid" {
			t.Fatalf("order invalid: %s", ob)
		}
	}
	if order.Status != "ready" {
		t.Fatal("order never became ready")
	}
	certKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	csr, _ := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: pkix.Name{CommonName: "localhost"},
		DNSNames: []string{"localhost"}, IPAddresses: []net.IP{net.ParseIP("127.0.0.1")}}, certKey)
	r4, b4 := cl.post(order.Finalize, map[string]string{"csr": b64.EncodeToString(csr)}, false)
	if r4.StatusCode != 200 {
		t.Fatalf("finalize: %d %s", r4.StatusCode, b4)
	}
	json.Unmarshal(b4, &order)
	r5, chain := cl.post(order.Certificate, []byte{}, false)
	if r5.StatusCode != 200 || r5.Header.Get("Content-Type") != "application/pem-certificate-chain" || bytes.Count(chain, []byte("BEGIN CERTIFICATE")) != 2 {
		t.Fatalf("cert download: %d %s", r5.StatusCode, chain)
	}
	blk, _ := pem.Decode(chain)
	leaf, _ := x509.ParseCertificate(blk.Bytes)
	if d := leaf.NotAfter.Sub(leaf.NotBefore); d > 31*24*time.Hour {
		t.Fatalf("validity %v exceeds the provisioner's 30 days", d)
	}
	// ACME Renewal Information: normal window in the future
	ariURL := cl.dir["renewalInfo"].(string) + "/" + ARICertID(leaf)
	ariResp, err := ts.Client().Get(ariURL)
	if err != nil || ariResp.StatusCode != 200 {
		t.Fatalf("renewalInfo: %v %v", err, ariResp)
	}
	var ari struct {
		SuggestedWindow struct{ Start, End time.Time } `json:"suggestedWindow"`
	}
	json.NewDecoder(ariResp.Body).Decode(&ari)
	ariResp.Body.Close()
	if !ari.SuggestedWindow.Start.After(time.Now()) || !ari.SuggestedWindow.End.After(ari.SuggestedWindow.Start) {
		t.Fatalf("unexpected ARI window %+v", ari.SuggestedWindow)
	}
	// revoke with the account key
	reason := 4
	r6, b6 := cl.post(cl.dir["revokeCert"].(string), map[string]any{"certificate": b64.EncodeToString(leaf.Raw), "reason": reason}, false)
	if r6.StatusCode != 200 {
		t.Fatalf("revoke: %d %s", r6.StatusCode, b6)
	}
	ariResp, _ = ts.Client().Get(ariURL)
	json.NewDecoder(ariResp.Body).Decode(&ari)
	ariResp.Body.Close()
	if !ari.SuggestedWindow.End.Before(time.Now()) {
		t.Fatalf("revoked certificate should get a window in the past: %+v", ari.SuggestedWindow)
	}
	if len(svc.Events(prov.ID)) == 0 {
		t.Fatal("no diagnostic events recorded (badNonce/EAB failures expected)")
	}
	// identifiers outside policy are rejected
	t2, _ := c.CreateTenant(admin, core.TenantInput{Slug: "lab", Name: "Lab", RootMode: "dedicated", AllowedDomains: []string{"lab.home.arpa"}})
	_ = t2
	if r, b := cl.post(cl.dir["newOrder"].(string), map[string]any{"identifiers": []Identifier{{"dns", "*.localhost.home.arpa"}}}, false); r.StatusCode != 400 {
		t.Fatalf("wildcard without dns-01 accepted: %d %s", r.StatusCode, b)
	}
	_ = strconv.Itoa
	_ = crypto.SHA256
}
