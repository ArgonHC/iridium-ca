package web

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/ArgonHC/iridium-ca/internal/config"
	"github.com/ArgonHC/iridium-ca/internal/core"
	"github.com/ArgonHC/iridium-ca/internal/pki"
)

// RepoHandler serves CA certificates and CRLs over plain HTTP. It sets no
// cookies and needs no authentication: everything it serves is public and
// signed.
func RepoHandler(c *core.Core) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) { fmt.Fprintln(w, "ok") })
	mux.HandleFunc("GET /crl/{tenant}/{file}", func(w http.ResponseWriter, r *http.Request) {
		ca, ok := repoCA(c, r.PathValue("tenant"), r.PathValue("file"), ".crl", ".crl.pem")
		if !ok {
			http.NotFound(w, r)
			return
		}
		crl, ok := c.LatestCRL(ca.ID)
		if !ok {
			http.NotFound(w, r)
			return
		}
		maxAge := int(time.Until(crl.NextUpdate).Seconds())
		maxAge = max(0, min(maxAge, 3600))
		w.Header().Set("Cache-Control", "public, max-age="+strconv.Itoa(maxAge))
		w.Header().Set("Last-Modified", crl.ThisUpdate.UTC().Format(http.TimeFormat))
		if strings.HasSuffix(r.PathValue("file"), ".pem") {
			w.Header().Set("Content-Type", "application/x-pem-file")
			w.Write(pki.PEMCRL(crl.DER))
			return
		}
		w.Header().Set("Content-Type", "application/pkix-crl")
		w.Write(crl.DER)
	})
	mux.HandleFunc("GET /ca/{tenant}/{file}", func(w http.ResponseWriter, r *http.Request) {
		file := r.PathValue("file")
		w.Header().Set("Cache-Control", "public, max-age=3600")
		if strings.HasSuffix(file, "-chain.pem") {
			ca, ok := repoCA(c, r.PathValue("tenant"), file, "-chain.pem")
			if !ok {
				http.NotFound(w, r)
				return
			}
			chain, err := c.Chain(ca.ID)
			if err != nil {
				http.NotFound(w, r)
				return
			}
			w.Header().Set("Content-Type", "application/x-pem-file")
			for _, x := range chain {
				w.Write(pki.PEMCert(x.Raw))
			}
			return
		}
		if strings.HasSuffix(file, ".mobileconfig") {
			ca, ok := repoCA(c, r.PathValue("tenant"), file, ".mobileconfig")
			if !ok || ca.Kind != core.KindRoot || len(ca.CertDER) == 0 {
				http.NotFound(w, r)
				return
			}
			body, ctype, name, _ := trustFile(buildTrust(c.Cfg.RepoBaseURL, c.Cfg.PKIHost, r.PathValue("tenant"), ca), "mobileconfig")
			w.Header().Set("Content-Type", ctype)
			w.Header().Set("Content-Disposition", `attachment; filename="`+name+`"`)
			w.Write(body)
			return
		}
		ca, ok := repoCA(c, r.PathValue("tenant"), file, ".crt", ".cer", ".pem")
		if !ok || len(ca.CertDER) == 0 {
			http.NotFound(w, r)
			return
		}
		if strings.HasSuffix(file, ".pem") {
			w.Header().Set("Content-Type", "application/x-pem-file")
			w.Write(pki.PEMCert(ca.CertDER))
			return
		}
		w.Header().Set("Content-Type", "application/pkix-cert")
		w.Write(ca.CertDER)
	})
	repoTrust(c, mux)
	repoSSH(c, mux)
	mux.HandleFunc("GET /{$}", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		fmt.Fprintln(w, "Iridium PKI repository\n\nCA certificates: /ca/<tenant>/<ca>.crt (DER), .pem, -chain.pem, .mobileconfig (roots)\nInstall page:    /trust/<tenant>/<root>\nCRLs:            /crl/<tenant>/<ca>.crl (DER), .crl.pem")
	})
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		mux.ServeHTTP(w, r)
	})
}

func repoCA(c *core.Core, tenantSlug, file string, suffixes ...string) (core.CA, bool) {
	slug := ""
	for _, s := range suffixes {
		if strings.HasSuffix(file, s) {
			slug = strings.TrimSuffix(file, s)
			break
		}
	}
	if slug == "" {
		return core.CA{}, false
	}
	t, err := c.TenantBySlug(tenantSlug)
	if err != nil {
		return core.CA{}, false
	}
	for _, ca := range c.CAsOf(t.ID) {
		if ca.Slug == slug {
			return ca, true
		}
	}
	return core.CA{}, false
}

// TLSManager provides the certificate for the admin and ACME listeners:
// operator-supplied files, a certificate from the system CA (renewed
// automatically) or, until a CA exists, a self-signed bootstrap certificate.
type TLSManager struct {
	c    *core.Core
	cfg  *config.Config
	log  *slog.Logger
	mu   sync.RWMutex
	cert *tls.Certificate
	file bool
}

// NewTLSManager loads or creates the service certificate.
func NewTLSManager(c *core.Core, cfg *config.Config, log *slog.Logger) (*TLSManager, error) {
	m := &TLSManager{c: c, cfg: cfg, log: log}
	if cfg.TLSCertFile != "" {
		cert, err := tls.LoadX509KeyPair(cfg.TLSCertFile, cfg.TLSKeyFile)
		if err != nil {
			return nil, fmt.Errorf("server.tls_cert_file: %w", err)
		}
		m.cert, m.file = &cert, true
		return m, nil
	}
	if certPEM, keyPEM, _, err := c.LoadServiceTLS(); err == nil {
		if cert, err := tls.X509KeyPair(certPEM, keyPEM); err == nil {
			m.cert = &cert
			return m, nil
		}
	}
	return m, m.bootstrap()
}

func (m *TLSManager) names() []string { return ServiceNames(m.cfg) }

// ServiceNames lists the DNS names the service certificate must cover.
func ServiceNames(cfg *config.Config) []string {
	names := []string{cfg.PKIHost}
	for _, n := range cfg.AltNames {
		if n = strings.TrimSpace(strings.ToLower(n)); n != "" && !contains(names, n) {
			names = append(names, n)
		}
	}
	for _, u := range []string{cfg.AdminBaseURL, cfg.ACMEBaseURL} {
		if pu, err := url.Parse(u); err == nil {
			h := pu.Hostname()
			if h != "" && !contains(names, h) {
				names = append(names, h)
			}
		}
	}
	return names
}

func contains(l []string, s string) bool {
	for _, x := range l {
		if x == s {
			return true
		}
	}
	return false
}

func (m *TLSManager) bootstrap() error {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return err
	}
	serial, _ := pki.RandomSerial()
	tmpl := &x509.Certificate{SerialNumber: serial, Subject: pkix.Name{CommonName: m.cfg.PKIHost, Organization: []string{"Iridium bootstrap (self-signed)"}},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().AddDate(0, 0, 90), KeyUsage: x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, DNSNames: m.names()}
	for _, n := range m.names() {
		if ip := net.ParseIP(n); ip != nil {
			tmpl.IPAddresses = append(tmpl.IPAddresses, ip)
		}
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, key.Public(), key)
	if err != nil {
		return err
	}
	kd, _ := x509.MarshalPKCS8PrivateKey(key)
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	if err := m.c.SaveServiceTLS(certPEM, kd, false); err != nil {
		return err
	}
	cert, err := tls.X509KeyPair(certPEM, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: kd}))
	if err != nil {
		return err
	}
	m.mu.Lock()
	m.cert = &cert
	m.mu.Unlock()
	m.log.Warn("using a self-signed bootstrap TLS certificate until the system CA can issue one", "names", m.names())
	return nil
}

// Renew re-issues the service certificate from the system CA now.
func (m *TLSManager) Renew() error {
	if m.file {
		return fmt.Errorf("the certificate comes from server.tls_cert_file; replace the files instead")
	}
	res, err := m.c.IssueServiceCert(m.names())
	if err != nil {
		return err
	}
	kd, _ := pki.MarshalPrivateKey(res.Key)
	chain := core.ServiceChain(res)
	if err := m.c.SaveServiceTLS(chain, kd, true); err != nil {
		return err
	}
	cert, err := tls.X509KeyPair(chain, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: kd}))
	if err != nil {
		return err
	}
	m.mu.Lock()
	m.cert = &cert
	m.mu.Unlock()
	m.log.Info("service TLS certificate re-issued", "names", m.names(), "not_after", res.X509.NotAfter)
	return nil
}

// Maintain replaces bootstrap certificates and renews CA-issued ones that
// expire within 30 days. It needs the store to be unsealed.
func (m *TLSManager) Maintain() {
	if m.file || !m.c.Keys.Unsealed() {
		return
	}
	_, _, caIssued, _ := m.c.LoadServiceTLS()
	m.mu.RLock()
	leaf := m.cert.Leaf
	m.mu.RUnlock()
	if leaf == nil && m.cert != nil && len(m.cert.Certificate) > 0 {
		leaf, _ = x509.ParseCertificate(m.cert.Certificate[0])
	}
	if caIssued && leaf != nil && time.Until(leaf.NotAfter) > 30*24*time.Hour {
		return
	}
	res, err := m.c.IssueServiceCert(m.names())
	if err != nil {
		if !caIssued {
			m.log.Info("service TLS certificate stays self-signed", "reason", err)
		} else {
			m.log.Error("service TLS renewal failed", "err", err)
		}
		return
	}
	kd, _ := pki.MarshalPrivateKey(res.Key)
	chain := core.ServiceChain(res)
	if err := m.c.SaveServiceTLS(chain, kd, true); err != nil {
		m.log.Error("saving service TLS certificate", "err", err)
		return
	}
	cert, err := tls.X509KeyPair(chain, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: kd}))
	if err != nil {
		m.log.Error("loading new service TLS certificate", "err", err)
		return
	}
	m.mu.Lock()
	m.cert = &cert
	m.mu.Unlock()
	m.log.Info("service TLS certificate issued by the system CA", "names", m.names(), "not_after", res.X509.NotAfter)
}

// TLSConfig returns a hardened server TLS configuration.
func (m *TLSManager) TLSConfig() *tls.Config {
	return &tls.Config{
		MinVersion: tls.VersionTLS12,
		GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
			m.mu.RLock()
			defer m.mu.RUnlock()
			if m.cert == nil {
				return nil, errors.New("no certificate")
			}
			return m.cert, nil
		},
	}
}

// WritePEMFiles is a helper for operators who want the service certificate on disk.
func WritePEMFiles(certPEM, keyPEM []byte, certPath, keyPath string) error {
	if err := os.WriteFile(certPath, certPEM, 0o644); err != nil {
		return err
	}
	return os.WriteFile(keyPath, keyPEM, 0o600)
}
