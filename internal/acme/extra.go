package acme

import (
	"context"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/ArgonHC/iridium-ca/internal/core"
	"github.com/ArgonHC/iridium-ca/internal/store"
)

// ---------------------------------------------------------------------------
// Diagnostics: recent problems per ACME directory, shown in the admin UI.

// DiagEvent is one problem returned to a client or one failed validation.
type DiagEvent struct {
	Time   time.Time
	IP     string
	Path   string
	Type   string
	Detail string
	Hint   string
}

type diagLog struct {
	mu sync.Mutex
	m  map[string][]DiagEvent
}

var diags = &diagLog{m: map[string][]DiagEvent{}}

func recordEvent(provID string, e DiagEvent) {
	if strings.HasSuffix(e.Type, ":badNonce") {
		return // normal: clients retry
	}
	e.Time = time.Now()
	e.Hint = hintFor(e.Type, e.Detail)
	diags.mu.Lock()
	defer diags.mu.Unlock()
	l := append(diags.m[provID], e)
	if len(l) > 50 {
		l = l[len(l)-50:]
	}
	diags.m[provID] = l
}

// Events returns recent problems of a directory, newest first.
func (s *Service) Events(provID string) []DiagEvent {
	diags.mu.Lock()
	defer diags.mu.Unlock()
	l := append([]DiagEvent(nil), diags.m[provID]...)
	sort.Slice(l, func(i, j int) bool { return l[i].Time.After(l[j].Time) })
	return l
}

func hintFor(typ, detail string) string {
	d := strings.ToLower(detail)
	switch {
	case strings.HasSuffix(typ, ":externalAccountRequired"):
		return "The client sent no External Account Binding. Configure the EAB key ID and HMAC key in the client."
	case strings.Contains(d, "eab") || strings.Contains(d, "external account"):
		return "Check that the EAB key exists, is unused and was copied completely. Each EAB key binds exactly one account."
	case strings.Contains(d, "not available from your network"):
		return "The client's address is outside the directory's source networks."
	case strings.Contains(d, "dns lookup"):
		return "Iridium could not resolve the name. Check the DNS record and acme.dns_resolvers in iridium.toml."
	case strings.Contains(d, "refusing to connect"):
		return "The name resolves to a loopback/link-local address. Fix the DNS record."
	case strings.Contains(d, "connection refused"):
		return "Nothing listens on port 80 of the client while it validates. Stop other web servers or use the client's standalone mode, and check its firewall."
	case strings.Contains(d, "timeout") || strings.Contains(d, "i/o timeout"):
		return "Iridium cannot reach the client on port 80. Check firewalls and routing between Iridium and the client."
	case strings.Contains(d, "key authorization") || strings.Contains(d, "unexpected response"):
		return "Something answered on port 80 but not with the expected token. Another web server or a proxy may be in front of the client."
	case strings.Contains(d, "sealed"):
		return "Unseal Iridium in the web UI."
	case strings.Contains(d, "allowed") || strings.Contains(d, "outside"):
		return "The name is not allowed by the directory or tenant domain list."
	case strings.HasSuffix(typ, ":rateLimited"):
		return "The client sent too many requests. It will be able to retry within the hour."
	case strings.HasSuffix(typ, ":badCSR"):
		return "The CSR does not match the order (all names exactly) or uses an unsupported key."
	}
	return ""
}

// ---------------------------------------------------------------------------
// Reachability test from the admin UI.

// ProbeResult is the outcome of a reachability test.
type ProbeResult struct {
	Lines []string
	OK    bool
}

// Probe resolves host and fetches a test path on port 80 with the same
// rules as HTTP-01 validation.
func (v *Validator) Probe(host string) ProbeResult {
	var r ProbeResult
	add := func(f string, a ...any) { r.Lines = append(r.Lines, fmt.Sprintf(f, a...)) }
	host = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(host)), ".")
	if host == "" {
		add("Enter a host name.")
		return r
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	var ips []net.IP
	if ip := net.ParseIP(host); ip != nil {
		ips = []net.IP{ip}
	} else {
		addrs, err := v.Resolver.LookupIPAddr(ctx, host)
		if err != nil {
			add("DNS: lookup of %s failed: %v", host, err)
			return r
		}
		for _, a := range addrs {
			ips = append(ips, a.IP)
		}
		add("DNS: %s resolves to %v", host, ips)
	}
	for _, ip := range ips {
		if !v.ipAllowed(ip) {
			add("Policy: %s is loopback/link-local/multicast; HTTP-01 will not connect to it", ip)
		}
	}
	err := v.HTTP01(host, "iridium-reachability-test", "x.x")
	switch {
	case err == nil:
		add("HTTP: unexpectedly got a matching response")
		r.OK = true
	case strings.Contains(err.Error(), "returned status") || strings.Contains(err.Error(), "expected key authorization"):
		add("HTTP: port %d is reachable (%v). ACME HTTP-01 validation can reach this host.", v.HTTPPort, err)
		r.OK = true
	default:
		add("HTTP: %v", err)
	}
	return r
}

// ---------------------------------------------------------------------------
// ACME Renewal Information (RFC 9773)

// certIDFromARI parses "<base64url AKI keyIdentifier>.<base64url serial>".
func certIDFromARI(id string) ([]byte, *big.Int, error) {
	parts := strings.Split(id, ".")
	if len(parts) != 2 {
		return nil, nil, errors.New("malformed certificate identifier")
	}
	aki, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(parts[0], "="))
	if err != nil || len(aki) == 0 {
		return nil, nil, errors.New("malformed key identifier")
	}
	sb, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(parts[1], "="))
	if err != nil || len(sb) == 0 {
		return nil, nil, errors.New("malformed serial")
	}
	return aki, new(big.Int).SetBytes(sb), nil
}

// ARICertID builds the RFC 9773 identifier of a certificate.
func ARICertID(x *x509.Certificate) string {
	return base64.RawURLEncoding.EncodeToString(x.AuthorityKeyId) + "." + base64.RawURLEncoding.EncodeToString(x.SerialNumber.Bytes())
}

func (s *Server) lookupARI(c *reqCtx, id string) (core.Cert, *Problem) {
	aki, serial, err := certIDFromARI(id)
	if err != nil {
		return core.Cert{}, problem("malformed", err.Error(), 400)
	}
	cert, ok := s.Core.CertBySerial(c.prov.TenantID, hex.EncodeToString(serial.Bytes()))
	if !ok {
		return core.Cert{}, problem("malformed", "unknown certificate", 404)
	}
	x, _, err := s.Core.CertX509(core.Actor{Type: "system"}, cert.ID)
	if err != nil || hex.EncodeToString(x.AuthorityKeyId) != hex.EncodeToString(aki) {
		return core.Cert{}, problem("malformed", "unknown certificate", 404)
	}
	return cert, nil
}

func (s *Server) renewalInfo(c *reqCtx) (int, any, *Problem) {
	cert, p := s.lookupARI(c, c.r.PathValue("id"))
	if p != nil {
		return 0, nil, p
	}
	start, end := s.Core.RenewalWindow(cert)
	c.w.Header().Set("Retry-After", strconv.Itoa(6*3600))
	out := map[string]any{"suggestedWindow": map[string]string{"start": start.UTC().Format(time.RFC3339), "end": end.UTC().Format(time.RFC3339)}}
	if !cert.RenewRequested.IsZero() || cert.Status == core.CertRevoked {
		out["explanationURL"] = s.Core.Cfg.AdminBaseURL + "/certs/" + cert.ID
	}
	return 200, out, nil
}

// ---------------------------------------------------------------------------
// Administration helpers

// ReassignCA moves directories of a tenant from one of oldIDs to newID.
func (s *Service) ReassignCA(a core.Actor, tenantID string, oldIDs []string, newID string) int {
	if !s.Core.Can(a, core.PermPolicy, tenantID) {
		return 0
	}
	n := 0
	for _, p := range s.Provisioners(tenantID) {
		for _, o := range oldIDs {
			if p.CAID == o {
				p.CAID = newID
				s.Core.DB.Update(func(tx *store.Tx) error { return tx.Put(tProv, p.ID, p) })
				s.Core.Audit(a, "acme.provisioner.update", "acme_provisioner", p.ID, "success", map[string]any{"tenant": tenantID, "ca": newID})
				n++
			}
		}
	}
	return n
}

// ProvisionerBySlug finds a directory of a tenant by slug.
func (s *Service) ProvisionerBySlug(tenantID, slug string) (Provisioner, bool) {
	for _, p := range s.Provisioners(tenantID) {
		if p.Slug == slug || p.ID == slug {
			return p, true
		}
	}
	return Provisioner{}, false
}

// writeJSONBody is used by tests.
func readJSON(r io.Reader, v any) error { return json.NewDecoder(io.LimitReader(r, 1<<20)).Decode(v) }

var _ = readJSON
var _ = http.StatusOK

func subjectMode(p Provisioner) string {
	if p.SubjectFromTenant {
		return "tenant"
	}
	return "minimal"
}
