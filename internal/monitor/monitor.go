// Package monitor checks which certificate TLS endpoints actually serve and
// compares it with Iridium's inventory: it detects certificates that were
// renewed in Iridium but never deployed, expiring or revoked certificates,
// and certificates that were not issued by Iridium at all.
package monitor

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/ArgonHC/iridium-ca/internal/core"
	"github.com/ArgonHC/iridium-ca/internal/store"
)

const tEndpoints = "endpoints"

// Status values.
const (
	StatusOK          = "ok"
	StatusOutdated    = "outdated"    // a newer certificate exists in Iridium but is not deployed
	StatusExpiring    = "expiring"    // fewer than 14 days left
	StatusExpired     = "expired"     // served certificate has expired
	StatusRevoked     = "revoked"     // served certificate is revoked
	StatusForeign     = "foreign"     // not issued by Iridium
	StatusMismatch    = "mismatch"    // the host name is not in the certificate
	StatusUnreachable = "unreachable" // no TLS handshake
	StatusPending     = "pending"
)

// Endpoint is a monitored TLS service.
type Endpoint struct {
	ID         string    `json:"id"`
	TenantID   string    `json:"tenant_id"`
	Host       string    `json:"host"`
	Port       int       `json:"port"`
	ServerName string    `json:"server_name"` // SNI and name check; defaults to Host
	Label      string    `json:"label"`
	Status     string    `json:"status"`
	Detail     string    `json:"detail"`
	Subject    string    `json:"subject"`
	Issuer     string    `json:"issuer"`
	NotAfter   time.Time `json:"not_after"`
	CertID     string    `json:"cert_id,omitempty"`
	NewestID   string    `json:"newest_id,omitempty"`
	LastCheck  time.Time `json:"last_check"`
	LastChange time.Time `json:"last_change"`
	Created    time.Time `json:"created"`
}

// Addr returns host:port.
func (e Endpoint) Addr() string { return net.JoinHostPort(e.Host, strconv.Itoa(e.Port)) }

// Problem reports whether the status needs attention.
func (e Endpoint) Problem() bool {
	switch e.Status {
	case StatusOK, StatusPending, "":
		return false
	}
	return true
}

// Service manages endpoints.
type Service struct {
	Core    *core.Core
	Timeout time.Duration
	mu      sync.Mutex
}

// New creates the service.
func New(c *core.Core) *Service { return &Service{Core: c, Timeout: 5 * time.Second} }

func newID() string {
	b := make([]byte, 10)
	rand.Read(b)
	return hex.EncodeToString(b)
}

// List returns the endpoints of a tenant, problems first.
func (s *Service) List(tenantID string) []Endpoint {
	var out []Endpoint
	s.Core.DB.View(func(tx *store.Tx) error {
		out, _ = store.All[Endpoint](tx, tEndpoints, func(e *Endpoint) bool { return tenantID == "*" || e.TenantID == tenantID })
		return nil
	})
	sort.Slice(out, func(i, j int) bool {
		if out[i].Problem() != out[j].Problem() {
			return out[i].Problem()
		}
		return out[i].Addr() < out[j].Addr()
	})
	return out
}

// Add registers an endpoint.
func (s *Service) Add(a core.Actor, tenantID, host string, port int, serverName, label string) (Endpoint, error) {
	if !s.Core.Can(a, core.PermPolicy, tenantID) {
		return Endpoint{}, core.ErrForbidden
	}
	host = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(host)), ".")
	if h, p, err := net.SplitHostPort(host); err == nil {
		host = h
		if n, err := strconv.Atoi(p); err == nil {
			port = n
		}
	}
	if host == "" || strings.ContainsAny(host, "/ ") {
		return Endpoint{}, errors.New("enter a host name or IP address")
	}
	if port == 0 {
		port = 443
	}
	if port < 1 || port > 65535 {
		return Endpoint{}, errors.New("invalid port")
	}
	for _, e := range s.List(tenantID) {
		if e.Host == host && e.Port == port {
			return e, errors.New("this endpoint is already monitored")
		}
	}
	e := Endpoint{ID: newID(), TenantID: tenantID, Host: host, Port: port, ServerName: strings.TrimSpace(serverName),
		Label: strings.TrimSpace(label), Status: StatusPending, Created: time.Now().UTC()}
	err := s.Core.DB.Update(func(tx *store.Tx) error { return tx.Put(tEndpoints, e.ID, e) })
	if err == nil {
		s.Core.Audit(a, "endpoint.add", "endpoint", e.ID, "success", map[string]any{"tenant": tenantID, "addr": e.Addr()})
		e = s.Check(e)
	}
	return e, err
}

// Delete removes an endpoint.
func (s *Service) Delete(a core.Actor, tenantID, id string) error {
	if !s.Core.Can(a, core.PermPolicy, tenantID) {
		return core.ErrForbidden
	}
	return s.Core.DB.Update(func(tx *store.Tx) error {
		var e Endpoint
		if ok, _ := tx.Get(tEndpoints, id, &e); !ok || e.TenantID != tenantID {
			return core.ErrNotFound
		}
		return tx.Delete(tEndpoints, id)
	})
}

// Get returns one endpoint.
func (s *Service) Get(id string) (Endpoint, bool) {
	var e Endpoint
	var ok bool
	s.Core.DB.View(func(tx *store.Tx) error { ok, _ = tx.Get(tEndpoints, id, &e); return nil })
	return e, ok
}

// fetch performs a TLS handshake and returns the presented chain.
func (s *Service) fetch(host string, port int, sni string) ([]*x509.Certificate, error) {
	d := &net.Dialer{Timeout: s.Timeout}
	// The monitor reads whatever certificate an endpoint presents - including
	// expired, self-signed and foreign ones - and evaluates it itself (Check).
	// The connection is closed right after the handshake and carries no data,
	// so the chain is deliberately not verified by crypto/tls here.
	cfg := &tls.Config{InsecureSkipVerify: true, ServerName: sni, MinVersion: tls.VersionTLS12} //nolint:gosec // inspection only
	if net.ParseIP(sni) != nil {
		cfg.ServerName = ""
	}
	conn, err := tls.DialWithDialer(d, "tcp", net.JoinHostPort(host, strconv.Itoa(port)), cfg)
	if err != nil {
		return nil, explainTLSError(err)
	}
	defer conn.Close()
	certs := conn.ConnectionState().PeerCertificates
	if len(certs) == 0 {
		return nil, errors.New("no certificate presented")
	}
	return certs, nil
}

// Check probes one endpoint and stores the result.
func (s *Service) Check(e Endpoint) Endpoint {
	now := time.Now().UTC()
	sni := e.ServerName
	if sni == "" {
		sni = e.Host
	}
	prev := e.Status
	e.LastCheck, e.CertID, e.NewestID = now, "", ""
	certs, err := s.fetch(e.Host, e.Port, sni)
	if err != nil {
		e.Status, e.Detail, e.Subject, e.Issuer = StatusUnreachable, err.Error(), "", ""
	} else {
		leaf := certs[0]
		e.Subject, e.Issuer, e.NotAfter = leaf.Subject.String(), leaf.Issuer.String(), leaf.NotAfter
		sum := sha256.Sum256(leaf.Raw)
		cert, known := s.Core.CertByFingerprint(e.TenantID, hex.EncodeToString(sum[:]))
		if !known {
			cert, known = s.Core.CertByFingerprint("", hex.EncodeToString(sum[:]))
		}
		days := int(time.Until(leaf.NotAfter).Hours() / 24)
		switch {
		case leaf.VerifyHostname(sni) != nil:
			e.Status, e.Detail = StatusMismatch, fmt.Sprintf("%s is not a name in the served certificate (%s)", sni, strings.Join(leaf.DNSNames, ", "))
		case now.After(leaf.NotAfter):
			e.Status, e.Detail = StatusExpired, "the served certificate expired on "+leaf.NotAfter.Format("2006-01-02")
		case !known:
			e.Status, e.Detail = StatusForeign, "not issued by Iridium (issuer: "+leaf.Issuer.CommonName+")"
		case cert.Status == core.CertRevoked:
			e.CertID = cert.ID
			e.Status, e.Detail = StatusRevoked, "the served certificate is revoked"
		default:
			e.CertID = cert.ID
			newest := s.Core.Newest(cert)
			switch {
			case newest.ID != cert.ID:
				e.NewestID = newest.ID
				e.Status, e.Detail = StatusOutdated, fmt.Sprintf("a newer certificate (valid until %s) exists in Iridium but is not deployed", newest.NotAfter.Format("2006-01-02"))
			case days < 14:
				e.Status, e.Detail = StatusExpiring, fmt.Sprintf("expires in %d days", days)
			default:
				e.Status, e.Detail = StatusOK, fmt.Sprintf("valid for %d more days", days)
			}
		}
	}
	if e.Status != prev {
		e.LastChange = now
	}
	s.Core.DB.Update(func(tx *store.Tx) error {
		var cur Endpoint
		if ok, _ := tx.Get(tEndpoints, e.ID, &cur); !ok {
			return nil
		}
		return tx.Put(tEndpoints, e.ID, e)
	})
	return e
}

// CheckAll probes all endpoints (bounded concurrency).
func (s *Service) CheckAll(tenantID string) {
	list := s.List(tenantID)
	sem := make(chan struct{}, 16)
	var wg sync.WaitGroup
	for _, e := range list {
		wg.Add(1)
		sem <- struct{}{}
		go func(e Endpoint) {
			defer wg.Done()
			defer func() { <-sem }()
			s.Check(e)
		}(e)
	}
	wg.Wait()
}

// Found is a TLS service found by Discover.
type Found struct {
	Host     string
	Port     int
	Subject  string
	Issuer   string
	NotAfter time.Time
	Iridium  bool
	Known    bool // already monitored
}

// DefaultPorts are probed by Discover when none are given.
var DefaultPorts = []int{443, 8006, 8007, 8443, 5001, 9443}

// Discover scans a network range (at most /22) for TLS services.
func (s *Service) Discover(a core.Actor, tenantID, cidr string, ports []int) ([]Found, error) {
	if !s.Core.Can(a, core.PermPolicy, tenantID) {
		return nil, core.ErrForbidden
	}
	_, n, err := net.ParseCIDR(strings.TrimSpace(cidr))
	if err != nil {
		return nil, errors.New("enter a network like 192.168.10.0/24")
	}
	ones, bits := n.Mask.Size()
	if bits != 32 || ones < 22 {
		return nil, errors.New("only IPv4 networks up to /22 (1024 addresses) can be scanned")
	}
	if len(ports) == 0 {
		ports = DefaultPorts
	}
	if len(ports) > 12 {
		return nil, errors.New("at most 12 ports")
	}
	s.Core.Audit(a, "endpoint.discover", "network", cidr, "success", map[string]any{"tenant": tenantID, "ports": ports})
	known := map[string]bool{}
	for _, e := range s.List(tenantID) {
		known[e.Addr()] = true
	}
	base := n.IP.To4()
	size := 1 << (32 - ones)
	type job struct {
		ip   net.IP
		port int
	}
	jobs := make(chan job)
	var mu sync.Mutex
	var out []Found
	var wg sync.WaitGroup
	probe := &Service{Core: s.Core, Timeout: 1500 * time.Millisecond}
	for w := 0; w < 64; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := range jobs {
				conn, err := net.DialTimeout("tcp", net.JoinHostPort(j.ip.String(), strconv.Itoa(j.port)), 700*time.Millisecond)
				if err != nil {
					continue
				}
				conn.Close()
				certs, err := probe.fetch(j.ip.String(), j.port, j.ip.String())
				if err != nil {
					continue
				}
				leaf := certs[0]
				sum := sha256.Sum256(leaf.Raw)
				_, iri := s.Core.CertByFingerprint("", hex.EncodeToString(sum[:]))
				name := j.ip.String()
				if names, err := net.DefaultResolver.LookupAddr(context.Background(), name); err == nil && len(names) > 0 {
					name = strings.TrimSuffix(names[0], ".")
				}
				f := Found{Host: name, Port: j.port, Subject: leaf.Subject.CommonName, Issuer: leaf.Issuer.CommonName, NotAfter: leaf.NotAfter, Iridium: iri,
					Known: known[net.JoinHostPort(j.ip.String(), strconv.Itoa(j.port))] || known[net.JoinHostPort(name, strconv.Itoa(j.port))]}
				if f.Subject == "" && len(leaf.DNSNames) > 0 {
					f.Subject = leaf.DNSNames[0]
				}
				mu.Lock()
				out = append(out, f)
				mu.Unlock()
			}
		}()
	}
	start := uint32(base[0])<<24 | uint32(base[1])<<16 | uint32(base[2])<<8 | uint32(base[3])
	for i := 0; i < size; i++ {
		if size > 2 && (i == 0 || i == size-1) {
			continue // network and broadcast address
		}
		v := start + uint32(i)
		ip := net.IPv4(byte(v>>24), byte(v>>16), byte(v>>8), byte(v))
		for _, p := range ports {
			jobs <- job{ip, p}
		}
	}
	close(jobs)
	wg.Wait()
	sort.Slice(out, func(i, j int) bool {
		if out[i].Host != out[j].Host {
			return out[i].Host < out[j].Host
		}
		return out[i].Port < out[j].Port
	})
	return out, nil
}

// Problems returns endpoints with a problem status in a tenant.
func (s *Service) Problems(tenantID string) []Endpoint {
	var out []Endpoint
	for _, e := range s.List(tenantID) {
		if e.Problem() {
			out = append(out, e)
		}
	}
	return out
}

// ProblemLines implements notify.EndpointSource: one line per problem
// endpoint; the key changes when the status changes, so each change is
// reported once.
func (s *Service) ProblemLines(tenantID string) ([]string, []string) {
	var lines, keys []string
	for _, e := range s.Problems(tenantID) {
		if e.Status == StatusUnreachable && time.Since(e.LastChange) < 2*time.Hour {
			continue // give restarts and short outages some time
		}
		name := e.Addr()
		if e.Label != "" {
			name = e.Label + " (" + name + ")"
		}
		lines = append(lines, fmt.Sprintf("Endpoint %s: %s – %s", name, e.Status, e.Detail))
		keys = append(keys, "ep:"+e.ID+"|"+e.Status+"|"+e.LastChange.Format("20060102T1504"))
	}
	return lines, keys
}

// explainTLSError turns handshake errors into actionable messages.
func explainTLSError(err error) error {
	if strings.Contains(err.Error(), "protocol version") {
		return errors.New("the endpoint offers only TLS 1.0 or 1.1. These versions are insecure and Iridium does not use them: enable TLS 1.2 or newer on the device (firmware update or TLS settings)")
	}
	return err
}
