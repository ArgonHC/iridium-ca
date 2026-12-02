package acme

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// Validator performs HTTP-01 and DNS-01 checks with SSRF safeguards.
type Validator struct {
	HTTPPort      int
	AllowLoopback bool
	Resolver      *net.Resolver
}

// NewValidator builds a validator. resolvers are "host:port" DNS servers; if
// empty the system resolver is used.
func NewValidator(port int, resolvers []string, allowLoopback bool) *Validator {
	v := &Validator{HTTPPort: port, AllowLoopback: allowLoopback, Resolver: net.DefaultResolver}
	if len(resolvers) > 0 {
		d := &net.Dialer{Timeout: 5 * time.Second}
		v.Resolver = &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
			var last error
			for _, r := range resolvers {
				c, err := d.DialContext(ctx, network, r)
				if err == nil {
					return c, nil
				}
				last = err
			}
			return nil, last
		}}
	}
	return v
}

func (v *Validator) ipAllowed(ip net.IP) bool {
	if ip.IsUnspecified() || ip.IsMulticast() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsInterfaceLocalMulticast() {
		return false
	}
	if ip.IsLoopback() && !v.AllowLoopback {
		return false
	}
	return true
}

func (v *Validator) dialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, err
	}
	var ips []net.IP
	if ip := net.ParseIP(host); ip != nil {
		ips = []net.IP{ip}
	} else {
		addrs, err := v.Resolver.LookupIPAddr(ctx, host)
		if err != nil {
			return nil, fmt.Errorf("DNS lookup of %s failed: %v", host, err)
		}
		for _, a := range addrs {
			ips = append(ips, a.IP)
		}
	}
	d := &net.Dialer{Timeout: 5 * time.Second}
	var last error = fmt.Errorf("%s has no usable address", host)
	for _, ip := range ips {
		if !v.ipAllowed(ip) {
			last = fmt.Errorf("refusing to connect to %s (loopback, link-local or multicast)", ip)
			continue
		}
		c, err := d.DialContext(ctx, network, net.JoinHostPort(ip.String(), port))
		if err == nil {
			return c, nil
		}
		last = fmt.Errorf("cannot connect to %s: %v", net.JoinHostPort(ip.String(), port), err)
	}
	return nil, last
}

var (
	tokenRe    = regexp.MustCompile(`^[A-Za-z0-9_-]{16,128}$`)
	hostnameRe = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9-]{0,62}[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9-]{0,62}[A-Za-z0-9])?)*$`)
)

// HTTP01 fetches the key authorization from http://name/.well-known/acme-challenge/token.
//
// Fetching a URL derived from a client-supplied identifier is what HTTP-01
// is (RFC 8555, section 8.3). Safeguards against server-side request forgery:
// identifiers are checked against the directory's allowed domains and networks
// before an order is accepted; only http on the configured port is used;
// every connection - redirects included - goes through dialContext, which
// resolves the name itself and refuses loopback, link-local (cloud metadata),
// multicast and unspecified addresses; redirects are limited to ports 80/443;
// no proxy is used and at most 8 KiB of the response is read.
func (v *Validator) HTTP01(name, token, keyAuth string) error {
	if !tokenRe.MatchString(token) {
		return errors.New("HTTP-01: invalid token")
	}
	if net.ParseIP(name) == nil && (len(name) > 253 || !hostnameRe.MatchString(name)) {
		return fmt.Errorf("HTTP-01: %q is not a valid host name", name)
	}
	tr := &http.Transport{DialContext: v.dialContext, Proxy: nil, DisableKeepAlives: true,
		TLSHandshakeTimeout: 5 * time.Second, ResponseHeaderTimeout: 5 * time.Second}
	tr.TLSClientConfig = nil
	client := &http.Client{Transport: tr, Timeout: 10 * time.Second,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 10 {
				return errors.New("too many redirects")
			}
			if req.URL.Scheme != "http" && req.URL.Scheme != "https" {
				return errors.New("redirect to unsupported scheme")
			}
			p := req.URL.Port()
			if p != "" && p != "80" && p != "443" && p != strconv.Itoa(v.HTTPPort) {
				return errors.New("redirects may only go to ports 80 or 443")
			}
			return nil
		}}
	host := name
	if ip := net.ParseIP(name); ip != nil && ip.To4() == nil {
		host = "[" + name + "]"
	}
	u := url.URL{Scheme: "http", Host: host, Path: "/.well-known/acme-challenge/" + token}
	if v.HTTPPort != 80 {
		u.Host = net.JoinHostPort(strings.Trim(host, "[]"), strconv.Itoa(v.HTTPPort))
	}
	req, _ := http.NewRequest(http.MethodGet, u.String(), nil)
	req.Header.Set("User-Agent", "Iridium-ACME-validator")
	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("HTTP-01 fetch of %s failed: %v", u.String(), err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("HTTP-01: %s returned status %d", u.String(), resp.StatusCode)
	}
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 8<<10))
	if strings.TrimSpace(string(body)) != keyAuth {
		return errors.New("HTTP-01: the response does not contain the expected key authorization")
	}
	return nil
}

// DNS01 checks _acme-challenge.<name> for the expected TXT value.
func (v *Validator) DNS01(name, want string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	q := "_acme-challenge." + strings.TrimPrefix(name, "*.")
	txts, err := v.Resolver.LookupTXT(ctx, q)
	if err != nil {
		return fmt.Errorf("DNS-01: TXT lookup of %s failed: %v", q, err)
	}
	for _, t := range txts {
		if strings.TrimSpace(t) == want {
			return nil
		}
	}
	return fmt.Errorf("DNS-01: no TXT record at %s matches the key authorization", q)
}
