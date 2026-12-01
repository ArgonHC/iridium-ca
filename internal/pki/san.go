package pki

import (
	"errors"
	"fmt"
	"net"
	"net/mail"
	"net/url"
	"slices"
	"strings"
)

// MaxSANs is the maximum number of subject alternative names per certificate.
const MaxSANs = 100

// SANs is a parsed set of subject alternative names.
type SANs struct {
	DNS    []string
	IPs    []net.IP
	Emails []string
	URIs   []*url.URL
	UPNs   []string // Microsoft user principal names (otherName)
}

// Count returns the number of names.
func (s SANs) Count() int { return len(s.DNS) + len(s.IPs) + len(s.Emails) + len(s.URIs) + len(s.UPNs) }

// Strings returns all names in a stable, prefixed form for storage and display.
func (s SANs) Strings() []string {
	var out []string
	for _, d := range s.DNS {
		out = append(out, "DNS:"+d)
	}
	for _, ip := range s.IPs {
		out = append(out, "IP:"+ip.String())
	}
	for _, e := range s.Emails {
		out = append(out, "email:"+e)
	}
	for _, u := range s.UPNs {
		out = append(out, "UPN:"+u)
	}
	for _, u := range s.URIs {
		out = append(out, "URI:"+u.String())
	}
	return out
}

// SplitNames splits free-form user input on commas, whitespace and newlines.
func SplitNames(s string) []string {
	return strings.FieldsFunc(s, func(r rune) bool { return r == ',' || r == ' ' || r == '\n' || r == '\r' || r == '\t' || r == ';' })
}

// ParseSANList classifies and normalises names. Accepted forms: DNS names,
// IP addresses, e-mail addresses and URIs, optionally prefixed with
// "DNS:", "IP:", "email:" or "URI:".
func ParseSANList(items []string) (SANs, error) {
	var s SANs
	seen := map[string]bool{}
	for _, raw := range items {
		item := strings.TrimSpace(raw)
		if item == "" {
			continue
		}
		kind := ""
		if k, v, ok := strings.Cut(item, ":"); ok {
			switch strings.ToLower(k) {
			case "dns", "ip", "email", "uri", "upn":
				kind, item = strings.ToLower(k), strings.TrimSpace(v)
			}
		}
		if kind == "" {
			switch {
			case net.ParseIP(item) != nil:
				kind = "ip"
			case strings.Contains(item, "://"):
				kind = "uri"
			case strings.Contains(item, "@"):
				kind = "email"
			default:
				kind = "dns"
			}
		}
		key := kind + ":" + strings.ToLower(item)
		if seen[key] {
			continue
		}
		seen[key] = true
		switch kind {
		case "ip":
			ip := net.ParseIP(item)
			if ip == nil {
				return s, fmt.Errorf("invalid IP address %q", item)
			}
			if v4 := ip.To4(); v4 != nil {
				ip = v4
			}
			s.IPs = append(s.IPs, ip)
		case "email":
			a, err := mail.ParseAddress(item)
			if err != nil || a.Address != item {
				return s, fmt.Errorf("invalid e-mail address %q", item)
			}
			s.Emails = append(s.Emails, item)
		case "upn":
			if !strings.Contains(item, "@") || strings.ContainsAny(item, " \t") || len(item) > 256 {
				return s, fmt.Errorf("invalid user principal name %q (expected user@domain)", item)
			}
			s.UPNs = append(s.UPNs, item)
		case "uri":
			u, err := url.Parse(item)
			if err != nil || u.Scheme == "" {
				return s, fmt.Errorf("invalid URI %q", item)
			}
			s.URIs = append(s.URIs, u)
		default:
			n, err := NormalizeDNSName(item)
			if err != nil {
				return s, err
			}
			s.DNS = append(s.DNS, n)
		}
	}
	if s.Count() > MaxSANs {
		return s, fmt.Errorf("too many names (maximum %d)", MaxSANs)
	}
	return s, nil
}

// NormalizeDNSName lower-cases and validates a DNS name (LDH labels, optional
// leading wildcard label). Internationalised names must be given in
// punycode (xn--...).
func NormalizeDNSName(name string) (string, error) {
	n := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(name), "."))
	if n == "" {
		return "", errors.New("empty DNS name")
	}
	for _, r := range n {
		if r > 127 {
			return "", fmt.Errorf("%q: internationalised names must be entered in punycode (xn--...)", name)
		}
	}
	if len(n) > 253 {
		return "", fmt.Errorf("%q: DNS name too long", name)
	}
	labels := strings.Split(n, ".")
	for i, l := range labels {
		if i == 0 && l == "*" {
			if len(labels) < 3 {
				return "", fmt.Errorf("%q: wildcard needs at least two labels after '*'", name)
			}
			continue
		}
		if l == "" || len(l) > 63 {
			return "", fmt.Errorf("%q: empty or over-long label", name)
		}
		if l[0] == '-' || l[len(l)-1] == '-' {
			return "", fmt.Errorf("%q: labels may not start or end with '-'", name)
		}
		for _, r := range l {
			if !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '-') {
				return "", fmt.Errorf("%q: invalid character %q (letters, digits and '-' only)", name, r)
			}
		}
	}
	return n, nil
}

// NamePolicy restricts which names a tenant may certify.
type NamePolicy struct {
	AllowedDomains  []string
	AllowedIPRanges []string
}

// Empty reports whether the policy allows everything.
func (np NamePolicy) Empty() bool { return len(np.AllowedDomains) == 0 && len(np.AllowedIPRanges) == 0 }

// DomainAllowed reports whether name (possibly a wildcard) lies within one of
// the allowed domains.
func DomainAllowed(name string, allowed []string) bool {
	n := strings.TrimPrefix(name, "*.")
	for _, d := range allowed {
		d = strings.ToLower(strings.TrimPrefix(strings.TrimSpace(d), "."))
		if d == "" {
			continue
		}
		if n == d || strings.HasSuffix(n, "."+d) {
			return true
		}
	}
	return false
}

// IPAllowed reports whether ip lies within one of the CIDR ranges.
func IPAllowed(ip net.IP, ranges []string) bool {
	for _, r := range ranges {
		_, nw, err := net.ParseCIDR(strings.TrimSpace(r))
		if err == nil && nw.Contains(ip) {
			return true
		}
	}
	return false
}

// CheckNames enforces the profile and the tenant name policy.
func CheckNames(s SANs, p Profile, np NamePolicy) error {
	if s.Count() == 0 && p.ServerAuth() {
		return errors.New("at least one DNS name or IP address is required")
	}
	if len(s.IPs) > 0 && !p.AllowIP {
		return errors.New("this profile does not allow IP addresses")
	}
	if len(s.Emails) > 0 && !p.AllowEmail {
		return errors.New("this profile does not allow e-mail addresses")
	}
	if len(s.URIs) > 0 && !p.AllowURI {
		return errors.New("this profile does not allow URIs")
	}
	if len(s.UPNs) > 0 && !p.AllowUPN {
		return errors.New("this profile does not allow user principal names (UPN)")
	}
	for _, d := range s.DNS {
		if strings.HasPrefix(d, "*.") && !p.AllowWildcard {
			return errors.New("this profile does not allow wildcard names")
		}
	}
	if np.Empty() {
		return nil
	}
	for _, d := range s.DNS {
		if !DomainAllowed(d, np.AllowedDomains) {
			return fmt.Errorf("%s is outside this tenant's allowed domains", d)
		}
	}
	for _, ip := range s.IPs {
		if !IPAllowed(ip, np.AllowedIPRanges) {
			return fmt.Errorf("%s is outside this tenant's allowed IP ranges", ip)
		}
	}
	for _, e := range append(append([]string{}, s.Emails...), s.UPNs...) {
		_, dom, _ := strings.Cut(e, "@")
		if !DomainAllowed(strings.ToLower(dom), np.AllowedDomains) {
			return fmt.Errorf("%s is outside this tenant's allowed domains", e)
		}
	}
	return nil
}

// FirstDNS returns the first DNS name or the first IP as a fallback CN.
func (s SANs) FirstName() string {
	if len(s.DNS) > 0 {
		return s.DNS[0]
	}
	if len(s.IPs) > 0 {
		return s.IPs[0].String()
	}
	if len(s.Emails) > 0 {
		return s.Emails[0]
	}
	return ""
}

// ContainsName reports whether name is one of the DNS names or IPs.
func (s SANs) ContainsName(name string) bool {
	n := strings.ToLower(name)
	if slices.Contains(s.DNS, n) {
		return true
	}
	if ip := net.ParseIP(name); ip != nil {
		for _, x := range s.IPs {
			if x.Equal(ip) {
				return true
			}
		}
	}
	return slices.Contains(s.Emails, name)
}

// CheckNameConstraints applies X.509 name-constraint semantics: only name
// types that the CA constrains are checked.
func CheckNameConstraints(s SANs, nc *NameConstraints) error {
	if nc.Empty() {
		return nil
	}
	if len(nc.DNS) > 0 {
		for _, d := range s.DNS {
			if !DomainAllowed(d, nc.DNS) {
				return fmt.Errorf("%s is outside the issuing CA's name constraints", d)
			}
		}
	}
	if len(nc.IPs) > 0 {
		for _, ip := range s.IPs {
			if !IPAllowed(ip, nc.IPs) {
				return fmt.Errorf("%s is outside the issuing CA's name constraints", ip)
			}
		}
	}
	return nil
}
