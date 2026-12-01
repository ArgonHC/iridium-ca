package pki

import (
	"bytes"
	"crypto"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"strings"
	"time"
)

// ClockSkew is subtracted from notBefore to tolerate slightly slow clients.
const ClockSkew = 5 * time.Minute

// LeafRequest describes an end-entity certificate to issue.
type LeafRequest struct {
	PublicKey    crypto.PublicKey
	CommonName   string
	Organization string // deprecated: use Subject.Organization
	Subject      SubjectFields
	SANs         SANs
	Profile      Profile
	Days         int
	Issuer       *x509.Certificate
	Signer       crypto.Signer
	CRLURL       string
	IssuerURL    string
}

// IssueLeaf signs an end-entity certificate and verifies the result.
func IssueLeaf(r LeafRequest, now time.Time) (*x509.Certificate, error) {
	if r.Issuer == nil || r.Signer == nil {
		return nil, errors.New("issuer certificate and key are required")
	}
	kt, err := KeyTypeOf(r.PublicKey)
	if err != nil {
		return nil, err
	}
	if !contains(r.Profile.KeyTypes, kt) {
		return nil, fmt.Errorf("profile %s does not allow %s keys", r.Profile.Name, KeyTypeLabel(kt))
	}
	if SamePublicKey(r.PublicKey, r.Issuer.PublicKey) {
		return nil, errors.New("the request uses the CA's own key")
	}
	days := r.Days
	if days <= 0 {
		days = r.Profile.DefaultDays
	}
	if days > r.Profile.MaxDays {
		return nil, fmt.Errorf("validity of %d days exceeds the profile maximum of %d", days, r.Profile.MaxDays)
	}
	cn := strings.TrimSpace(r.CommonName)
	if cn == "" {
		cn = r.SANs.FirstName()
	}
	if r.Profile.ServerAuth() && cn != "" && !r.SANs.ContainsName(cn) {
		return nil, fmt.Errorf("common name %q must also be listed as a subject alternative name", cn)
	}
	if len(cn) > 64 {
		return nil, errors.New("common name longer than 64 characters")
	}
	serial, err := RandomSerial()
	if err != nil {
		return nil, err
	}
	ski, err := SubjectKeyID(r.PublicKey)
	if err != nil {
		return nil, err
	}
	notBefore := now.Add(-ClockSkew).UTC().Truncate(time.Second)
	notAfter := now.Add(time.Duration(days) * 24 * time.Hour).UTC().Truncate(time.Second)
	if notAfter.After(r.Issuer.NotAfter) {
		notAfter = r.Issuer.NotAfter
	}
	if !notAfter.After(notBefore) {
		return nil, errors.New("issuing CA expires too soon")
	}
	fields := r.Subject.Clean()
	if fields.Organization == "" {
		fields.Organization = strings.TrimSpace(r.Organization)
	}
	if err := fields.Validate(); err != nil {
		return nil, err
	}
	subj := fields.Name(cn)
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               subj,
		NotBefore:             notBefore,
		NotAfter:              notAfter,
		KeyUsage:              r.Profile.KeyUsage(r.PublicKey),
		ExtKeyUsage:           r.Profile.EKUs(),
		BasicConstraintsValid: true,
		IsCA:                  false,
		DNSNames:              r.SANs.DNS,
		IPAddresses:           r.SANs.IPs,
		EmailAddresses:        r.SANs.Emails,
		URIs:                  r.SANs.URIs,
		SubjectKeyId:          ski,
	}
	tmpl.UnknownExtKeyUsage = r.Profile.OtherEKUs()
	if len(r.SANs.UPNs) > 0 {
		ext, err := marshalSAN(r.SANs, cn == "" && fields.Empty())
		if err != nil {
			return nil, err
		}
		tmpl.ExtraExtensions = append(tmpl.ExtraExtensions, ext)
		tmpl.DNSNames, tmpl.IPAddresses, tmpl.EmailAddresses, tmpl.URIs = nil, nil, nil, nil
	}
	if r.CRLURL != "" {
		tmpl.CRLDistributionPoints = []string{r.CRLURL}
	}
	if r.IssuerURL != "" {
		tmpl.IssuingCertificateURL = []string{r.IssuerURL}
	}
	der, err := x509.CreateCertificate(nil, tmpl, r.Issuer, r.PublicKey, r.Signer)
	if err != nil {
		return nil, err
	}
	return verifyIssued(der, r.Issuer, r.PublicKey)
}

func verifyIssued(der []byte, issuer *x509.Certificate, pub crypto.PublicKey) (*x509.Certificate, error) {
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, fmt.Errorf("self-check: issued certificate does not parse: %w", err)
	}
	if err := cert.CheckSignatureFrom(issuer); err != nil {
		return nil, fmt.Errorf("self-check: signature does not verify: %w", err)
	}
	if !SamePublicKey(cert.PublicKey, pub) {
		return nil, errors.New("self-check: public key mismatch")
	}
	return cert, nil
}

// NameConstraints restricts the names a CA may certify.
type NameConstraints struct {
	DNS []string `json:"dns,omitempty"`
	IPs []string `json:"ips,omitempty"`
}

// Empty reports whether there are no constraints.
func (nc *NameConstraints) Empty() bool { return nc == nil || (len(nc.DNS) == 0 && len(nc.IPs) == 0) }

// CARequest describes a CA certificate to issue.
type CARequest struct {
	Subject         pkix.Name
	PublicKey       crypto.PublicKey
	Days            int
	PathLen         int // -1 = unlimited
	NameConstraints *NameConstraints
	Parent          *x509.Certificate // nil for a self-signed root
	Signer          crypto.Signer     // parent's key, or own key for a root
	CRLURL          string
	IssuerURL       string
}

// IssueCA signs a root or intermediate CA certificate.
func IssueCA(r CARequest, now time.Time) (*x509.Certificate, error) {
	if _, err := KeyTypeOf(r.PublicKey); err != nil {
		return nil, err
	}
	if r.Days < 1 || r.Days > 365*30 {
		return nil, errors.New("CA validity must be between 1 day and 30 years")
	}
	serial, err := RandomSerial()
	if err != nil {
		return nil, err
	}
	ski, err := SubjectKeyID(r.PublicKey)
	if err != nil {
		return nil, err
	}
	notBefore := now.Add(-ClockSkew).UTC().Truncate(time.Second)
	notAfter := now.AddDate(0, 0, r.Days).UTC().Truncate(time.Second)
	if r.Parent != nil {
		if notAfter.After(r.Parent.NotAfter) {
			notAfter = r.Parent.NotAfter
		}
		if r.Parent.MaxPathLen == 0 && r.Parent.MaxPathLenZero {
			return nil, errors.New("the parent CA has path length 0 and cannot sign CA certificates")
		}
	}
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               r.Subject,
		NotBefore:             notBefore,
		NotAfter:              notAfter,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign | x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
		IsCA:                  true,
		SubjectKeyId:          ski,
	}
	switch {
	case r.PathLen < 0:
		tmpl.MaxPathLen = -1
	case r.PathLen == 0:
		tmpl.MaxPathLen, tmpl.MaxPathLenZero = 0, true
	default:
		tmpl.MaxPathLen = r.PathLen
	}
	if !r.NameConstraints.Empty() {
		tmpl.PermittedDNSDomainsCritical = true
		tmpl.PermittedDNSDomains = r.NameConstraints.DNS
		for _, c := range r.NameConstraints.IPs {
			_, nw, err := net.ParseCIDR(c)
			if err != nil {
				return nil, fmt.Errorf("name constraint %q: %v", c, err)
			}
			tmpl.PermittedIPRanges = append(tmpl.PermittedIPRanges, nw)
		}
	}
	parent := r.Parent
	if parent == nil {
		parent = tmpl
	} else {
		if r.CRLURL != "" {
			tmpl.CRLDistributionPoints = []string{r.CRLURL}
		}
		if r.IssuerURL != "" {
			tmpl.IssuingCertificateURL = []string{r.IssuerURL}
		}
	}
	der, err := x509.CreateCertificate(nil, tmpl, parent, r.PublicKey, r.Signer)
	if err != nil {
		return nil, err
	}
	if r.Parent == nil {
		cert, err := x509.ParseCertificate(der)
		if err != nil {
			return nil, err
		}
		return cert, cert.CheckSignatureFrom(cert)
	}
	return verifyIssued(der, r.Parent, r.PublicKey)
}

// CreateCSR builds a CSR for a pending CA key.
func CreateCSR(signer crypto.Signer, subject pkix.Name) ([]byte, error) {
	return x509.CreateCertificateRequest(nil, &x509.CertificateRequest{Subject: subject}, signer)
}

// ParseCSR accepts PEM or DER and verifies the CSR's self-signature.
func ParseCSR(data []byte) (*x509.CertificateRequest, error) {
	der := data
	if b, _ := pem.Decode(bytes.TrimSpace(data)); b != nil {
		if b.Type != "CERTIFICATE REQUEST" && b.Type != "NEW CERTIFICATE REQUEST" {
			return nil, fmt.Errorf("expected a CERTIFICATE REQUEST, got %s", b.Type)
		}
		der = b.Bytes
	}
	csr, err := x509.ParseCertificateRequest(der)
	if err != nil {
		return nil, fmt.Errorf("invalid CSR: %w", err)
	}
	if err := csr.CheckSignature(); err != nil {
		return nil, fmt.Errorf("CSR signature invalid: %w", err)
	}
	return csr, nil
}

// CSRSANs extracts the names requested in a CSR.
func CSRSANs(csr *x509.CertificateRequest) []string {
	var out []string
	out = append(out, csr.DNSNames...)
	for _, ip := range csr.IPAddresses {
		out = append(out, ip.String())
	}
	out = append(out, csr.EmailAddresses...)
	for _, u := range csr.URIs {
		out = append(out, u.String())
	}
	return out
}

// RevokedEntry is one CRL entry.
type RevokedEntry struct {
	Serial    *big.Int
	RevokedAt time.Time
	Reason    int
}

// BuildCRL signs a full CRL.
func BuildCRL(issuer *x509.Certificate, signer crypto.Signer, entries []RevokedEntry, number *big.Int, thisUpdate, nextUpdate time.Time) ([]byte, error) {
	rl := &x509.RevocationList{
		Number:     number,
		ThisUpdate: thisUpdate.UTC().Truncate(time.Second),
		NextUpdate: nextUpdate.UTC().Truncate(time.Second),
	}
	for _, e := range entries {
		rl.RevokedCertificateEntries = append(rl.RevokedCertificateEntries, x509.RevocationListEntry{
			SerialNumber: e.Serial, RevocationTime: e.RevokedAt.UTC().Truncate(time.Second), ReasonCode: e.Reason,
		})
	}
	return x509.CreateRevocationList(nil, rl, issuer, signer)
}

// Revocation reasons supported by Iridium (RFC 5280 codes).
var RevocationReasons = []struct {
	Code  int
	Label string
	CA    bool
}{
	{0, "Unspecified", false}, {1, "Key compromise", false}, {2, "CA compromise", true},
	{3, "Affiliation changed", false}, {4, "Superseded", false}, {5, "Cessation of operation", false},
	{9, "Privilege withdrawn", false},
}

// ReasonLabel returns the label for a reason code.
func ReasonLabel(code int) string {
	for _, r := range RevocationReasons {
		if r.Code == code {
			return r.Label
		}
	}
	return fmt.Sprintf("reason %d", code)
}

// ValidReason reports whether code may be used for a leaf (ca=false) or CA.
func ValidReason(code int, ca bool) bool {
	for _, r := range RevocationReasons {
		if r.Code == code {
			return ca || !r.CA
		}
	}
	return false
}

func contains(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}

// PEM helpers.

// PEMCert encodes a DER certificate.
func PEMCert(der []byte) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

// PEMCerts encodes several certificates.
func PEMCerts(ders ...[]byte) []byte {
	var b bytes.Buffer
	for _, d := range ders {
		b.Write(PEMCert(d))
	}
	return b.Bytes()
}

// PEMPrivateKey encodes a key as unencrypted PKCS#8 PEM.
func PEMPrivateKey(k crypto.Signer) ([]byte, error) {
	der, err := MarshalPrivateKey(k)
	if err != nil {
		return nil, err
	}
	return pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), nil
}

// PEMCSR encodes a DER CSR.
func PEMCSR(der []byte) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der})
}

// PEMCRL encodes a DER CRL.
func PEMCRL(der []byte) []byte { return pem.EncodeToMemory(&pem.Block{Type: "X509 CRL", Bytes: der}) }

// ParseCerts accepts one or more PEM certificates, or a single DER certificate.
func ParseCerts(data []byte) ([]*x509.Certificate, error) {
	data = bytes.TrimSpace(data)
	var out []*x509.Certificate
	if !bytes.HasPrefix(data, []byte("-----")) {
		c, err := x509.ParseCertificate(data)
		if err != nil {
			return nil, err
		}
		return []*x509.Certificate{c}, nil
	}
	for {
		var b *pem.Block
		b, data = pem.Decode(data)
		if b == nil {
			break
		}
		if b.Type != "CERTIFICATE" {
			continue
		}
		c, err := x509.ParseCertificate(b.Bytes)
		if err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	if len(out) == 0 {
		return nil, errors.New("no certificate found")
	}
	return out, nil
}

// ParseCRL accepts PEM or DER.
func ParseCRL(data []byte) (*x509.RevocationList, error) {
	der := bytes.TrimSpace(data)
	if b, _ := pem.Decode(der); b != nil {
		der = b.Bytes
	}
	return x509.ParseRevocationList(der)
}

// PEMPrivateKeyPKCS1 encodes an RSA key in the traditional PKCS#1 form
// ("BEGIN RSA PRIVATE KEY") that many appliances require. Other key types
// fall back to PKCS#8.
func PEMPrivateKeyPKCS1(k crypto.Signer) ([]byte, error) {
	if rk, ok := k.(*rsa.PrivateKey); ok {
		return pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(rk)}), nil
	}
	return PEMPrivateKey(k)
}
