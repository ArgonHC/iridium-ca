package pki

import (
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
	"fmt"
	"net"
	"strings"
	"unicode/utf8"
)

// SubjectFields are the optional distinguished-name attributes of a
// certificate besides the common name.
type SubjectFields struct {
	Country      string `json:"country,omitempty"`  // C, two letters (ISO 3166)
	Province     string `json:"province,omitempty"` // ST
	Locality     string `json:"locality,omitempty"` // L
	Organization string `json:"organization,omitempty"`
	OrgUnit      string `json:"org_unit,omitempty"` // OU
}

// Empty reports whether no field is set.
func (s SubjectFields) Empty() bool {
	return s.Country == "" && s.Province == "" && s.Locality == "" && s.Organization == "" && s.OrgUnit == ""
}

// Clean trims the fields and upper-cases the country.
func (s SubjectFields) Clean() SubjectFields {
	s.Country = strings.ToUpper(strings.TrimSpace(s.Country))
	s.Province, s.Locality = strings.TrimSpace(s.Province), strings.TrimSpace(s.Locality)
	s.Organization, s.OrgUnit = strings.TrimSpace(s.Organization), strings.TrimSpace(s.OrgUnit)
	return s
}

// Merge fills empty fields from defaults.
func (s SubjectFields) Merge(def SubjectFields) SubjectFields {
	if s.Country == "" {
		s.Country = def.Country
	}
	if s.Province == "" {
		s.Province = def.Province
	}
	if s.Locality == "" {
		s.Locality = def.Locality
	}
	if s.Organization == "" {
		s.Organization = def.Organization
	}
	if s.OrgUnit == "" {
		s.OrgUnit = def.OrgUnit
	}
	return s
}

// Validate checks lengths (RFC 5280 upper bounds) and the country code.
func (s SubjectFields) Validate() error {
	s = s.Clean()
	if s.Country != "" {
		if len(s.Country) != 2 || s.Country[0] < 'A' || s.Country[0] > 'Z' || s.Country[1] < 'A' || s.Country[1] > 'Z' {
			return errors.New("country must be a two-letter ISO 3166 code such as DE, AT, CH or US")
		}
	}
	for name, v := range map[string]string{"state/province": s.Province, "locality": s.Locality} {
		if utf8.RuneCountInString(v) > 128 {
			return fmt.Errorf("%s is longer than 128 characters", name)
		}
	}
	for name, v := range map[string]string{"organization": s.Organization, "organizational unit": s.OrgUnit} {
		if utf8.RuneCountInString(v) > 64 {
			return fmt.Errorf("%s is longer than 64 characters", name)
		}
	}
	return nil
}

// FromName extracts the fields from a parsed name (e.g. a CSR subject).
func FromName(n pkix.Name) SubjectFields {
	first := func(l []string) string {
		if len(l) > 0 {
			return l[0]
		}
		return ""
	}
	return SubjectFields{Country: first(n.Country), Province: first(n.Province), Locality: first(n.Locality),
		Organization: first(n.Organization), OrgUnit: first(n.OrganizationalUnit)}.Clean()
}

// Name builds the distinguished name.
func (s SubjectFields) Name(cn string) pkix.Name {
	s = s.Clean()
	n := pkix.Name{CommonName: cn}
	if s.Country != "" {
		n.Country = []string{s.Country}
	}
	if s.Province != "" {
		n.Province = []string{s.Province}
	}
	if s.Locality != "" {
		n.Locality = []string{s.Locality}
	}
	if s.Organization != "" {
		n.Organization = []string{s.Organization}
	}
	if s.OrgUnit != "" {
		n.OrganizationalUnit = []string{s.OrgUnit}
	}
	return n
}

// Extended key usages beyond server and client authentication. Code
// signing is deliberately not offered.
var (
	oidEKUKDC             = asn1.ObjectIdentifier{1, 3, 6, 1, 5, 2, 3, 5}
	oidEKUSmartcardLogon  = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 311, 20, 2, 2}
	oidEKURDP             = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 311, 54, 1, 2}
	oidEKUIKEIntermediate = asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 8, 2, 2}
	oidUPN                = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 311, 20, 2, 3}
	oidSAN                = asn1.ObjectIdentifier{2, 5, 29, 17}
)

// ExtraEKU describes an optional extended key usage.
type ExtraEKU struct {
	ID, Label string
	std       x509.ExtKeyUsage
	oid       asn1.ObjectIdentifier
}

// ExtraEKUs lists the selectable extended key usages.
var ExtraEKUs = []ExtraEKU{
	{ID: "emailProtection", Label: "E-mail protection (S/MIME)", std: x509.ExtKeyUsageEmailProtection},
	{ID: "ipsecIKE", Label: "IPsec IKE intermediate (VPN gateways, strongSwan, Windows IKEv2)", oid: oidEKUIKEIntermediate},
	{ID: "kdc", Label: "Kerberos KDC authentication (domain controllers)", oid: oidEKUKDC},
	{ID: "smartcardLogon", Label: "Smart card logon (Windows)", oid: oidEKUSmartcardLogon},
	{ID: "rdp", Label: "Remote Desktop authentication (Windows RDP)", oid: oidEKURDP},
	{ID: "ocspSigning", Label: "OCSP signing (external OCSP responders)", std: x509.ExtKeyUsageOCSPSigning},
	{ID: "timeStamping", Label: "Time stamping (RFC 3161 servers)", std: x509.ExtKeyUsageTimeStamping},
}

func extraEKU(id string) (ExtraEKU, bool) {
	for _, e := range ExtraEKUs {
		if e.ID == id {
			return e, true
		}
	}
	return ExtraEKU{}, false
}

// marshalSAN builds a subjectAltName extension including otherName UPNs,
// which crypto/x509 cannot express on its own.
func marshalSAN(s SANs, critical bool) (pkixExt pkix.Extension, err error) {
	var raw []asn1.RawValue
	for _, e := range s.Emails {
		raw = append(raw, asn1.RawValue{Tag: 1, Class: asn1.ClassContextSpecific, Bytes: []byte(e)})
	}
	for _, d := range s.DNS {
		raw = append(raw, asn1.RawValue{Tag: 2, Class: asn1.ClassContextSpecific, Bytes: []byte(d)})
	}
	for _, u := range s.URIs {
		raw = append(raw, asn1.RawValue{Tag: 6, Class: asn1.ClassContextSpecific, Bytes: []byte(u.String())})
	}
	for _, ip := range s.IPs {
		b := ip.To4()
		if b == nil {
			b = ip.To16()
		}
		raw = append(raw, asn1.RawValue{Tag: 7, Class: asn1.ClassContextSpecific, Bytes: append([]byte(nil), b...)})
	}
	for _, upn := range s.UPNs {
		val, err := asn1.MarshalWithParams(upn, "utf8")
		if err != nil {
			return pkixExt, err
		}
		oid, err := asn1.Marshal(oidUPN)
		if err != nil {
			return pkixExt, err
		}
		// otherName ::= [0] IMPLICIT SEQUENCE { type-id OID, value [0] EXPLICIT ANY }
		explicit, err := asn1.Marshal(asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 0, IsCompound: true, Bytes: val})
		if err != nil {
			return pkixExt, err
		}
		raw = append(raw, asn1.RawValue{Tag: 0, Class: asn1.ClassContextSpecific, IsCompound: true, Bytes: append(oid, explicit...)})
	}
	b, err := asn1.Marshal(raw)
	return pkix.Extension{Id: oidSAN, Critical: critical, Value: b}, err
}

// UPNsFromCert extracts user principal names from a certificate.
func UPNsFromCert(c *x509.Certificate) []string {
	var out []string
	for _, ext := range c.Extensions {
		if !ext.Id.Equal(oidSAN) {
			continue
		}
		var names []asn1.RawValue
		if _, err := asn1.Unmarshal(ext.Value, &names); err != nil {
			return nil
		}
		for _, n := range names {
			if n.Tag != 0 || n.Class != asn1.ClassContextSpecific {
				continue
			}
			var oid asn1.ObjectIdentifier
			rest, err := asn1.Unmarshal(n.Bytes, &oid)
			if err != nil || !oid.Equal(oidUPN) {
				continue
			}
			var wrapper asn1.RawValue
			if _, err := asn1.Unmarshal(rest, &wrapper); err != nil || wrapper.Tag != 0 {
				continue
			}
			var v string
			if _, err := asn1.UnmarshalWithParams(wrapper.Bytes, &v, "utf8"); err == nil {
				out = append(out, v)
			}
		}
	}
	return out
}

var _ = net.IP{}
