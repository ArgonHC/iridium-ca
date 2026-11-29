// Package offline implements the air-gapped root CA vault used by
// "iridium offline ...". A vault is a directory, typically on encrypted
// removable media:
//
//	root.key.enc  root key, PKCS#8 under AES-256-GCM with a PBKDF2-derived key
//	root.crt      self-signed root certificate (PEM)
//	vault.json    URLs, CRL number, issued and revoked certificates
//	out/          files to carry to the online Iridium (certificates, CRLs)
package offline

import (
	"crypto"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/ArgonHC/iridium-ca/internal/keystore"
	"github.com/ArgonHC/iridium-ca/internal/pki"
)

type keyFile struct {
	KDF     keystore.KDFParams `json:"kdf"`
	Wrapped []byte             `json:"wrapped"`
}

// Issued is a CA certificate signed by the vault.
type Issued struct {
	Serial    string    `json:"serial"`
	Subject   string    `json:"subject"`
	NotAfter  time.Time `json:"not_after"`
	Signed    time.Time `json:"signed"`
	SPKI      string    `json:"spki_sha256"`
	Revoked   bool      `json:"revoked"`
	RevokedAt time.Time `json:"revoked_at"`
	Reason    int       `json:"reason"`
}

// State is vault.json.
type State struct {
	CRLURL         string    `json:"crl_url"`
	CertURL        string    `json:"cert_url"`
	CRLNumber      int64     `json:"crl_number"`
	CRLNextUpdate  time.Time `json:"crl_next_update"`
	Issued         []Issued  `json:"issued"`
	Created        time.Time `json:"created"`
	CRLValidityDay int       `json:"crl_validity_days"`
}

// Vault is an opened vault directory.
type Vault struct {
	Dir   string
	State State
	Cert  *x509.Certificate
}

// InitParams creates a vault.
type InitParams struct {
	Dir        string
	Subject    pkix.Name
	KeyType    string
	Days       int
	PathLen    int
	Passphrase string
	RepoURL    string // e.g. http://pki.example.internal
	TenantSlug string // tenant the root will be imported into (system for shared roots)
	CASlug     string // slug to use when importing the root online
	CRLDays    int
}

// Init creates a new root key, self-signed certificate and first CRL.
func Init(p InitParams) (*Vault, error) {
	if len([]rune(p.Passphrase)) < 16 {
		return nil, errors.New("the vault passphrase needs at least 16 characters")
	}
	if _, err := os.Stat(filepath.Join(p.Dir, "root.key.enc")); err == nil {
		return nil, errors.New("a vault already exists in this directory")
	}
	if p.RepoURL == "" || p.TenantSlug == "" || p.CASlug == "" {
		return nil, errors.New("--repo-url, --tenant and --slug are required (they define the CRL and AIA URLs)")
	}
	if p.CRLDays == 0 {
		p.CRLDays = 180
	}
	if err := os.MkdirAll(filepath.Join(p.Dir, "out"), 0o700); err != nil {
		return nil, err
	}
	key, err := pki.GenerateKey(p.KeyType)
	if err != nil {
		return nil, err
	}
	cert, err := pki.IssueCA(pki.CARequest{Subject: p.Subject, PublicKey: key.Public(), Days: p.Days, PathLen: p.PathLen, Signer: key}, time.Now())
	if err != nil {
		return nil, err
	}
	der, err := pki.MarshalPrivateKey(key)
	if err != nil {
		return nil, err
	}
	kdf := keystore.NewKDFParams(keystore.DefaultSlotIterations)
	kek, err := kdf.Derive(p.Passphrase)
	if err != nil {
		return nil, err
	}
	wrapped, err := keystore.Encrypt(kek, der, []byte("iridium/offline-root/v1"))
	if err != nil {
		return nil, err
	}
	base := strings.TrimRight(p.RepoURL, "/")
	v := &Vault{Dir: p.Dir, Cert: cert, State: State{
		CRLURL:  fmt.Sprintf("%s/crl/%s/%s.crl", base, p.TenantSlug, p.CASlug),
		CertURL: fmt.Sprintf("%s/ca/%s/%s.crt", base, p.TenantSlug, p.CASlug),
		Created: time.Now().UTC(), CRLValidityDay: p.CRLDays,
	}}
	kb, _ := json.MarshalIndent(keyFile{KDF: kdf, Wrapped: wrapped}, "", "  ")
	if err := os.WriteFile(filepath.Join(p.Dir, "root.key.enc"), kb, 0o600); err != nil {
		return nil, err
	}
	if err := os.WriteFile(filepath.Join(p.Dir, "root.crt"), pki.PEMCert(cert.Raw), 0o644); err != nil {
		return nil, err
	}
	if err := os.WriteFile(filepath.Join(p.Dir, "out", "root.crt"), pki.PEMCert(cert.Raw), 0o644); err != nil {
		return nil, err
	}
	if err := v.signCRL(key); err != nil {
		return nil, err
	}
	return v, nil
}

// Open loads a vault.
func Open(dir string) (*Vault, error) {
	b, err := os.ReadFile(filepath.Join(dir, "root.crt"))
	if err != nil {
		return nil, fmt.Errorf("no vault in %s: %w", dir, err)
	}
	certs, err := pki.ParseCerts(b)
	if err != nil {
		return nil, err
	}
	v := &Vault{Dir: dir, Cert: certs[0]}
	sb, err := os.ReadFile(filepath.Join(dir, "vault.json"))
	if err != nil {
		return nil, err
	}
	if err := json.Unmarshal(sb, &v.State); err != nil {
		return nil, err
	}
	return v, nil
}

func (v *Vault) unlock(pass string) (crypto.Signer, error) {
	b, err := os.ReadFile(filepath.Join(v.Dir, "root.key.enc"))
	if err != nil {
		return nil, err
	}
	var kf keyFile
	if err := json.Unmarshal(b, &kf); err != nil {
		return nil, err
	}
	kek, err := kf.KDF.Derive(pass)
	if err != nil {
		return nil, err
	}
	der, err := keystore.Decrypt(kek, kf.Wrapped, []byte("iridium/offline-root/v1"))
	if err != nil {
		return nil, errors.New("wrong vault passphrase")
	}
	k, err := pki.ParsePrivateKey(der)
	if err != nil {
		return nil, err
	}
	if !pki.SamePublicKey(k.Public(), v.Cert.PublicKey) {
		return nil, errors.New("root key does not match root.crt")
	}
	return k, nil
}

func (v *Vault) save() error {
	b, _ := json.MarshalIndent(v.State, "", "  ")
	tmp := filepath.Join(v.Dir, "vault.json.tmp")
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, filepath.Join(v.Dir, "vault.json"))
}

// DescribeCSR returns human-readable CSR details incl. the SPKI fingerprint.
func DescribeCSR(data []byte) (string, error) {
	csr, err := pki.ParseCSR(data)
	if err != nil {
		return "", err
	}
	kt, err := pki.KeyTypeOf(csr.PublicKey)
	if err != nil {
		return "", err
	}
	spki, _ := pki.SPKIHash(csr.PublicKey)
	return fmt.Sprintf("Subject:            %s\nKey type:           %s\nSPKI SHA-256:       %s\nRequested names:    %v\n(Extensions requested in the CSR are ignored; the vault applies its own CA profile.)\n",
		csr.Subject, pki.KeyTypeLabel(kt), pki.Fingerprint(spki), pki.CSRSANs(csr)), nil
}

// SignParams signs a subordinate CA CSR.
type SignParams struct {
	CSR        []byte
	Passphrase string
	Days       int
	PathLen    int
	PermitDNS  []string
	PermitIP   []string
	OutName    string
}

// Sign issues a subordinate CA certificate and writes it to out/.
func (v *Vault) Sign(p SignParams) (*x509.Certificate, string, error) {
	csr, err := pki.ParseCSR(p.CSR)
	if err != nil {
		return nil, "", err
	}
	key, err := v.unlock(p.Passphrase)
	if err != nil {
		return nil, "", err
	}
	for _, c := range p.PermitIP {
		if _, _, err := net.ParseCIDR(c); err != nil {
			return nil, "", fmt.Errorf("invalid CIDR %q", c)
		}
	}
	var nc *pki.NameConstraints
	if len(p.PermitDNS) > 0 || len(p.PermitIP) > 0 {
		nc = &pki.NameConstraints{DNS: p.PermitDNS, IPs: p.PermitIP}
	}
	cert, err := pki.IssueCA(pki.CARequest{Subject: csr.Subject, PublicKey: csr.PublicKey, Days: p.Days, PathLen: p.PathLen, NameConstraints: nc,
		Parent: v.Cert, Signer: key, CRLURL: v.State.CRLURL, IssuerURL: v.State.CertURL}, time.Now())
	if err != nil {
		return nil, "", err
	}
	spki, _ := pki.SPKIHash(cert.PublicKey)
	v.State.Issued = append(v.State.Issued, Issued{Serial: pki.SerialHex(cert.SerialNumber), Subject: cert.Subject.String(),
		NotAfter: cert.NotAfter, Signed: time.Now().UTC(), SPKI: pki.Fingerprint(spki)})
	if err := v.save(); err != nil {
		return nil, "", err
	}
	name := p.OutName
	if name == "" {
		name = "issued-" + pki.SerialHex(cert.SerialNumber)[:12] + ".crt"
	}
	out := filepath.Join(v.Dir, "out", filepath.Base(name))
	if err := os.WriteFile(out, pki.PEMCerts(cert.Raw, v.Cert.Raw), 0o644); err != nil {
		return nil, "", err
	}
	return cert, out, nil
}

// Revoke marks an issued CA certificate as revoked and signs a new CRL.
func (v *Vault) Revoke(serial string, reason int, pass string) error {
	if !pki.ValidReason(reason, true) {
		return errors.New("invalid reason code")
	}
	key, err := v.unlock(pass)
	if err != nil {
		return err
	}
	found := false
	for i := range v.State.Issued {
		if strings.EqualFold(v.State.Issued[i].Serial, strings.TrimPrefix(serial, "0x")) {
			v.State.Issued[i].Revoked, v.State.Issued[i].RevokedAt, v.State.Issued[i].Reason = true, time.Now().UTC(), reason
			found = true
		}
	}
	if !found {
		return fmt.Errorf("serial %s was not issued by this vault", serial)
	}
	return v.signCRL(key)
}

// CRL signs a fresh root CRL valid for days.
func (v *Vault) CRL(pass string, days int) error {
	key, err := v.unlock(pass)
	if err != nil {
		return err
	}
	if days > 0 {
		v.State.CRLValidityDay = days
	}
	return v.signCRL(key)
}

func (v *Vault) signCRL(key crypto.Signer) error {
	now := time.Now()
	var entries []pki.RevokedEntry
	for _, is := range v.State.Issued {
		if is.Revoked && is.NotAfter.After(now) {
			n, _ := pki.ParseSerialHex(is.Serial)
			entries = append(entries, pki.RevokedEntry{Serial: n, RevokedAt: is.RevokedAt, Reason: is.Reason})
		}
	}
	num := now.Unix()
	if num <= v.State.CRLNumber {
		num = v.State.CRLNumber + 1
	}
	next := now.AddDate(0, 0, v.State.CRLValidityDay)
	der, err := pki.BuildCRL(v.Cert, key, entries, big.NewInt(num), now, next)
	if err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(v.Dir, "out", "root.crl"), pki.PEMCRL(der), 0o644); err != nil {
		return err
	}
	v.State.CRLNumber, v.State.CRLNextUpdate = num, next.UTC()
	return v.save()
}
