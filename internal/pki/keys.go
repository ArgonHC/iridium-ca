// Package pki contains Iridium's X.509 logic: key handling, certificate
// profiles, SAN validation, CA and leaf issuance, CSRs, CRLs and PEM/DER
// encoding. It is storage-free and built only on crypto/x509.
package pki

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/hex"
	"errors"
	"fmt"
	"math/big"
)

// Supported key types.
const (
	KeyECP256  = "ecdsa-p256"
	KeyECP384  = "ecdsa-p384"
	KeyRSA2048 = "rsa-2048"
	KeyRSA3072 = "rsa-3072"
	KeyRSA4096 = "rsa-4096"
	KeyEd25519 = "ed25519"
)

// AllKeyTypes lists every supported key type.
var AllKeyTypes = []string{KeyECP256, KeyECP384, KeyRSA2048, KeyRSA3072, KeyRSA4096, KeyEd25519}

// KeyTypeLabel returns a human-readable label.
func KeyTypeLabel(kt string) string {
	switch kt {
	case KeyECP256:
		return "ECDSA P-256"
	case KeyECP384:
		return "ECDSA P-384"
	case KeyRSA2048:
		return "RSA 2048"
	case KeyRSA3072:
		return "RSA 3072"
	case KeyRSA4096:
		return "RSA 4096"
	case KeyEd25519:
		return "Ed25519"
	}
	return kt
}

// GenerateKey creates a new private key of the given type.
func GenerateKey(kt string) (crypto.Signer, error) {
	switch kt {
	case KeyECP256:
		return ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	case KeyECP384:
		return ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	case KeyRSA2048:
		return rsa.GenerateKey(rand.Reader, 2048)
	case KeyRSA3072:
		return rsa.GenerateKey(rand.Reader, 3072)
	case KeyRSA4096:
		return rsa.GenerateKey(rand.Reader, 4096)
	case KeyEd25519:
		_, k, err := ed25519.GenerateKey(rand.Reader)
		return k, err
	}
	return nil, fmt.Errorf("unsupported key type %q", kt)
}

// KeyTypeOf classifies a public key and enforces the key policy:
// RSA 2048-4096 with e=65537, ECDSA P-256/P-384, Ed25519.
func KeyTypeOf(pub crypto.PublicKey) (string, error) {
	switch k := pub.(type) {
	case *ecdsa.PublicKey:
		switch k.Curve {
		case elliptic.P256():
			return KeyECP256, nil
		case elliptic.P384():
			return KeyECP384, nil
		}
		return "", errors.New("unsupported elliptic curve (use P-256 or P-384)")
	case *rsa.PublicKey:
		if k.E != 65537 {
			return "", errors.New("RSA public exponent must be 65537")
		}
		switch k.N.BitLen() {
		case 2048:
			return KeyRSA2048, nil
		case 3072:
			return KeyRSA3072, nil
		case 4096:
			return KeyRSA4096, nil
		}
		return "", fmt.Errorf("unsupported RSA key size %d (use 2048, 3072 or 4096)", k.N.BitLen())
	case ed25519.PublicKey:
		return KeyEd25519, nil
	}
	return "", errors.New("unsupported public key algorithm")
}

// MarshalPrivateKey encodes a key as PKCS#8 DER.
func MarshalPrivateKey(k crypto.Signer) ([]byte, error) { return x509.MarshalPKCS8PrivateKey(k) }

// ParsePrivateKey decodes PKCS#8 DER.
func ParsePrivateKey(der []byte) (crypto.Signer, error) {
	k, err := x509.ParsePKCS8PrivateKey(der)
	if err != nil {
		return nil, err
	}
	s, ok := k.(crypto.Signer)
	if !ok {
		return nil, errors.New("private key cannot sign")
	}
	return s, nil
}

// SPKIHash returns the SHA-256 of the DER SubjectPublicKeyInfo.
func SPKIHash(pub crypto.PublicKey) ([]byte, error) {
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return nil, err
	}
	h := sha256.Sum256(der)
	return h[:], nil
}

// Fingerprint formats a hash as colon-separated upper-case hex.
func Fingerprint(b []byte) string {
	s := hex.EncodeToString(b)
	out := make([]byte, 0, len(s)*3/2)
	for i := 0; i < len(s); i += 2 {
		if i > 0 {
			out = append(out, ':')
		}
		out = append(out, s[i]-32*b2i(s[i] >= 'a'), s[i+1]-32*b2i(s[i+1] >= 'a'))
	}
	return string(out)
}

func b2i(b bool) byte {
	if b {
		return 1
	}
	return 0
}

// CertFingerprint returns the SHA-256 fingerprint of a DER certificate.
func CertFingerprint(der []byte) []byte {
	h := sha256.Sum256(der)
	return h[:]
}

// SubjectKeyID computes a key identifier per RFC 7093 method 1 (leftmost
// 160 bits of the SHA-256 hash of the subjectPublicKey bit string).
func SubjectKeyID(pub crypto.PublicKey) ([]byte, error) {
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return nil, err
	}
	var spki struct {
		Algorithm pkix.AlgorithmIdentifier
		PublicKey asn1.BitString
	}
	if _, err := asn1.Unmarshal(der, &spki); err != nil {
		return nil, err
	}
	h := sha256.Sum256(spki.PublicKey.Bytes)
	return h[:20], nil
}

// RandomSerial returns a positive 127-bit random serial number.
func RandomSerial() (*big.Int, error) {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return nil, err
	}
	b[0] &= 0x7f
	if b[0] == 0 {
		b[0] = 0x01
	}
	return new(big.Int).SetBytes(b), nil
}

// SerialHex formats a serial as lower-case hex.
func SerialHex(n *big.Int) string { return fmt.Sprintf("%x", n) }

// ParseSerialHex parses a hex serial.
func ParseSerialHex(s string) (*big.Int, bool) { return new(big.Int).SetString(s, 16) }

// SamePublicKey reports whether two public keys are identical.
func SamePublicKey(a, b crypto.PublicKey) bool {
	type equaler interface{ Equal(crypto.PublicKey) bool }
	if e, ok := a.(equaler); ok {
		return e.Equal(b)
	}
	return false
}
