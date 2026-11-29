// Package keystore implements Iridium's key hierarchy:
//
//	passphrase --PBKDF2--> slot KEK --+
//	recovery key --HKDF--> slot KEK --+--unwrap--> master key (memory only)
//	credential --HKDF----> slot KEK --+                 |
//	                                                    v unwrap
//	                                         tenant DEK (per tenant)
//	                                                    | AES-256-GCM, AAD bound
//	                                                    v
//	                                         CA private keys (PKCS#8)
//
// Only standard primitives from the Go standard library are used
// (crypto/aes, crypto/cipher GCM, crypto/pbkdf2, crypto/hkdf, crypto/rand).
package keystore

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base32"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"
)

var magic = []byte("IRK1")

// ErrSealed is returned when key material is requested while sealed.
var ErrSealed = errors.New("keystore: sealed")

// ErrDecrypt is returned for a wrong key or tampered ciphertext.
var ErrDecrypt = errors.New("keystore: decryption failed (wrong secret or tampered data)")

// Encrypt seals plaintext with a 256-bit key using AES-256-GCM and a random
// 96-bit nonce. The output is "IRK1" || nonce || ciphertext+tag.
func Encrypt(key, plaintext, aad []byte) ([]byte, error) {
	if len(key) != 32 {
		return nil, errors.New("keystore: key must be 32 bytes")
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	out := append([]byte{}, magic...)
	out = append(out, nonce...)
	return gcm.Seal(out, nonce, plaintext, aad), nil
}

// Decrypt reverses Encrypt.
func Decrypt(key, blob, aad []byte) ([]byte, error) {
	if len(key) != 32 {
		return nil, errors.New("keystore: key must be 32 bytes")
	}
	if len(blob) < len(magic)+12+16 || !bytes.Equal(blob[:4], magic) {
		return nil, errors.New("keystore: unknown envelope format")
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	nonce := blob[4 : 4+gcm.NonceSize()]
	pt, err := gcm.Open(nil, nonce, blob[4+gcm.NonceSize():], aad)
	if err != nil {
		return nil, ErrDecrypt
	}
	return pt, nil
}

// RandomKey returns 32 random bytes.
func RandomKey() []byte {
	k := make([]byte, 32)
	if _, err := rand.Read(k); err != nil {
		panic(err)
	}
	return k
}

// RandomID returns a random 128-bit hex identifier.
func RandomID() string {
	b := make([]byte, 16)
	rand.Read(b)
	return hex.EncodeToString(b)
}

// KDFParams describes a password-based key derivation.
type KDFParams struct {
	Alg  string `json:"alg"` // "pbkdf2-sha256"
	Iter int    `json:"iter"`
	Salt []byte `json:"salt"`
}

// DefaultSlotIterations is the PBKDF2-HMAC-SHA256 work factor for key slots.
// Unlocking happens rarely, so it is set well above the OWASP minimum.
const DefaultSlotIterations = 1_000_000

// NewKDFParams returns fresh parameters with a random 16-byte salt.
func NewKDFParams(iter int) KDFParams {
	salt := make([]byte, 16)
	rand.Read(salt)
	return KDFParams{Alg: "pbkdf2-sha256", Iter: iter, Salt: salt}
}

// Derive returns a 32-byte key from secret.
func (p KDFParams) Derive(secret string) ([]byte, error) {
	if p.Alg != "pbkdf2-sha256" {
		return nil, fmt.Errorf("keystore: unsupported KDF %q", p.Alg)
	}
	if p.Iter < 100_000 || len(p.Salt) < 16 {
		return nil, errors.New("keystore: KDF parameters too weak")
	}
	return pbkdf2.Key(sha256.New, secret, p.Salt, p.Iter, 32)
}

// Slot kinds.
const (
	SlotPassphrase = "passphrase"
	SlotRecovery   = "recovery"
	SlotCredential = "credential"
)

// Slot wraps the master key under one unlock secret.
type Slot struct {
	ID      string     `json:"id"`
	Kind    string     `json:"kind"`
	Label   string     `json:"label"`
	KDF     *KDFParams `json:"kdf,omitempty"`
	Wrapped []byte     `json:"wrapped"`
	MKID    string     `json:"mk_id"`
	Created time.Time  `json:"created"`
}

func slotAAD(mkID string) []byte { return []byte("iridium/mk/v1|" + mkID) }

func rawSlotKey(kind string, secret []byte) ([]byte, error) {
	return hkdf.Key(sha256.New, secret, nil, "iridium/slot/"+kind+"/v1", 32)
}

// NewPassphraseSlot wraps mk under a passphrase.
func NewPassphraseSlot(mk []byte, mkID, label, passphrase string, iter int) (Slot, error) {
	p := NewKDFParams(iter)
	kek, err := p.Derive(passphrase)
	if err != nil {
		return Slot{}, err
	}
	w, err := Encrypt(kek, mk, slotAAD(mkID))
	if err != nil {
		return Slot{}, err
	}
	return Slot{ID: RandomID()[:12], Kind: SlotPassphrase, Label: label, KDF: &p, Wrapped: w, MKID: mkID, Created: time.Now().UTC()}, nil
}

// NewRawSlot wraps mk under a high-entropy secret (recovery key or credential).
func NewRawSlot(mk []byte, mkID, kind, label string, secret []byte) (Slot, error) {
	if len(secret) < 32 {
		return Slot{}, errors.New("keystore: raw slot secret must be at least 32 bytes")
	}
	kek, err := rawSlotKey(kind, secret)
	if err != nil {
		return Slot{}, err
	}
	w, err := Encrypt(kek, mk, slotAAD(mkID))
	if err != nil {
		return Slot{}, err
	}
	return Slot{ID: RandomID()[:12], Kind: kind, Label: label, Wrapped: w, MKID: mkID, Created: time.Now().UTC()}, nil
}

// UnwrapPassphrase returns the master key if passphrase is correct.
func (s Slot) UnwrapPassphrase(passphrase string) ([]byte, error) {
	if s.Kind != SlotPassphrase || s.KDF == nil {
		return nil, errors.New("keystore: not a passphrase slot")
	}
	kek, err := s.KDF.Derive(passphrase)
	if err != nil {
		return nil, err
	}
	return Decrypt(kek, s.Wrapped, slotAAD(s.MKID))
}

// UnwrapRaw returns the master key for a recovery or credential slot.
func (s Slot) UnwrapRaw(secret []byte) ([]byte, error) {
	if s.Kind == SlotPassphrase {
		return nil, errors.New("keystore: not a raw slot")
	}
	kek, err := rawSlotKey(s.Kind, secret)
	if err != nil {
		return nil, err
	}
	return Decrypt(kek, s.Wrapped, slotAAD(s.MKID))
}

var b32 = base32.StdEncoding.WithPadding(base32.NoPadding)

// FormatRecoveryKey renders a 32-byte key as grouped base32 for printing.
func FormatRecoveryKey(k []byte) string {
	s := b32.EncodeToString(k)
	var parts []string
	for len(s) > 4 {
		parts = append(parts, s[:4])
		s = s[4:]
	}
	parts = append(parts, s)
	return strings.Join(parts, "-")
}

// ParseRecoveryKey reverses FormatRecoveryKey (case and separators ignored).
func ParseRecoveryKey(s string) ([]byte, error) {
	clean := strings.ToUpper(strings.NewReplacer("-", "", " ", "", "\n", "").Replace(s))
	k, err := b32.DecodeString(clean)
	if err != nil || len(k) != 32 {
		return nil, errors.New("keystore: malformed recovery key")
	}
	return k, nil
}

// Manager holds the unsealed master key in memory.
type Manager struct {
	mu   sync.RWMutex
	mk   []byte
	mkID string
	at   time.Time
}

// Unsealed reports whether the master key is loaded.
func (m *Manager) Unsealed() bool {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.mk != nil
}

// UnsealedAt returns when the store was unsealed.
func (m *Manager) UnsealedAt() time.Time {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.at
}

// Load installs the master key.
func (m *Manager) Load(mk []byte, mkID string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.mk = append([]byte{}, mk...)
	m.mkID = mkID
	m.at = time.Now()
}

// Seal wipes the master key from memory (best effort; see the docs on
// garbage-collector copies).
func (m *Manager) Seal() {
	m.mu.Lock()
	defer m.mu.Unlock()
	for i := range m.mk {
		m.mk[i] = 0
	}
	m.mk = nil
}

// MKID returns the active master key id.
func (m *Manager) MKID() string {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.mkID
}

// WithMK runs fn with the master key. It returns ErrSealed if sealed.
func (m *Manager) WithMK(fn func(mk []byte) error) error {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if m.mk == nil {
		return ErrSealed
	}
	return fn(m.mk)
}

// TenantKeyAAD binds a wrapped tenant DEK to its tenant and version.
func TenantKeyAAD(tenantID string, version int) []byte {
	return []byte(fmt.Sprintf("iridium/tenant-dek/v1|%s|%d", tenantID, version))
}

// CAKeyAAD binds an encrypted CA key to its tenant and key id.
func CAKeyAAD(tenantID, keyID string) []byte {
	return []byte("iridium/ca-key/v1|" + tenantID + "|" + keyID)
}

// SubKey derives a purpose-specific 32-byte key from a root secret.
func SubKey(root []byte, purpose string) []byte {
	k, err := hkdf.Key(sha256.New, root, nil, "iridium/"+purpose+"/v1", 32)
	if err != nil {
		panic(err)
	}
	return k
}
