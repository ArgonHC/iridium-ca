// Package sshca encodes OpenSSH certificates (PROTOCOL.certkeys) for host
// and user keys, signed by an Ed25519 certificate authority.
package sshca

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"math/big"
	"sort"
	"strings"
	"time"
)

// Certificate types.
const (
	UserCert = 1
	HostCert = 2
)

// DefaultUserExtensions are the permissions OpenSSH grants by default.
var DefaultUserExtensions = []string{"permit-X11-forwarding", "permit-agent-forwarding", "permit-port-forwarding", "permit-pty", "permit-user-rc"}

// AllUserExtensions lists the extensions the UI offers.
var AllUserExtensions = DefaultUserExtensions

// PublicKey is a parsed OpenSSH public key.
type PublicKey struct {
	Type    string // e.g. ssh-ed25519
	Blob    []byte // wire encoding
	Comment string
	Key     crypto.PublicKey
}

// Fingerprint returns the OpenSSH SHA256 fingerprint ("SHA256:...").
func (k PublicKey) Fingerprint() string {
	s := sha256.Sum256(k.Blob)
	return "SHA256:" + base64.RawStdEncoding.EncodeToString(s[:])
}

// Line returns "type base64 [comment]".
func (k PublicKey) Line() string {
	l := k.Type + " " + base64.StdEncoding.EncodeToString(k.Blob)
	if k.Comment != "" {
		l += " " + k.Comment
	}
	return l
}

// --- wire helpers -----------------------------------------------------------

type writer struct{ bytes.Buffer }

func (w *writer) u32(v uint32)  { var b [4]byte; binary.BigEndian.PutUint32(b[:], v); w.Write(b[:]) }
func (w *writer) u64(v uint64)  { var b [8]byte; binary.BigEndian.PutUint64(b[:], v); w.Write(b[:]) }
func (w *writer) str(b []byte)  { w.u32(uint32(len(b))); w.Write(b) }
func (w *writer) sstr(s string) { w.str([]byte(s)) }
func (w *writer) mpint(n *big.Int) {
	b := n.Bytes()
	if len(b) > 0 && b[0]&0x80 != 0 {
		b = append([]byte{0}, b...)
	}
	w.str(b)
}

type reader struct {
	b   []byte
	err error
}

func (r *reader) str() []byte {
	if r.err != nil || len(r.b) < 4 {
		r.err = errors.New("truncated key")
		return nil
	}
	n := binary.BigEndian.Uint32(r.b)
	if uint32(len(r.b)-4) < n {
		r.err = errors.New("truncated key")
		return nil
	}
	v := r.b[4 : 4+n]
	r.b = r.b[4+n:]
	return v
}

// --- public keys --------------------------------------------------------------

// ParsePublicKey parses an authorized_keys style line ("ssh-ed25519 AAAA... comment").
func ParsePublicKey(line string) (PublicKey, error) {
	f := strings.Fields(strings.TrimSpace(line))
	if len(f) < 2 {
		return PublicKey{}, errors.New("expected an OpenSSH public key such as \"ssh-ed25519 AAAA... user@host\"")
	}
	if strings.Contains(f[0], "-cert-v01@openssh.com") {
		return PublicKey{}, errors.New("this is already a certificate; paste the plain public key (*.pub)")
	}
	blob, err := base64.StdEncoding.DecodeString(f[1])
	if err != nil {
		return PublicKey{}, errors.New("the key is not valid base64")
	}
	k, err := parseBlob(blob)
	if err != nil {
		return PublicKey{}, err
	}
	if k.Type != f[0] {
		return PublicKey{}, fmt.Errorf("key type %s does not match the encoded key (%s)", f[0], k.Type)
	}
	k.Comment = strings.Join(f[2:], " ")
	return k, nil
}

func parseBlob(blob []byte) (PublicKey, error) {
	r := &reader{b: blob}
	typ := string(r.str())
	k := PublicKey{Type: typ, Blob: blob}
	switch typ {
	case "ssh-ed25519":
		pk := r.str()
		if r.err != nil || len(pk) != ed25519.PublicKeySize {
			return k, errors.New("invalid Ed25519 key")
		}
		k.Key = ed25519.PublicKey(pk)
	case "ecdsa-sha2-nistp256", "ecdsa-sha2-nistp384", "ecdsa-sha2-nistp521":
		curveName := string(r.str())
		point := r.str()
		var curve elliptic.Curve
		switch curveName {
		case "nistp256":
			curve = elliptic.P256()
		case "nistp384":
			curve = elliptic.P384()
		case "nistp521":
			curve = elliptic.P521()
		}
		if r.err != nil || curve == nil || "ecdsa-sha2-"+curveName != typ {
			return k, errors.New("invalid ECDSA key")
		}
		x, y := elliptic.Unmarshal(curve, point) //nolint:staticcheck // uncompressed point from the SSH wire format
		if x == nil {
			return k, errors.New("invalid ECDSA point")
		}
		k.Key = &ecdsa.PublicKey{Curve: curve, X: x, Y: y}
	case "ssh-rsa":
		e := new(big.Int).SetBytes(r.str())
		n := new(big.Int).SetBytes(r.str())
		if r.err != nil || !e.IsInt64() {
			return k, errors.New("invalid RSA key")
		}
		if n.BitLen() < 2048 {
			return k, fmt.Errorf("RSA keys need at least 2048 bits (this one has %d)", n.BitLen())
		}
		k.Key = &rsa.PublicKey{N: n, E: int(e.Int64())}
	case "sk-ssh-ed25519@openssh.com", "sk-ecdsa-sha2-nistp256@openssh.com":
		return k, errors.New("FIDO2 security key types are not supported yet; use an ed25519 or ecdsa key")
	default:
		return k, fmt.Errorf("unsupported key type %q", typ)
	}
	return k, nil
}

// MarshalPublicKey encodes an Ed25519 public key (the CA key) for OpenSSH.
func MarshalPublicKey(pub crypto.PublicKey, comment string) (PublicKey, error) {
	ed, ok := pub.(ed25519.PublicKey)
	if !ok {
		return PublicKey{}, errors.New("SSH CAs use Ed25519 keys")
	}
	var w writer
	w.sstr("ssh-ed25519")
	w.str(ed)
	return PublicKey{Type: "ssh-ed25519", Blob: w.Bytes(), Comment: comment, Key: ed}, nil
}

// --- certificates ---------------------------------------------------------------

// Request describes a certificate to sign.
type Request struct {
	Key             PublicKey
	Type            int // UserCert or HostCert
	KeyID           string
	Principals      []string
	ValidAfter      time.Time
	ValidBefore     time.Time
	Serial          uint64
	CriticalOptions map[string]string // force-command, source-address
	Extensions      []string          // user certificates only
}

// Certificate is a signed certificate.
type Certificate struct {
	Type   string
	Blob   []byte
	Serial uint64
}

// Line returns the certificate as it is written to *-cert.pub files.
func (c Certificate) Line(comment string) string {
	l := c.Type + " " + base64.StdEncoding.EncodeToString(c.Blob)
	if comment != "" {
		l += " " + comment
	}
	return l
}

func packStrings(list []string) []byte {
	var w writer
	for _, s := range list {
		w.sstr(s)
	}
	return w.Bytes()
}

// packOptions encodes name/data pairs sorted by name; data is itself a
// string-wrapped value (empty for flag extensions).
func packOptions(opts map[string]string) []byte {
	names := make([]string, 0, len(opts))
	for k := range opts {
		names = append(names, k)
	}
	sort.Strings(names)
	var w writer
	for _, n := range names {
		w.sstr(n)
		if v := opts[n]; v != "" {
			var inner writer
			inner.sstr(v)
			w.str(inner.Bytes())
		} else {
			w.str(nil)
		}
	}
	return w.Bytes()
}

// Sign creates an OpenSSH certificate signed by the Ed25519 CA key.
func Sign(r Request, ca crypto.Signer) (Certificate, error) {
	caPub, err := MarshalPublicKey(ca.Public(), "")
	if err != nil {
		return Certificate{}, err
	}
	if r.Type != UserCert && r.Type != HostCert {
		return Certificate{}, errors.New("certificate type must be user or host")
	}
	if len(r.Principals) == 0 {
		return Certificate{}, errors.New("at least one principal is required")
	}
	if !r.ValidBefore.After(r.ValidAfter) {
		return Certificate{}, errors.New("invalid validity period")
	}
	if r.Serial == 0 {
		var b [8]byte
		rand.Read(b[:])
		r.Serial = binary.BigEndian.Uint64(b[:]) >> 1
	}
	nonce := make([]byte, 32)
	rand.Read(nonce)
	certType := r.Key.Type + "-cert-v01@openssh.com"
	var w writer
	w.sstr(certType)
	w.str(nonce)
	// key-specific public fields: the key blob without its type string
	kr := &reader{b: r.Key.Blob}
	kr.str()
	w.Write(kr.b)
	w.u64(r.Serial)
	w.u32(uint32(r.Type))
	w.sstr(r.KeyID)
	w.str(packStrings(r.Principals))
	w.u64(uint64(r.ValidAfter.Unix()))
	w.u64(uint64(r.ValidBefore.Unix()))
	w.str(packOptions(r.CriticalOptions))
	ext := map[string]string{}
	if r.Type == UserCert {
		for _, e := range r.Extensions {
			ext[e] = ""
		}
	}
	w.str(packOptions(ext))
	w.str(nil) // reserved
	w.str(caPub.Blob)
	sig, err := ca.Sign(rand.Reader, w.Bytes(), crypto.Hash(0))
	if err != nil {
		return Certificate{}, err
	}
	var sw writer
	sw.sstr("ssh-ed25519")
	sw.str(sig)
	w.str(sw.Bytes())
	return Certificate{Type: certType, Blob: w.Bytes(), Serial: r.Serial}, nil
}
