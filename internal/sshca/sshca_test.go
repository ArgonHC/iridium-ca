package sshca

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/binary"
	"math/big"
	"strings"
	"testing"
	"time"
)

// parseCert walks an Ed25519-key certificate and verifies the CA signature.
func parseCert(t *testing.T, blob []byte, keyFields int) (typ uint32, principals []string, crit, ext []byte) {
	t.Helper()
	r := &reader{b: blob}
	r.str() // cert type
	r.str() // nonce
	for i := 0; i < keyFields; i++ {
		r.str()
	}
	if len(r.b) < 12 {
		t.Fatal("truncated")
	}
	r.b = r.b[8:] // serial
	typ = binary.BigEndian.Uint32(r.b)
	r.b = r.b[4:]
	r.str() // key id
	pr := &reader{b: r.str()}
	for len(pr.b) > 0 {
		principals = append(principals, string(pr.str()))
	}
	r.b = r.b[16:] // validity
	crit, ext = r.str(), r.str()
	r.str() // reserved
	caBlob := r.str()
	signed := blob[:len(blob)-len(r.b)]
	sigBlob := r.str()
	if r.err != nil || len(r.b) != 0 {
		t.Fatalf("parse: %v, %d trailing bytes", r.err, len(r.b))
	}
	cr := &reader{b: caBlob}
	if string(cr.str()) != "ssh-ed25519" {
		t.Fatal("CA key type")
	}
	caPub := cr.str()
	sr := &reader{b: sigBlob}
	if string(sr.str()) != "ssh-ed25519" || !ed25519.Verify(caPub, signed, sr.str()) {
		t.Fatal("CA signature does not verify")
	}
	return
}

func TestSignAndParse(t *testing.T) {
	_, caKey, _ := ed25519.GenerateKey(rand.Reader)
	now := time.Now()
	edPub, _, _ := ed25519.GenerateKey(rand.Reader)
	k, err := MarshalPublicKey(edPub, "host@test")
	if err != nil {
		t.Fatal(err)
	}
	back, err := ParsePublicKey(k.Line())
	if err != nil || back.Fingerprint() != k.Fingerprint() || !strings.HasPrefix(k.Fingerprint(), "SHA256:") {
		t.Fatal("public key round trip", err)
	}
	cert, err := Sign(Request{Key: k, Type: HostCert, KeyID: "web", Principals: []string{"web.example", "web"}, ValidAfter: now, ValidBefore: now.Add(time.Hour)}, caKey)
	if err != nil {
		t.Fatal(err)
	}
	typ, pr, crit, ext := parseCert(t, cert.Blob, 1)
	if typ != HostCert || strings.Join(pr, ",") != "web.example,web" || len(crit) != 0 || len(ext) != 0 {
		t.Fatalf("host cert fields: %d %v", typ, pr)
	}
	if !strings.HasPrefix(cert.Line("c"), "ssh-ed25519-cert-v01@openssh.com AAAA") {
		t.Fatal("line")
	}
	user, err := Sign(Request{Key: k, Type: UserCert, KeyID: "alice", Principals: []string{"alice"}, ValidAfter: now, ValidBefore: now.Add(time.Hour),
		CriticalOptions: map[string]string{"source-address": "10.0.0.0/8"}, Extensions: DefaultUserExtensions}, caKey)
	if err != nil {
		t.Fatal(err)
	}
	_, _, crit, ext = parseCert(t, user.Blob, 1)
	if !strings.Contains(string(crit), "source-address") || !strings.Contains(string(ext), "permit-pty") {
		t.Fatal("user options/extensions")
	}
	// ECDSA and RSA subject keys parse and sign
	ec, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	rk, _ := rsa.GenerateKey(rand.Reader, 2048)
	for _, line := range []string{marshalForTest(t, &ec.PublicKey), marshalForTest(t, &rk.PublicKey)} {
		pk, err := ParsePublicKey(line)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := Sign(Request{Key: pk, Type: HostCert, Principals: []string{"x"}, ValidAfter: now, ValidBefore: now.Add(time.Hour)}, caKey); err != nil {
			t.Fatal(err)
		}
	}
	for _, bad := range []string{"", "ssh-ed25519", "ssh-dss AAAAB3NzaC1kc3MAAACBAP", "ssh-ed25519-cert-v01@openssh.com " + strings.Fields(cert.Line(""))[1]} {
		if _, err := ParsePublicKey(bad); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
}

// marshalForTest encodes ECDSA/RSA public keys in OpenSSH wire format.
func marshalForTest(t *testing.T, pub any) string {
	t.Helper()
	var w writer
	switch k := pub.(type) {
	case *ecdsa.PublicKey:
		w.sstr("ecdsa-sha2-nistp256")
		w.sstr("nistp256")
		w.str(elliptic.Marshal(elliptic.P256(), k.X, k.Y)) //nolint:staticcheck // wire format
		return "ecdsa-sha2-nistp256 " + b64(w.Bytes())
	case *rsa.PublicKey:
		w.sstr("ssh-rsa")
		w.mpint(bigInt(k.E))
		w.mpint(k.N)
		return "ssh-rsa " + b64(w.Bytes())
	}
	t.Fatal("unsupported")
	return ""
}

func b64(b []byte) string { return base64.StdEncoding.EncodeToString(b) }

func bigInt(n int) *big.Int { return big.NewInt(int64(n)) }
