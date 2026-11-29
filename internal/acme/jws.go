// Package acme implements an RFC 8555 ACME server with External Account
// Binding, HTTP-01 and DNS-01 challenges. JWS/JWK handling (RFC 7515/7517/
// 7638) is built on the Go standard library.
package acme

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
)

var b64 = base64.RawURLEncoding

type jwsFlat struct {
	Protected string `json:"protected"`
	Payload   string `json:"payload"`
	Signature string `json:"signature"`
}

type jwsHeader struct {
	Alg   string          `json:"alg"`
	Nonce string          `json:"nonce"`
	URL   string          `json:"url"`
	JWK   json.RawMessage `json:"jwk,omitempty"`
	Kid   string          `json:"kid,omitempty"`
}

type jwk struct {
	Kty string `json:"kty"`
	Crv string `json:"crv,omitempty"`
	X   string `json:"x,omitempty"`
	Y   string `json:"y,omitempty"`
	N   string `json:"n,omitempty"`
	E   string `json:"e,omitempty"`
}

func parseJWS(body []byte) (*jwsFlat, *jwsHeader, []byte, error) {
	var f jwsFlat
	dec := json.NewDecoder(bytesReader(body))
	if err := dec.Decode(&f); err != nil {
		return nil, nil, nil, errors.New("request is not a flattened JWS")
	}
	if f.Protected == "" || f.Signature == "" {
		return nil, nil, nil, errors.New("JWS lacks protected header or signature")
	}
	hb, err := b64.DecodeString(f.Protected)
	if err != nil {
		return nil, nil, nil, errors.New("protected header is not base64url")
	}
	var h jwsHeader
	if err := json.Unmarshal(hb, &h); err != nil {
		return nil, nil, nil, errors.New("protected header is not JSON")
	}
	payload, err := b64.DecodeString(f.Payload)
	if err != nil {
		return nil, nil, nil, errors.New("payload is not base64url")
	}
	return &f, &h, payload, nil
}

// parseJWK decodes a public JWK and enforces the key policy.
func parseJWK(raw json.RawMessage) (crypto.PublicKey, error) {
	var k jwk
	if err := json.Unmarshal(raw, &k); err != nil {
		return nil, errors.New("invalid JWK")
	}
	switch k.Kty {
	case "EC":
		var curve elliptic.Curve
		var size int
		switch k.Crv {
		case "P-256":
			curve, size = elliptic.P256(), 32
		case "P-384":
			curve, size = elliptic.P384(), 48
		default:
			return nil, fmt.Errorf("unsupported curve %q", k.Crv)
		}
		x, err1 := b64.DecodeString(k.X)
		y, err2 := b64.DecodeString(k.Y)
		if err1 != nil || err2 != nil || len(x) != size || len(y) != size {
			return nil, errors.New("invalid EC coordinates")
		}
		pub := &ecdsa.PublicKey{Curve: curve, X: new(big.Int).SetBytes(x), Y: new(big.Int).SetBytes(y)}
		if !curve.IsOnCurve(pub.X, pub.Y) {
			return nil, errors.New("EC point is not on the curve")
		}
		return pub, nil
	case "RSA":
		n, err1 := b64.DecodeString(k.N)
		e, err2 := b64.DecodeString(k.E)
		if err1 != nil || err2 != nil || len(e) > 4 {
			return nil, errors.New("invalid RSA key")
		}
		pub := &rsa.PublicKey{N: new(big.Int).SetBytes(n), E: int(new(big.Int).SetBytes(e).Int64())}
		if pub.N.BitLen() < 2048 || pub.N.BitLen() > 8192 || pub.E < 3 || pub.E%2 == 0 {
			return nil, errors.New("RSA account keys need 2048-8192 bits")
		}
		return pub, nil
	case "OKP":
		x, err := b64.DecodeString(k.X)
		if k.Crv != "Ed25519" || err != nil || len(x) != ed25519.PublicKeySize {
			return nil, errors.New("unsupported OKP key")
		}
		return ed25519.PublicKey(x), nil
	}
	return nil, fmt.Errorf("unsupported key type %q", k.Kty)
}

func padBytes(b []byte, n int) []byte {
	if len(b) >= n {
		return b
	}
	out := make([]byte, n)
	copy(out[n-len(b):], b)
	return out
}

// thumbprint computes the RFC 7638 JWK thumbprint (SHA-256, base64url).
func thumbprint(pub crypto.PublicKey) (string, error) {
	var canonical string
	switch k := pub.(type) {
	case *ecdsa.PublicKey:
		size := (k.Curve.Params().BitSize + 7) / 8
		canonical = fmt.Sprintf(`{"crv":%q,"kty":"EC","x":%q,"y":%q}`, k.Curve.Params().Name,
			b64.EncodeToString(padBytes(k.X.Bytes(), size)), b64.EncodeToString(padBytes(k.Y.Bytes(), size)))
	case *rsa.PublicKey:
		canonical = fmt.Sprintf(`{"e":%q,"kty":"RSA","n":%q}`, b64.EncodeToString(big.NewInt(int64(k.E)).Bytes()), b64.EncodeToString(k.N.Bytes()))
	case ed25519.PublicKey:
		canonical = fmt.Sprintf(`{"crv":"Ed25519","kty":"OKP","x":%q}`, b64.EncodeToString(k))
	default:
		return "", errors.New("unsupported key")
	}
	h := sha256.Sum256([]byte(canonical))
	return b64.EncodeToString(h[:]), nil
}

// verifyJWS checks the signature of f with pub, enforcing alg/key agreement.
func verifyJWS(f *jwsFlat, alg string, pub crypto.PublicKey) error {
	sig, err := b64.DecodeString(f.Signature)
	if err != nil {
		return errors.New("signature is not base64url")
	}
	input := []byte(f.Protected + "." + f.Payload)
	switch k := pub.(type) {
	case *ecdsa.PublicKey:
		var digest []byte
		var size int
		switch {
		case alg == "ES256" && k.Curve == elliptic.P256():
			h := sha256.Sum256(input)
			digest, size = h[:], 32
		case alg == "ES384" && k.Curve == elliptic.P384():
			h := sha512.Sum384(input)
			digest, size = h[:], 48
		default:
			return fmt.Errorf("algorithm %s does not match the EC key", alg)
		}
		if len(sig) != 2*size {
			return errors.New("bad ECDSA signature length")
		}
		r, s := new(big.Int).SetBytes(sig[:size]), new(big.Int).SetBytes(sig[size:])
		if !ecdsa.Verify(k, digest, r, s) {
			return errors.New("signature verification failed")
		}
		return nil
	case *rsa.PublicKey:
		if alg != "RS256" {
			return fmt.Errorf("algorithm %s does not match the RSA key", alg)
		}
		h := sha256.Sum256(input)
		if err := rsa.VerifyPKCS1v15(k, crypto.SHA256, h[:], sig); err != nil {
			return errors.New("signature verification failed")
		}
		return nil
	case ed25519.PublicKey:
		if alg != "EdDSA" {
			return fmt.Errorf("algorithm %s does not match the Ed25519 key", alg)
		}
		if !ed25519.Verify(k, input, sig) {
			return errors.New("signature verification failed")
		}
		return nil
	}
	return errors.New("unsupported key")
}

// verifyEAB checks an External Account Binding JWS (HS256).
func verifyEAB(raw json.RawMessage, key []byte, expectKid, expectURL string, outerJWK crypto.PublicKey) error {
	var f jwsFlat
	if err := json.Unmarshal(raw, &f); err != nil {
		return errors.New("externalAccountBinding is not a JWS")
	}
	hb, err := b64.DecodeString(f.Protected)
	if err != nil {
		return errors.New("EAB header is not base64url")
	}
	var h jwsHeader
	if err := json.Unmarshal(hb, &h); err != nil {
		return errors.New("EAB header is not JSON")
	}
	if h.Alg != "HS256" || h.Nonce != "" || h.Kid != expectKid || h.URL != expectURL {
		return errors.New("EAB header must use HS256, carry the key id and the newAccount URL, and no nonce")
	}
	sig, err := b64.DecodeString(f.Signature)
	if err != nil {
		return errors.New("EAB signature is not base64url")
	}
	m := hmac.New(sha256.New, key)
	m.Write([]byte(f.Protected + "." + f.Payload))
	if !hmac.Equal(m.Sum(nil), sig) {
		return errors.New("EAB MAC does not verify")
	}
	pb, err := b64.DecodeString(f.Payload)
	if err != nil {
		return errors.New("EAB payload is not base64url")
	}
	inner, err := parseJWK(pb)
	if err != nil {
		return err
	}
	t1, _ := thumbprint(inner)
	t2, _ := thumbprint(outerJWK)
	if t1 != t2 {
		return errors.New("EAB payload does not match the account key")
	}
	return nil
}

// KeyAuthorization returns token.thumbprint.
func KeyAuthorization(token string, pub crypto.PublicKey) (string, error) {
	tp, err := thumbprint(pub)
	if err != nil {
		return "", err
	}
	return token + "." + tp, nil
}

// DNS01Value is the TXT record value for a key authorization.
func DNS01Value(keyAuth string) string {
	h := sha256.Sum256([]byte(keyAuth))
	return b64.EncodeToString(h[:])
}
