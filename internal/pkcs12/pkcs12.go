// Package pkcs12 encodes PKCS#12 (PFX) files as specified in RFC 7292.
//
// Two encodings are supported:
//
//   - Modern: PBES2 (PBKDF2-HMAC-SHA-256, AES-256-CBC) for keys and
//     certificates, HMAC-SHA-256 integrity MAC. Readable by OpenSSL 1.1.1+,
//     Java 12+ and Windows Server 2019+.
//   - Legacy: pbeWithSHAAnd3-KeyTripleDES-CBC for keys and certificates and an
//     HMAC-SHA-1 MAC, for Windows Server 2016 and older clients. RC2-40 is
//     deliberately not offered (OpenSSL 3 based software such as Plex rejects it).
//
// Only primitives from the Go standard library are used.
package pkcs12

import (
	"crypto"
	"crypto/aes"
	"crypto/cipher"
	"crypto/des"
	"crypto/hmac"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
	"fmt"
	"hash"
	"unicode/utf16"
)

// Mode selects the encoding.
type Mode int

const (
	Modern Mode = iota
	Legacy
)

var (
	oidData              = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 7, 1}
	oidEncryptedData     = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 7, 6}
	oidCertBag           = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 12, 10, 1, 3}
	oidShroudedKeyBag    = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 12, 10, 1, 2}
	oidX509Certificate   = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 22, 1}
	oidLocalKeyID        = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 21}
	oidFriendlyName      = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 20}
	oidPBES2             = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 5, 13}
	oidPBKDF2            = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 5, 12}
	oidHMACWithSHA256    = asn1.ObjectIdentifier{1, 2, 840, 113549, 2, 9}
	oidAES256CBC         = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 1, 42}
	oidPBEWithSHAAnd3DES = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 12, 1, 3}
	oidSHA1              = asn1.ObjectIdentifier{1, 3, 14, 3, 2, 26}
	oidSHA256            = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, 1}
	nullParams           = asn1.RawValue{Tag: asn1.TagNull}
	modernIterations     = 10000
	legacyIterations     = 2048
	errPasswordRequired  = errors.New("pkcs12: a password is required")
)

type contentInfo struct {
	ContentType asn1.ObjectIdentifier
	Content     asn1.RawValue `asn1:"tag:0,explicit,optional"`
}

type encryptedData struct {
	Version              int
	EncryptedContentInfo encryptedContentInfo
}

type encryptedContentInfo struct {
	ContentType                asn1.ObjectIdentifier
	ContentEncryptionAlgorithm pkix.AlgorithmIdentifier
	EncryptedContent           []byte `asn1:"tag:0,optional"`
}

type safeBag struct {
	ID         asn1.ObjectIdentifier
	Value      asn1.RawValue     `asn1:"tag:0,explicit"`
	Attributes []pkcs12Attribute `asn1:"set,optional"`
}

type pkcs12Attribute struct {
	ID    asn1.ObjectIdentifier
	Value asn1.RawValue `asn1:"set"`
}

type certBag struct {
	ID   asn1.ObjectIdentifier
	Data []byte `asn1:"tag:0,explicit"`
}

type encryptedPrivateKeyInfo struct {
	Algorithm     pkix.AlgorithmIdentifier
	EncryptedData []byte
}

type digestInfo struct {
	Algorithm pkix.AlgorithmIdentifier
	Digest    []byte
}

type macData struct {
	Mac        digestInfo
	MacSalt    []byte
	Iterations int `asn1:"optional,default:1"`
}

type pfxPdu struct {
	Version  int
	AuthSafe contentInfo
	MacData  macData `asn1:"optional"`
}

type pbes2Params struct {
	Kdf              pkix.AlgorithmIdentifier
	EncryptionScheme pkix.AlgorithmIdentifier
}

type pbkdf2Params struct {
	Salt       []byte
	Iterations int
	Prf        pkix.AlgorithmIdentifier
}

type pbeParams struct {
	Salt       []byte
	Iterations int
}

// Encode builds a password-protected PKCS#12 file holding key, the leaf
// certificate and the CA chain (issuer first).
func Encode(key crypto.Signer, leaf *x509.Certificate, chain []*x509.Certificate, password string, friendlyName string, mode Mode) ([]byte, error) {
	if password == "" {
		return nil, errPasswordRequired
	}
	if key == nil || leaf == nil {
		return nil, errors.New("pkcs12: key and certificate are required")
	}
	keyID := sha1.Sum(leaf.Raw)
	attrs, err := bagAttributes(keyID[:], friendlyName)
	if err != nil {
		return nil, err
	}

	var certBags []safeBag
	for i, c := range append([]*x509.Certificate{leaf}, chain...) {
		cb, err := asn1.Marshal(certBag{ID: oidX509Certificate, Data: c.Raw})
		if err != nil {
			return nil, err
		}
		b := safeBag{ID: oidCertBag, Value: explicit0(cb)}
		if i == 0 {
			b.Attributes = attrs
		}
		certBags = append(certBags, b)
	}
	certSafe, err := asn1.Marshal(certBags)
	if err != nil {
		return nil, err
	}
	encCerts, err := encryptContent(certSafe, password, mode)
	if err != nil {
		return nil, err
	}

	pkcs8, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, err
	}
	alg, ct, err := encrypt(pkcs8, password, mode)
	if err != nil {
		return nil, err
	}
	epki, err := asn1.Marshal(encryptedPrivateKeyInfo{Algorithm: alg, EncryptedData: ct})
	if err != nil {
		return nil, err
	}
	keySafe, err := asn1.Marshal([]safeBag{{ID: oidShroudedKeyBag, Value: explicit0(epki), Attributes: attrs}})
	if err != nil {
		return nil, err
	}
	keyCI, err := dataContent(keySafe)
	if err != nil {
		return nil, err
	}

	authSafe, err := asn1.Marshal([]contentInfo{encCerts, keyCI})
	if err != nil {
		return nil, err
	}
	pfx := pfxPdu{Version: 3}
	if pfx.AuthSafe, err = dataContent(authSafe); err != nil {
		return nil, err
	}
	if pfx.MacData, err = computeMAC(authSafe, password, mode); err != nil {
		return nil, err
	}
	return asn1.Marshal(pfx)
}

func explicit0(inner []byte) asn1.RawValue {
	return asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 0, IsCompound: true, Bytes: inner}
}

func dataContent(payload []byte) (contentInfo, error) {
	os, err := asn1.Marshal(payload)
	if err != nil {
		return contentInfo{}, err
	}
	return contentInfo{ContentType: oidData, Content: explicit0(os)}, nil
}

func encryptContent(plain []byte, password string, mode Mode) (contentInfo, error) {
	alg, ct, err := encrypt(plain, password, mode)
	if err != nil {
		return contentInfo{}, err
	}
	ed, err := asn1.Marshal(encryptedData{Version: 0, EncryptedContentInfo: encryptedContentInfo{
		ContentType: oidData, ContentEncryptionAlgorithm: alg, EncryptedContent: ct,
	}})
	if err != nil {
		return contentInfo{}, err
	}
	return contentInfo{ContentType: oidEncryptedData, Content: explicit0(ed)}, nil
}

func bagAttributes(localKeyID []byte, friendlyName string) ([]pkcs12Attribute, error) {
	idOS, err := asn1.Marshal(localKeyID)
	if err != nil {
		return nil, err
	}
	attrs := []pkcs12Attribute{{ID: oidLocalKeyID, Value: asn1.RawValue{Tag: asn1.TagSet, IsCompound: true, Bytes: idOS}}}
	if friendlyName != "" {
		bmp, err := asn1.Marshal(asn1.RawValue{Tag: asn1.TagBMPString, Bytes: bmpString(friendlyName, false)})
		if err != nil {
			return nil, err
		}
		attrs = append(attrs, pkcs12Attribute{ID: oidFriendlyName, Value: asn1.RawValue{Tag: asn1.TagSet, IsCompound: true, Bytes: bmp}})
	}
	return attrs, nil
}

func randBytes(n int) []byte {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return b
}

func encrypt(plain []byte, password string, mode Mode) (pkix.AlgorithmIdentifier, []byte, error) {
	if mode == Legacy {
		salt := randBytes(8)
		params, err := asn1.Marshal(pbeParams{Salt: salt, Iterations: legacyIterations})
		if err != nil {
			return pkix.AlgorithmIdentifier{}, nil, err
		}
		pw := bmpString(password, true)
		key := pkcs12KDF(sha1.New, 20, 64, salt, pw, legacyIterations, 1, 24)
		iv := pkcs12KDF(sha1.New, 20, 64, salt, pw, legacyIterations, 2, 8)
		block, err := des.NewTripleDESCipher(key)
		if err != nil {
			return pkix.AlgorithmIdentifier{}, nil, err
		}
		// Legacy mode exists only for systems that cannot read PBES2/AES
		// (Windows Server 2016 and older, some appliances); it is never the default.
		ct, err := cbcEncrypt(block, iv, plain)
		return pkix.AlgorithmIdentifier{Algorithm: oidPBEWithSHAAnd3DES, Parameters: asn1.RawValue{FullBytes: params}}, ct, err
	}
	salt, iv := randBytes(16), randBytes(16)
	key, err := pbkdf2.Key(sha256.New, password, salt, modernIterations, 32)
	if err != nil {
		return pkix.AlgorithmIdentifier{}, nil, err
	}
	kdfParams, err := asn1.Marshal(pbkdf2Params{Salt: salt, Iterations: modernIterations,
		Prf: pkix.AlgorithmIdentifier{Algorithm: oidHMACWithSHA256, Parameters: nullParams}})
	if err != nil {
		return pkix.AlgorithmIdentifier{}, nil, err
	}
	ivDER, err := asn1.Marshal(iv)
	if err != nil {
		return pkix.AlgorithmIdentifier{}, nil, err
	}
	params, err := asn1.Marshal(pbes2Params{
		Kdf:              pkix.AlgorithmIdentifier{Algorithm: oidPBKDF2, Parameters: asn1.RawValue{FullBytes: kdfParams}},
		EncryptionScheme: pkix.AlgorithmIdentifier{Algorithm: oidAES256CBC, Parameters: asn1.RawValue{FullBytes: ivDER}},
	})
	if err != nil {
		return pkix.AlgorithmIdentifier{}, nil, err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return pkix.AlgorithmIdentifier{}, nil, err
	}
	ct, err := cbcEncrypt(block, iv, plain)
	return pkix.AlgorithmIdentifier{Algorithm: oidPBES2, Parameters: asn1.RawValue{FullBytes: params}}, ct, err
}

// maxPlain bounds the data encrypted into one PKCS#12 bag (keys and
// certificate chains are a few kilobytes).
const maxPlain = 1 << 20

func cbcEncrypt(block cipher.Block, iv, plain []byte) ([]byte, error) {
	if len(plain) > maxPlain {
		return nil, fmt.Errorf("pkcs12: %d bytes exceed the limit of %d bytes", len(plain), maxPlain)
	}
	bs := block.BlockSize()
	pad := bs - len(plain)%bs
	buf := make([]byte, len(plain)+pad)
	copy(buf, plain)
	for i := len(plain); i < len(buf); i++ {
		buf[i] = byte(pad)
	}
	cipher.NewCBCEncrypter(block, iv).CryptBlocks(buf, buf)
	return buf, nil
}

func computeMAC(content []byte, password string, mode Mode) (macData, error) {
	salt := randBytes(16)
	pw := bmpString(password, true)
	var (
		h    func() hash.Hash
		u    int
		oid  asn1.ObjectIdentifier
		iter int
	)
	if mode == Legacy {
		h, u, oid, iter = sha1.New, 20, oidSHA1, legacyIterations
	} else {
		h, u, oid, iter = sha256.New, 32, oidSHA256, modernIterations
	}
	key := pkcs12KDF(h, u, 64, salt, pw, iter, 3, u)
	m := hmac.New(h, key)
	m.Write(content)
	return macData{
		Mac:        digestInfo{Algorithm: pkix.AlgorithmIdentifier{Algorithm: oid, Parameters: nullParams}, Digest: m.Sum(nil)},
		MacSalt:    salt,
		Iterations: iter,
	}, nil
}

// bmpString encodes s as big-endian UTF-16, optionally NUL-terminated as the
// PKCS#12 KDF requires.
func bmpString(s string, terminate bool) []byte {
	units := utf16.Encode([]rune(s))
	out := make([]byte, 0, 2*len(units)+2)
	for _, u := range units {
		out = append(out, byte(u>>8), byte(u))
	}
	if terminate {
		out = append(out, 0, 0)
	}
	return out
}

// pkcs12KDF implements RFC 7292 Appendix B.2. u is the hash output size and
// v the hash block size in bytes; id selects key (1), IV (2) or MAC key (3).
func pkcs12KDF(newHash func() hash.Hash, u, v int, salt, password []byte, iterations int, id byte, n int) []byte {
	D := make([]byte, v)
	for i := range D {
		D[i] = id
	}
	fill := func(b []byte) []byte {
		if len(b) == 0 {
			return nil
		}
		l := v * ((len(b) + v - 1) / v)
		out := make([]byte, l)
		for i := range out {
			out[i] = b[i%len(b)]
		}
		return out
	}
	I := append(fill(salt), fill(password)...)
	var result []byte
	for len(result) < n {
		h := newHash()
		h.Write(D)
		h.Write(I)
		A := h.Sum(nil)
		for r := 1; r < iterations; r++ {
			h = newHash()
			h.Write(A)
			A = h.Sum(nil)
		}
		result = append(result, A...)
		if len(result) >= n {
			break
		}
		B := make([]byte, v)
		for i := range B {
			B[i] = A[i%u]
		}
		for j := 0; j < len(I); j += v {
			// I_j = (I_j + B + 1) mod 2^(8v)
			carry := 1
			for k := v - 1; k >= 0; k-- {
				sum := int(I[j+k]) + int(B[k]) + carry
				I[j+k] = byte(sum)
				carry = sum >> 8
			}
		}
	}
	return result[:n]
}
