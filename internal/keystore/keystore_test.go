package keystore

import (
	"bytes"
	"errors"
	"testing"
)

func TestEnvelopeAADBinding(t *testing.T) {
	k := RandomKey()
	ct, err := Encrypt(k, []byte("secret"), []byte("a"))
	if err != nil {
		t.Fatal(err)
	}
	if pt, err := Decrypt(k, ct, []byte("a")); err != nil || string(pt) != "secret" {
		t.Fatalf("roundtrip failed: %v", err)
	}
	if _, err := Decrypt(k, ct, []byte("b")); !errors.Is(err, ErrDecrypt) {
		t.Fatal("ciphertext accepted under different AAD")
	}
	ct[len(ct)-1] ^= 1
	if _, err := Decrypt(k, ct, []byte("a")); !errors.Is(err, ErrDecrypt) {
		t.Fatal("tampered ciphertext accepted")
	}
}

func TestSlots(t *testing.T) {
	mk := RandomKey()
	s, err := NewPassphraseSlot(mk, "mk1", "primary", "correct horse battery staple", 100_000)
	if err != nil {
		t.Fatal(err)
	}
	got, err := s.UnwrapPassphrase("correct horse battery staple")
	if err != nil || !bytes.Equal(got, mk) {
		t.Fatal("passphrase slot did not unwrap")
	}
	if _, err := s.UnwrapPassphrase("wrong"); err == nil {
		t.Fatal("wrong passphrase accepted")
	}
	rk := RandomKey()
	r, _ := NewRawSlot(mk, "mk1", SlotRecovery, "recovery", rk)
	parsed, err := ParseRecoveryKey(FormatRecoveryKey(rk))
	if err != nil {
		t.Fatal(err)
	}
	got, err = r.UnwrapRaw(parsed)
	if err != nil || !bytes.Equal(got, mk) {
		t.Fatal("recovery slot did not unwrap")
	}
}

func TestManager(t *testing.T) {
	var m Manager
	if err := m.WithMK(func([]byte) error { return nil }); !errors.Is(err, ErrSealed) {
		t.Fatal("expected sealed")
	}
	m.Load(RandomKey(), "x")
	if !m.Unsealed() {
		t.Fatal("not unsealed")
	}
	m.Seal()
	if m.Unsealed() {
		t.Fatal("still unsealed")
	}
}
