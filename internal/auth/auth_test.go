package auth

import (
	"testing"
	"time"
)

func TestPassword(t *testing.T) {
	h, err := HashPassword("a long enough passphrase")
	if err != nil {
		t.Fatal(err)
	}
	if ok, _ := VerifyPassword(h, "a long enough passphrase"); !ok {
		t.Fatal("valid password rejected")
	}
	if ok, _ := VerifyPassword(h, "wrong"); ok {
		t.Fatal("wrong password accepted")
	}
	if err := CheckPasswordPolicy("short", "x"); err == nil {
		t.Fatal("short password accepted")
	}
}

// RFC 6238 Appendix B (SHA-1, truncated to 6 digits).
func TestTOTPVectors(t *testing.T) {
	secret := b32.EncodeToString([]byte("12345678901234567890"))
	cases := map[int64]string{59: "287082", 1111111109: "081804", 1111111111: "050471", 1234567890: "005924", 2000000000: "279037"}
	for ts, want := range cases {
		got, err := TOTPCode(secret, ts/30)
		if err != nil || got != want {
			t.Fatalf("t=%d want %s got %s (%v)", ts, want, got, err)
		}
	}
	now := time.Unix(1111111111, 0)
	step, ok := VerifyTOTP(secret, "050471", now, 0)
	if !ok {
		t.Fatal("valid code rejected")
	}
	if _, ok := VerifyTOTP(secret, "050471", now, step); ok {
		t.Fatal("replayed code accepted")
	}
}

func TestRecoveryCodes(t *testing.T) {
	codes, hashes := NewRecoveryCodes(10)
	if len(codes) != 10 || HashRecoveryCode(codes[3]) != hashes[3] {
		t.Fatal("recovery code hashing mismatch")
	}
}
