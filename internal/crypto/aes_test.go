package crypto

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"testing"
)

func mustRandomHexKey(t *testing.T, byteLen int) string {
	t.Helper()
	buf := make([]byte, byteLen)
	if _, err := rand.Read(buf); err != nil {
		t.Fatalf("rand.Read: %v", err)
	}
	return hex.EncodeToString(buf)
}

func TestEncryptDecrypt_RoundTripAndNonceUniqueness(t *testing.T) {
	key := mustRandomHexKey(t, 32)

	payloads := [][]byte{
		{},
		[]byte("JBSWY3DPEHPK3PXP"),
		[]byte("unicode secret: äöü🔒\x00\xff"),
	}

	for i, plain := range payloads {
		ct1, err := Encrypt(plain, key)
		if err != nil {
			t.Fatalf("case %d: Encrypt failed: %v", i, err)
		}
		ct2, err := Encrypt(plain, key)
		if err != nil {
			t.Fatalf("case %d: second Encrypt failed: %v", i, err)
		}
		if ct1 == ct2 {
			t.Fatalf("case %d: expected random GCM nonces to produce distinct ciphertexts", i)
		}

		got, err := Decrypt(ct1, key)
		if err != nil {
			t.Fatalf("case %d: Decrypt failed: %v", i, err)
		}
		if !bytes.Equal(got, plain) {
			t.Fatalf("case %d: got %x, want %x", i, got, plain)
		}
	}
}

func TestDecrypt_TamperDetectionAndWrongKey(t *testing.T) {
	key := mustRandomHexKey(t, 32)
	wrongKey := mustRandomHexKey(t, 32)

	ctHex, err := Encrypt([]byte("TOTPSecretBase32"), key)
	if err != nil {
		t.Fatalf("Encrypt: %v", err)
	}

	// Wrong key must fail GCM authentication.
	if _, err := Decrypt(ctHex, wrongKey); err == nil {
		t.Fatal("expected Decrypt with wrong key to fail")
	}

	raw, err := hex.DecodeString(ctHex)
	if err != nil {
		t.Fatalf("hex.DecodeString: %v", err)
	}

	// Tamper with nonce (first byte), ciphertext body (middle byte), and GCM tag (last byte).
	for _, idx := range []int{0, len(raw) / 2, len(raw) - 1} {
		corrupted := append([]byte(nil), raw...)
		corrupted[idx] ^= 0xff
		if _, err := Decrypt(hex.EncodeToString(corrupted), key); err == nil {
			t.Fatalf("expected Decrypt to detect tampering at byte %d", idx)
		}
	}
}

func TestEncryptDecrypt_InvalidInputs(t *testing.T) {
	validKey := mustRandomHexKey(t, 32)

	// Invalid hex key
	if _, err := Encrypt([]byte("abc"), "not-hex"); err == nil {
		t.Fatal("expected error on invalid hex key in Encrypt")
	}
	if _, err := Decrypt("001122", "not-hex"); err == nil {
		t.Fatal("expected error on invalid hex key in Decrypt")
	}

	// Invalid AES key size (15 bytes = 30 hex chars)
	badLenKey := mustRandomHexKey(t, 15)
	if _, err := Encrypt([]byte("abc"), badLenKey); err == nil {
		t.Fatal("expected error on invalid AES key length in Encrypt")
	}
	if _, err := Decrypt("00112233445566778899aabbccddeeff", badLenKey); err == nil {
		t.Fatal("expected error on invalid AES key length in Decrypt")
	}

	// Invalid hex ciphertext
	if _, err := Decrypt("zz-not-hex", validKey); err == nil {
		t.Fatal("expected error on invalid hex ciphertext")
	}

	// Ciphertext shorter than 12-byte GCM nonce
	if _, err := Decrypt("00112233", validKey); err == nil {
		t.Fatal("expected error on short ciphertext")
	}
}
