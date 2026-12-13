package oidc

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/dominikschulz/vboxadm-go/internal/crypto/argon2id"
)

func TestLoadOrGenerateSigner_AutoGeneratesWith0600AndSignsES256(t *testing.T) {
	dir := t.TempDir()
	keyPath := filepath.Join(dir, "keys", "oidc-es256.pem")

	// 1. Auto-generates missing key with 0600 permissions
	s1, err := LoadOrGenerateSigner(keyPath)
	if err != nil {
		t.Fatalf("LoadOrGenerateSigner (create): %v", err)
	}
	info, err := os.Stat(keyPath)
	if err != nil {
		t.Fatalf("os.Stat key: %v", err)
	}
	if perm := info.Mode().Perm(); perm != 0o600 {
		t.Fatalf("key permissions = %o, want 0600", perm)
	}

	// 2. Reloading the same file yields identical kid & JWKS
	s2, err := LoadOrGenerateSigner(keyPath)
	if err != nil {
		t.Fatalf("LoadOrGenerateSigner (reload): %v", err)
	}
	if s1.KeyID() != s2.KeyID() {
		t.Fatalf("kid mismatch across reload: %q vs %q", s1.KeyID(), s2.KeyID())
	}

	jwks := s2.JWKS()
	if len(jwks.Keys) != 1 || jwks.Keys[0].Kty != "EC" || jwks.Keys[0].Crv != "P-256" || jwks.Keys[0].Alg != "ES256" || jwks.Keys[0].Use != "sig" || jwks.Keys[0].Kid != s1.KeyID() {
		t.Fatalf("unexpected JWKS: %+v", jwks)
	}

	// 3. Sign & verify ID token with full claim set
	now := time.Now().UTC()
	tok, err := s1.SignIDToken(IDTokenClaims{
		Iss:               "https://vboxadm.example.com",
		Sub:               "mailbox:42",
		Aud:               "webmail",
		Iat:               now.Unix(),
		Exp:               now.Add(5 * time.Minute).Unix(),
		Nonce:             "nonce-123",
		Email:             "alice@example.com",
		EmailVerified:     true,
		PreferredUsername: "alice@example.com",
		Name:              "Alice Example",
		AMR:               []string{"pwd", "otp"},
	})
	if err != nil {
		t.Fatalf("SignIDToken: %v", err)
	}

	claims, err := s2.VerifyIDToken(tok, now)
	if err != nil {
		t.Fatalf("VerifyIDToken: %v", err)
	}
	if claims.Sub != "mailbox:42" || claims.Email != "alice@example.com" || !claims.EmailVerified || claims.Nonce != "nonce-123" || len(claims.AMR) != 2 {
		t.Fatalf("unexpected verified claims: %+v", claims)
	}

	// Expired token is rejected
	if _, err := s2.VerifyIDToken(tok, now.Add(10*time.Minute)); err == nil {
		t.Fatal("expected expired id_token to fail verification")
	}
}

func TestVerifyPKCES256AndClientSecret(t *testing.T) {
	verifier := "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"
	sum := sha256.Sum256([]byte(verifier))
	challenge := base64.RawURLEncoding.EncodeToString(sum[:])

	if !VerifyPKCES256(verifier, challenge) {
		t.Fatal("expected valid PKCE S256 verifier to pass")
	}
	if VerifyPKCES256("wrong-verifier-with-sufficient-length-1234567890", challenge) {
		t.Fatal("expected wrong verifier to fail")
	}
	if VerifyPKCES256("too-short", challenge) {
		t.Fatal("expected short verifier (<43 chars) to fail")
	}

	// SHA-256 client secret hash
	secSum := sha256.Sum256([]byte("super-client-secret"))
	shaHash := "sha256:" + hex.EncodeToString(secSum[:])
	if !VerifyClientSecret("super-client-secret", shaHash) {
		t.Fatal("expected sha256 client secret to verify")
	}
	if VerifyClientSecret("wrong", shaHash) {
		t.Fatal("expected wrong secret to fail sha256 check")
	}

	// Argon2id client secret hash
	argHash, err := argon2id.Generate("argon-client-secret", 0)
	if err != nil {
		t.Fatalf("argon2id.Generate: %v", err)
	}
	if !VerifyClientSecret("argon-client-secret", argHash) {
		t.Fatal("expected argon2id client secret to verify")
	}
	if VerifyClientSecret("wrong", argHash) {
		t.Fatal("expected wrong secret to fail argon2id check")
	}
}
