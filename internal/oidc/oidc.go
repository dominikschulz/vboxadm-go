package oidc

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/dominikschulz/vboxadm-go/internal/crypto/argon2id"
)

// JWK represents an ECDSA P-256 public JSON Web Key for ES256 verification.
type JWK struct {
	Kty string `json:"kty"`
	Crv string `json:"crv"`
	Alg string `json:"alg"`
	Use string `json:"use"`
	Kid string `json:"kid"`
	X   string `json:"x"`
	Y   string `json:"y"`
}

// JWKS represents a JSON Web Key Set.
type JWKS struct {
	Keys []JWK `json:"keys"`
}

// IDTokenClaims defines the OIDC id_token claim set issued to relying parties.
type IDTokenClaims struct {
	Iss               string   `json:"iss"`
	Sub               string   `json:"sub"`
	Aud               string   `json:"aud"`
	Exp               int64    `json:"exp"`
	Iat               int64    `json:"iat"`
	Nonce             string   `json:"nonce,omitempty"`
	Email             string   `json:"email"`
	EmailVerified     bool     `json:"email_verified"`
	PreferredUsername string   `json:"preferred_username"`
	Name              string   `json:"name,omitempty"`
	AMR               []string `json:"amr,omitempty"`
}

// Signer manages an ECDSA P-256 signing key and produces ES256 JWTs and JWKS.
type Signer struct {
	priv *ecdsa.PrivateKey
	kid  string
	jwk  JWK
}

// LoadOrGenerateSigner loads an ECDSA P-256 PEM private key from keyFile.
// If keyFile does not exist, a new P-256 key is generated and written with 0600 permissions.
func LoadOrGenerateSigner(keyFile string) (*Signer, error) {
	keyFile = strings.TrimSpace(keyFile)
	if keyFile == "" {
		return nil, errors.New("oidc signing key file path is empty")
	}

	pemBytes, err := os.ReadFile(keyFile)
	if err != nil {
		if !os.IsNotExist(err) {
			return nil, fmt.Errorf("read oidc signing key %q: %w", keyFile, err)
		}
		priv, genErr := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if genErr != nil {
			return nil, fmt.Errorf("generate P-256 signing key: %w", genErr)
		}
		if writeErr := writeECPrivateKeyPEM(keyFile, priv); writeErr != nil {
			return nil, writeErr
		}
		return NewSignerFromKey(priv)
	}

	priv, err := parseECPrivateKeyPEM(pemBytes)
	if err != nil {
		return nil, fmt.Errorf("parse oidc signing key %q: %w", keyFile, err)
	}
	return NewSignerFromKey(priv)
}

// NewSignerFromKey constructs a Signer from an in-memory ECDSA P-256 private key.
func NewSignerFromKey(priv *ecdsa.PrivateKey) (*Signer, error) {
	if priv == nil || priv.Curve != elliptic.P256() {
		return nil, errors.New("oidc signing key must use ECDSA P-256 curve")
	}

	pubBytes, err := priv.PublicKey.Bytes()
	if err != nil || len(pubBytes) != 65 {
		return nil, errors.New("invalid P-256 public key")
	}
	xB64 := base64.RawURLEncoding.EncodeToString(pubBytes[1:33])
	yB64 := base64.RawURLEncoding.EncodeToString(pubBytes[33:65])

	// RFC 7638 JWK Thumbprint for deterministic kid matching between JWT header and JWKS.
	thumbJSON := fmt.Sprintf(`{"crv":"P-256","kty":"EC","x":%q,"y":%q}`, xB64, yB64)
	sum := sha256.Sum256([]byte(thumbJSON))
	kid := base64.RawURLEncoding.EncodeToString(sum[:])

	jwk := JWK{
		Kty: "EC",
		Crv: "P-256",
		Alg: "ES256",
		Use: "sig",
		Kid: kid,
		X:   xB64,
		Y:   yB64,
	}
	return &Signer{
		priv: priv,
		kid:  kid,
		jwk:  jwk,
	}, nil
}

func writeECPrivateKeyPEM(keyFile string, priv *ecdsa.PrivateKey) error {
	dir := filepath.Dir(keyFile)
	if dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return fmt.Errorf("create directory for oidc signing key: %w", err)
		}
	}
	der, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		return fmt.Errorf("marshal EC private key: %w", err)
	}
	block := &pem.Block{
		Type:  "EC PRIVATE KEY",
		Bytes: der,
	}
	data := pem.EncodeToMemory(block)

	tmp, err := os.CreateTemp(dir, ".oidc-key-*.tmp")
	if err != nil {
		return fmt.Errorf("create temp key file: %w", err)
	}
	tmpName := tmp.Name()
	if err := tmp.Chmod(0o600); err != nil {
		tmp.Close()
		os.Remove(tmpName)
		return fmt.Errorf("chmod temp key file: %w", err)
	}
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		os.Remove(tmpName)
		return fmt.Errorf("write temp key file: %w", err)
	}
	if err := tmp.Close(); err != nil {
		os.Remove(tmpName)
		return fmt.Errorf("close temp key file: %w", err)
	}
	if err := os.Rename(tmpName, keyFile); err != nil {
		os.Remove(tmpName)
		return fmt.Errorf("rename temp key file to %q: %w", keyFile, err)
	}
	if err := os.Chmod(keyFile, 0o600); err != nil {
		return fmt.Errorf("chmod key file %q: %w", keyFile, err)
	}
	return nil
}

func parseECPrivateKeyPEM(pemBytes []byte) (*ecdsa.PrivateKey, error) {
	block, _ := pem.Decode(pemBytes)
	if block == nil {
		return nil, errors.New("no PEM block found")
	}
	if key, err := x509.ParseECPrivateKey(block.Bytes); err == nil {
		return key, nil
	}
	pkcs8Key, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("unsupported private key format: %w", err)
	}
	ecKey, ok := pkcs8Key.(*ecdsa.PrivateKey)
	if !ok {
		return nil, errors.New("PKCS#8 key is not ECDSA")
	}
	return ecKey, nil
}

// KeyID returns the deterministic RFC 7638 JWK thumbprint key ID.
func (s *Signer) KeyID() string {
	return s.kid
}

// JWKS returns the public JSON Web Key Set containing the active ES256 verification key.
func (s *Signer) JWKS() JWKS {
	return JWKS{Keys: []JWK{s.jwk}}
}

// SignIDToken signs claims as a compact JWS (ES256, IEEE P1363 64-byte r||s signature).
func (s *Signer) SignIDToken(claims IDTokenClaims) (string, error) {
	headerJSON, err := json.Marshal(struct {
		Alg string `json:"alg"`
		Typ string `json:"typ"`
		Kid string `json:"kid"`
	}{
		Alg: "ES256",
		Typ: "JWT",
		Kid: s.kid,
	})
	if err != nil {
		return "", err
	}
	payloadJSON, err := json.Marshal(claims)
	if err != nil {
		return "", err
	}

	headerB64 := base64.RawURLEncoding.EncodeToString(headerJSON)
	payloadB64 := base64.RawURLEncoding.EncodeToString(payloadJSON)
	signingInput := headerB64 + "." + payloadB64

	digest := sha256.Sum256([]byte(signingInput))
	r, sigS, err := ecdsa.Sign(rand.Reader, s.priv, digest[:])
	if err != nil {
		return "", fmt.Errorf("ecdsa sign: %w", err)
	}

	// RFC 7518 §3.4: ES256 signature is 64-byte big-endian R || S.
	rawSig := make([]byte, 64)
	r.FillBytes(rawSig[:32])
	sigS.FillBytes(rawSig[32:])

	sigB64 := base64.RawURLEncoding.EncodeToString(rawSig)
	return signingInput + "." + sigB64, nil
}

// VerifyIDToken verifies a compact ES256 JWS against this signer's public key and checks exp.
func (s *Signer) VerifyIDToken(token string, now time.Time) (*IDTokenClaims, error) {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return nil, errors.New("malformed JWT")
	}

	headerBytes, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return nil, fmt.Errorf("decode JWT header: %w", err)
	}
	var hdr struct {
		Alg string `json:"alg"`
		Kid string `json:"kid"`
	}
	if err := json.Unmarshal(headerBytes, &hdr); err != nil {
		return nil, fmt.Errorf("unmarshal JWT header: %w", err)
	}
	if hdr.Alg != "ES256" {
		return nil, fmt.Errorf("unexpected alg %q", hdr.Alg)
	}
	if hdr.Kid != s.kid {
		return nil, fmt.Errorf("unknown kid %q", hdr.Kid)
	}

	rawSig, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil || len(rawSig) != 64 {
		return nil, errors.New("invalid ES256 signature encoding")
	}
	r := new(big.Int).SetBytes(rawSig[:32])
	sigS := new(big.Int).SetBytes(rawSig[32:])

	digest := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	if !ecdsa.Verify(&s.priv.PublicKey, digest[:], r, sigS) {
		return nil, errors.New("invalid ES256 signature")
	}

	payloadBytes, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return nil, fmt.Errorf("decode JWT payload: %w", err)
	}
	var claims IDTokenClaims
	if err := json.Unmarshal(payloadBytes, &claims); err != nil {
		return nil, fmt.Errorf("unmarshal JWT claims: %w", err)
	}
	if !now.IsZero() && claims.Exp <= now.Unix() {
		return nil, errors.New("id_token expired")
	}
	return &claims, nil
}

// VerifyPKCES256 validates a PKCE S256 code_verifier against code_challenge (RFC 7636).
func VerifyPKCES256(verifier, challenge string) bool {
	if len(verifier) < 43 || len(verifier) > 128 || challenge == "" {
		return false
	}
	sum := sha256.Sum256([]byte(verifier))
	computed := base64.RawURLEncoding.EncodeToString(sum[:])
	return subtle.ConstantTimeCompare([]byte(computed), []byte(challenge)) == 1
}

// VerifyClientSecret verifies a confidential OIDC client's secret against its configured secret_hash.
// Supports {ARGON2ID} hashes and sha256:<hex> digests.
func VerifyClientSecret(secret, secretHash string) bool {
	secretHash = strings.TrimSpace(secretHash)
	if secretHash == "" || secret == "" {
		return false
	}
	if strings.HasPrefix(secretHash, argon2id.Prefix) || strings.HasPrefix(secretHash, "$argon2id$") {
		ok, err := argon2id.Validate(secret, secretHash)
		return err == nil && ok
	}
	if strings.HasPrefix(strings.ToLower(secretHash), "sha256:") {
		expectedHex := strings.ToLower(strings.TrimSpace(secretHash[len("sha256:"):]))
		expectedBytes, err := hex.DecodeString(expectedHex)
		if err != nil || len(expectedBytes) != sha256.Size {
			return false
		}
		got := sha256.Sum256([]byte(secret))
		return subtle.ConstantTimeCompare(got[:], expectedBytes) == 1
	}
	return false
}

// GenerateOpaqueToken generates a cryptographically random 32-byte URL-safe token (256 bits entropy).
func GenerateOpaqueToken() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}
