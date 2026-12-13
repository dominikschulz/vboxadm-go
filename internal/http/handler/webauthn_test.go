package handler

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"database/sql/driver"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/DATA-DOG/go-sqlmock"
	"github.com/fxamacker/cbor/v2"
	"github.com/dominikschulz/vboxadm-go/internal/auditlog"
	"github.com/dominikschulz/vboxadm-go/internal/config"
	"github.com/dominikschulz/vboxadm-go/internal/session"
	"github.com/dominikschulz/vboxadm-go/internal/store"
)

// virtualWebAuthnKey simulates a FIDO2/WebAuthn P-256 hardware key / passkey in pure Go.
type virtualWebAuthnKey struct {
	priv      *ecdsa.PrivateKey
	credID    []byte
	aaguid    []byte
	cosePub   []byte
	signCount uint32
}

func newVirtualWebAuthnKey(t *testing.T) *virtualWebAuthnKey {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("ecdsa.GenerateKey: %v", err)
	}
	credID := make([]byte, 32)
	if _, err := rand.Read(credID); err != nil {
		t.Fatalf("rand.Read credID: %v", err)
	}
	aaguid := make([]byte, 16)
	_, _ = rand.Read(aaguid)

	pubBytes, err := priv.PublicKey.Bytes()
	if err != nil || len(pubBytes) != 65 {
		t.Fatalf("PublicKey.Bytes: %v (len=%d)", err, len(pubBytes))
	}
	xBytes := pubBytes[1:33]
	yBytes := pubBytes[33:65]

	// COSE_Key map for EC2 (kty=2), ES256 (alg=-7), P-256 (crv=1)
	coseMap := map[int]any{
		1:  2,
		3:  -7,
		-1: 1,
		-2: xBytes,
		-3: yBytes,
	}
	cosePub, err := cbor.Marshal(coseMap)
	if err != nil {
		t.Fatalf("cbor.Marshal COSE key: %v", err)
	}

	return &virtualWebAuthnKey{
		priv:      priv,
		credID:    credID,
		aaguid:    aaguid,
		cosePub:   cosePub,
		signCount: 1,
	}
}

func b64url(b []byte) string {
	return base64.RawURLEncoding.EncodeToString(b)
}

func (vk *virtualWebAuthnKey) buildAttestationJSON(t *testing.T, rpID, origin, challengeB64 string) []byte {
	t.Helper()

	clientData, err := json.Marshal(map[string]any{
		"type":        "webauthn.create",
		"challenge":   challengeB64,
		"origin":      origin,
		"crossOrigin": false,
	})
	if err != nil {
		t.Fatalf("marshal clientDataJSON: %v", err)
	}

	rpHash := sha256.Sum256([]byte(rpID))
	// Flags: UP (0x01) | UV (0x04) | BE (0x08) | BS (0x10) | AT (0x40) = 0x5d
	const flags byte = 0x5d
	var authData bytes.Buffer
	authData.Write(rpHash[:])
	authData.WriteByte(flags)
	var cntBuf [4]byte
	binary.BigEndian.PutUint32(cntBuf[:], vk.signCount)
	authData.Write(cntBuf[:])
	// AttestedCredentialData: AAGUID (16) || credIDLen (2) || credID || credentialPublicKey
	authData.Write(vk.aaguid)
	var idLen [2]byte
	binary.BigEndian.PutUint16(idLen[:], uint16(len(vk.credID)))
	authData.Write(idLen[:])
	authData.Write(vk.credID)
	authData.Write(vk.cosePub)

	attObj, err := cbor.Marshal(map[string]any{
		"fmt":      "none",
		"attStmt":  map[string]any{},
		"authData": authData.Bytes(),
	})
	if err != nil {
		t.Fatalf("cbor.Marshal attestationObject: %v", err)
	}

	body, err := json.Marshal(map[string]any{
		"id":                      b64url(vk.credID),
		"rawId":                   b64url(vk.credID),
		"type":                    "public-key",
		"authenticatorAttachment": "platform",
		"response": map[string]any{
			"attestationObject": b64url(attObj),
			"clientDataJSON":    b64url(clientData),
			"transports":        []string{"internal", "hybrid"},
		},
	})
	if err != nil {
		t.Fatalf("marshal credential creation response: %v", err)
	}
	return body
}

func (vk *virtualWebAuthnKey) buildAssertionJSON(t *testing.T, rpID, origin, challengeB64 string, userHandle []byte) []byte {
	t.Helper()
	vk.signCount++

	clientData, err := json.Marshal(map[string]any{
		"type":        "webauthn.get",
		"challenge":   challengeB64,
		"origin":      origin,
		"crossOrigin": false,
	})
	if err != nil {
		t.Fatalf("marshal assertion clientDataJSON: %v", err)
	}

	rpHash := sha256.Sum256([]byte(rpID))
	// Flags: UP (0x01) | UV (0x04) | BE (0x08) | BS (0x10) = 0x1d
	const flags byte = 0x1d
	var authData bytes.Buffer
	authData.Write(rpHash[:])
	authData.WriteByte(flags)
	var cntBuf [4]byte
	binary.BigEndian.PutUint32(cntBuf[:], vk.signCount)
	authData.Write(cntBuf[:])

	clientHash := sha256.Sum256(clientData)
	signedPayload := append(authData.Bytes(), clientHash[:]...)
	digest := sha256.Sum256(signedPayload)
	sig, err := ecdsa.SignASN1(rand.Reader, vk.priv, digest[:])
	if err != nil {
		t.Fatalf("ecdsa.SignASN1: %v", err)
	}

	respObj := map[string]any{
		"authenticatorData": b64url(authData.Bytes()),
		"clientDataJSON":    b64url(clientData),
		"signature":         b64url(sig),
	}
	if len(userHandle) > 0 {
		respObj["userHandle"] = b64url(userHandle)
	}

	body, err := json.Marshal(map[string]any{
		"id":                      b64url(vk.credID),
		"rawId":                   b64url(vk.credID),
		"type":                    "public-key",
		"authenticatorAttachment": "platform",
		"response":                respObj,
	})
	if err != nil {
		t.Fatalf("marshal assertion response: %v", err)
	}
	return body
}

type auditDiffExcludesKey struct{}

func (auditDiffExcludesKey) Match(v driver.Value) bool {
	s, ok := v.(string)
	if !ok {
		return false
	}
	return !strings.Contains(strings.ToLower(s), "publickey") && !strings.Contains(strings.ToLower(s), "credentialid")
}

func newTestWebAuthnConfig() *config.Config {
	cfg := &config.Config{}
	cfg.Totp.EncryptionKey = hex.EncodeToString(bytes.Repeat([]byte{0x42}, 32))
	cfg.Auth.EnableRegularUsers = true
	cfg.Auth.EnableTOTP = true
	cfg.WebAuthn.Enabled = true
	cfg.WebAuthn.RPDisplayName = "vboxadm Test"
	cfg.WebAuthn.RPID = "mail.example.com"
	cfg.WebAuthn.RPOrigins = []string{"https://mail.example.com"}
	cfg.WebAuthn.EnablePasswordless = true
	return cfg
}

var webAuthnDBColumns = []string{
	"id", "mailbox_id", "rp_id", "credential_id", "public_key",
	"attestation_type", "attestation_format", "aaguid", "sign_count", "clone_warning",
	"attachment", "transports", "flags_raw", "backup_eligible", "backup_state",
	"name", "last_used_at", "created_at", "updated_at",
}

type captureStringArg struct {
	val *string
}

func (c captureStringArg) Match(v driver.Value) bool {
	s, ok := v.(string)
	if !ok {
		return false
	}
	*c.val = s
	return true
}

var webAuthnCeremonyColumns = []string{
	"token_hash", "kind", "user_id", "key_name", "session_json", "expires_at", "created_at",
}

func TestWebAuthnRegistrationReplayProtectionAndDelete(t *testing.T) {
	resetRateLimiters()
	db, mock, err := sqlmock.New()
	if err != nil {
		t.Fatalf("sqlmock.New: %v", err)
	}
	defer db.Close()

	cfg := newTestWebAuthnConfig()
	st := store.New(db)
	h := NewAuthHandler(cfg, st, newTestRenderer(t, cfg), auditlog.NewWithStore(st))
	vk := newVirtualWebAuthnKey(t)
	now := time.Date(2026, 11, 10, 15, 0, 0, 0, time.UTC)

	userCtx := session.ContextWithSession(t.Context(), session.SessionData{
		UserID:   7,
		DomainID: 1,
		Email:    "alice@example.com",
		StepUpAt: time.Now(),
	})

	// 1. BeginWebAuthnRegistration stores SHA-256 hashed ceremony token in webauthn_ceremonies
	var savedHash, savedJSON string
	mock.ExpectQuery("FROM webauthn_credentials WHERE mailbox_id = \\? AND rp_id = \\?").
		WithArgs(7, "mail.example.com").
		WillReturnRows(sqlmock.NewRows(webAuthnDBColumns))
	mock.ExpectExec("INSERT INTO webauthn_ceremonies").
		WithArgs(captureStringArg{&savedHash}, "register", 7, "YubiKey 5C", captureStringArg{&savedJSON}, sqlmock.AnyArg()).
		WillReturnResult(sqlmock.NewResult(0, 1))

	reqBegin := httptest.NewRequest(http.MethodPost, "/webauthn/register/begin?name=YubiKey+5C", nil).WithContext(userCtx)
	recBegin := httptest.NewRecorder()
	h.BeginWebAuthnRegistration(recBegin, reqBegin)
	if recBegin.Code != http.StatusOK {
		t.Fatalf("BeginWebAuthnRegistration status = %d, body = %s", recBegin.Code, recBegin.Body.String())
	}

	var creationResp struct {
		PublicKey struct {
			Challenge string `json:"challenge"`
		} `json:"publicKey"`
	}
	if err := json.Unmarshal(recBegin.Body.Bytes(), &creationResp); err != nil || creationResp.PublicKey.Challenge == "" {
		t.Fatalf("failed to parse BeginWebAuthnRegistration response: %v (%s)", err, recBegin.Body.String())
	}

	var ceremonyCookie *http.Cookie
	for _, c := range recBegin.Result().Cookies() {
		if c.Name == WebAuthnCeremonyCookieName {
			ceremonyCookie = c
		}
	}
	if ceremonyCookie == nil || ceremonyCookie.Value == "" {
		t.Fatal("expected vboxadm_webauthn_ceremony cookie")
	}
	if savedHash != session.HashToken(ceremonyCookie.Value) {
		t.Fatalf("ceremony token_hash mismatch: saved=%q want SHA-256(cookie)=%q", savedHash, session.HashToken(ceremonyCookie.Value))
	}

	// 2. FinishWebAuthnRegistration consumes ceremony row from DB
	attBody := vk.buildAttestationJSON(t, "mail.example.com", "https://mail.example.com", creationResp.PublicKey.Challenge)

	mock.ExpectQuery("FROM webauthn_ceremonies WHERE token_hash = \\?").
		WithArgs(savedHash).
		WillReturnRows(sqlmock.NewRows(webAuthnCeremonyColumns).AddRow(
			savedHash, "register", 7, "YubiKey 5C", savedJSON, time.Now().Add(5*time.Minute), now,
		))
	mock.ExpectExec("DELETE FROM webauthn_ceremonies WHERE token_hash = \\?").
		WithArgs(savedHash).
		WillReturnResult(sqlmock.NewResult(0, 1))
	mock.ExpectQuery("FROM webauthn_credentials WHERE mailbox_id = \\? AND rp_id = \\?").
		WithArgs(7, "mail.example.com").
		WillReturnRows(sqlmock.NewRows(webAuthnDBColumns))
	mock.ExpectExec("INSERT INTO webauthn_credentials").
		WillReturnResult(sqlmock.NewResult(19, 1))
	mock.ExpectQuery("FROM webauthn_credentials WHERE id = \\? AND mailbox_id = \\?").
		WithArgs(19, 7).
		WillReturnRows(sqlmock.NewRows(webAuthnDBColumns).AddRow(
			19, 7, "mail.example.com", vk.credID, vk.cosePub,
			"none", "none", vk.aaguid, uint32(1), false,
			"platform", "internal,hybrid", uint8(0x5d), true, true,
			"YubiKey 5C", sql.NullTime{}, now, now,
		))
	mock.ExpectExec("INSERT INTO log").
		WithArgs(7, "register_webauthn", "webauthn", 19, "", auditDiffExcludesKey{}).
		WillReturnResult(sqlmock.NewResult(1, 1))

	reqFinish := httptest.NewRequest(http.MethodPost, "/webauthn/register/finish", bytes.NewReader(attBody)).WithContext(userCtx)
	reqFinish.Header.Set("Content-Type", "application/json")
	reqFinish.AddCookie(ceremonyCookie)
	recFinish := httptest.NewRecorder()
	h.FinishWebAuthnRegistration(recFinish, reqFinish)
	if recFinish.Code != http.StatusOK {
		t.Fatalf("FinishWebAuthnRegistration status = %d, body = %s", recFinish.Code, recFinish.Body.String())
	}

	// 3. Replaying the same single-use ceremony cookie must fail with 400
	mock.ExpectQuery("FROM webauthn_ceremonies WHERE token_hash = \\?").
		WithArgs(savedHash).
		WillReturnError(sql.ErrNoRows)

	reqReplay := httptest.NewRequest(http.MethodPost, "/webauthn/register/finish", bytes.NewReader(attBody)).WithContext(userCtx)
	reqReplay.Header.Set("Content-Type", "application/json")
	reqReplay.AddCookie(ceremonyCookie)
	recReplay := httptest.NewRecorder()
	h.FinishWebAuthnRegistration(recReplay, reqReplay)
	if recReplay.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 Bad Request on replayed ceremony cookie, got %d", recReplay.Code)
	}

	// 4. DeleteWebAuthnCredential
	mock.ExpectQuery("FROM webauthn_credentials WHERE id = \\? AND mailbox_id = \\?").
		WithArgs(19, 7).
		WillReturnRows(sqlmock.NewRows(webAuthnDBColumns).AddRow(
			19, 7, "mail.example.com", vk.credID, vk.cosePub,
			"none", "none", vk.aaguid, uint32(1), false,
			"platform", "internal,hybrid", uint8(0x5d), true, true,
			"YubiKey 5C", sql.NullTime{}, now, now,
		))
	mock.ExpectQuery("SELECT require_2fa FROM domains WHERE id = \\? AND deleted_at IS NULL").
		WithArgs(1).
		WillReturnRows(sqlmock.NewRows([]string{"require_2fa"}).AddRow(false))
	mock.ExpectExec(regexp.QuoteMeta("DELETE FROM webauthn_credentials WHERE id = ? AND mailbox_id = ?")).
		WithArgs(19, 7).
		WillReturnResult(sqlmock.NewResult(0, 1))
	mock.ExpectExec("INSERT INTO log").
		WithArgs(7, "delete_webauthn", "webauthn", 19, auditDiffExcludesKey{}, "").
		WillReturnResult(sqlmock.NewResult(2, 1))

	reqDel := httptest.NewRequest(http.MethodPost, "/webauthn/credentials/delete/19", nil).WithContext(userCtx)
	reqDel.SetPathValue("id", "19")
	recDel := httptest.NewRecorder()
	h.DeleteWebAuthnCredential(recDel, reqDel)
	if recDel.Code != http.StatusSeeOther {
		t.Fatalf("DeleteWebAuthnCredential status = %d, want 303", recDel.Code)
	}

	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatalf("unmet sqlmock expectations: %v", err)
	}
}

func TestWebAuthn2FAAndPasswordlessPasskeyLoginCeremonies(t *testing.T) {
	resetRateLimiters()
	db, mock, err := sqlmock.New()
	if err != nil {
		t.Fatalf("sqlmock.New: %v", err)
	}
	defer db.Close()

	cfg := newTestWebAuthnConfig()
	st := store.New(db)
	h := NewAuthHandler(cfg, st, newTestRenderer(t, cfg), auditlog.NewWithStore(st))
	vk := newVirtualWebAuthnKey(t)
	now := time.Date(2026, 11, 10, 15, 30, 0, 0, time.UTC)

	storedCredRow := func(signCnt uint32) *sqlmock.Rows {
		return sqlmock.NewRows(webAuthnDBColumns).AddRow(
			19, 7, "mail.example.com", vk.credID, vk.cosePub,
			"none", "none", vk.aaguid, signCnt, false,
			"platform", "internal,hybrid", uint8(0x1d), true, true,
			"Laptop Passkey", sql.NullTime{}, now, now,
		)
	}

	// --- Part A: Second-Factor (2FA) WebAuthn Login ---
	preToken, err := session.NewPre2FA(7)
	if err != nil {
		t.Fatalf("session.CreatePre2FA: %v", err)
	}
	preCookie := &http.Cookie{Name: Pre2FACookieName, Value: preToken}

	var hash2FA, json2FA string
	mock.ExpectQuery("FROM webauthn_credentials WHERE mailbox_id = \\? AND rp_id = \\?").
		WithArgs(7, "mail.example.com").
		WillReturnRows(storedCredRow(1))
	mock.ExpectExec("INSERT INTO webauthn_ceremonies").
		WithArgs(captureStringArg{&hash2FA}, "2fa", 7, "", captureStringArg{&json2FA}, sqlmock.AnyArg()).
		WillReturnResult(sqlmock.NewResult(0, 1))

	req2FABegin := httptest.NewRequest(http.MethodPost, "/login/2fa/webauthn/begin", nil)
	req2FABegin.RemoteAddr = "198.51.100.10:12345"
	req2FABegin.AddCookie(preCookie)
	rec2FABegin := httptest.NewRecorder()
	h.BeginWebAuthn2FALogin(rec2FABegin, req2FABegin)
	if rec2FABegin.Code != http.StatusOK {
		t.Fatalf("BeginWebAuthn2FALogin status = %d, body = %s", rec2FABegin.Code, rec2FABegin.Body.String())
	}

	var assertOpts struct {
		PublicKey struct {
			Challenge        string `json:"challenge"`
			UserVerification string `json:"userVerification"`
		} `json:"publicKey"`
	}
	if err := json.Unmarshal(rec2FABegin.Body.Bytes(), &assertOpts); err != nil {
		t.Fatalf("unmarshal 2fa assertion options: %v", err)
	}
	var cCookie *http.Cookie
	for _, c := range rec2FABegin.Result().Cookies() {
		if c.Name == WebAuthnCeremonyCookieName {
			cCookie = c
		}
	}

	assertBody := vk.buildAssertionJSON(t, "mail.example.com", "https://mail.example.com", assertOpts.PublicKey.Challenge, nil)

	mock.ExpectQuery("FROM webauthn_ceremonies WHERE token_hash = \\?").
		WithArgs(hash2FA).
		WillReturnRows(sqlmock.NewRows(webAuthnCeremonyColumns).AddRow(
			hash2FA, "2fa", 7, "", json2FA, time.Now().Add(5*time.Minute), now,
		))
	mock.ExpectExec("DELETE FROM webauthn_ceremonies WHERE token_hash = \\?").
		WithArgs(hash2FA).
		WillReturnResult(sqlmock.NewResult(0, 1))
	mock.ExpectQuery("FROM webauthn_credentials WHERE mailbox_id = \\? AND rp_id = \\?").
		WithArgs(7, "mail.example.com").
		WillReturnRows(storedCredRow(1))
	mock.ExpectExec("UPDATE webauthn_credentials").
		WithArgs(uint32(2), false, true, uint8(0x1d), 19).
		WillReturnResult(sqlmock.NewResult(0, 1))
	mock.ExpectQuery("SELECT m.local_part, d.name, m.domain_id, m.is_site_admin, m.is_domain_admin FROM mailboxes m JOIN domains d").
		WithArgs(7).
		WillReturnRows(sqlmock.NewRows([]string{"local_part", "name", "domain_id", "is_site_admin", "is_domain_admin"}).
			AddRow("alice", "example.com", 1, false, false))
	mock.ExpectExec("INSERT INTO log").
		WillReturnResult(sqlmock.NewResult(1, 1))

	req2FAFinish := httptest.NewRequest(http.MethodPost, "/login/2fa/webauthn/finish", bytes.NewReader(assertBody))
	req2FAFinish.RemoteAddr = "198.51.100.10:12345"
	req2FAFinish.Header.Set("Content-Type", "application/json")
	req2FAFinish.AddCookie(preCookie)
	req2FAFinish.AddCookie(cCookie)
	rec2FAFinish := httptest.NewRecorder()
	h.FinishWebAuthn2FALogin(rec2FAFinish, req2FAFinish)
	if rec2FAFinish.Code != http.StatusOK {
		t.Fatalf("FinishWebAuthn2FALogin status = %d, body = %s", rec2FAFinish.Code, rec2FAFinish.Body.String())
	}
	if _, stillExists := session.GetPre2FA(preToken); stillExists {
		t.Fatal("expected pre-2FA session to be deleted upon successful WebAuthn 2FA")
	}

	// --- Part B: Passwordless Passkey Login (requires UserVerification = required) ---
	resetRateLimiters()
	var hashPK, jsonPK string
	mock.ExpectExec("INSERT INTO webauthn_ceremonies").
		WithArgs(captureStringArg{&hashPK}, "passkey", 0, "", captureStringArg{&jsonPK}, sqlmock.AnyArg()).
		WillReturnResult(sqlmock.NewResult(0, 1))

	reqPKBegin := httptest.NewRequest(http.MethodPost, "/login/passkey/begin", nil)
	reqPKBegin.RemoteAddr = "198.51.100.20:12345"
	recPKBegin := httptest.NewRecorder()
	h.BeginPasskeyLogin(recPKBegin, reqPKBegin)
	if recPKBegin.Code != http.StatusOK {
		t.Fatalf("BeginPasskeyLogin status = %d, body = %s", recPKBegin.Code, recPKBegin.Body.String())
	}
	if err := json.Unmarshal(recPKBegin.Body.Bytes(), &assertOpts); err != nil {
		t.Fatalf("unmarshal passkey assertion options: %v", err)
	}
	if assertOpts.PublicKey.UserVerification != "required" {
		t.Fatalf("BeginPasskeyLogin userVerification = %q, want %q", assertOpts.PublicKey.UserVerification, "required")
	}
	var pkCookie *http.Cookie
	for _, c := range recPKBegin.Result().Cookies() {
		if c.Name == WebAuthnCeremonyCookieName {
			pkCookie = c
		}
	}

	userHandle := computeWebAuthnUserHandle(cfg, 7)
	pkAssertBody := vk.buildAssertionJSON(t, "mail.example.com", "https://mail.example.com", assertOpts.PublicKey.Challenge, userHandle)

	mock.ExpectQuery("FROM webauthn_ceremonies WHERE token_hash = \\?").
		WithArgs(hashPK).
		WillReturnRows(sqlmock.NewRows(webAuthnCeremonyColumns).AddRow(
			hashPK, "passkey", 0, "", jsonPK, time.Now().Add(5*time.Minute), now,
		))
	mock.ExpectExec("DELETE FROM webauthn_ceremonies WHERE token_hash = \\?").
		WithArgs(hashPK).
		WillReturnResult(sqlmock.NewResult(0, 1))
	mock.ExpectQuery("FROM webauthn_credentials WHERE rp_id = \\? AND credential_id = \\?").
		WithArgs("mail.example.com", vk.credID).
		WillReturnRows(storedCredRow(2))
	mock.ExpectQuery("SELECT m.local_part, d.name, m.domain_id, m.is_site_admin, m.is_domain_admin FROM mailboxes m JOIN domains d").
		WithArgs(7).
		WillReturnRows(sqlmock.NewRows([]string{"local_part", "name", "domain_id", "is_site_admin", "is_domain_admin"}).
			AddRow("alice", "example.com", 1, false, false))
	mock.ExpectQuery("FROM webauthn_credentials WHERE mailbox_id = \\? AND rp_id = \\?").
		WithArgs(7, "mail.example.com").
		WillReturnRows(storedCredRow(2))
	mock.ExpectExec("UPDATE webauthn_credentials").
		WithArgs(uint32(3), false, true, uint8(0x1d), 19).
		WillReturnResult(sqlmock.NewResult(0, 1))
	mock.ExpectQuery("SELECT m.local_part, d.name, m.domain_id, m.is_site_admin, m.is_domain_admin FROM mailboxes m JOIN domains d").
		WithArgs(7).
		WillReturnRows(sqlmock.NewRows([]string{"local_part", "name", "domain_id", "is_site_admin", "is_domain_admin"}).
			AddRow("alice", "example.com", 1, false, false))
	mock.ExpectExec("INSERT INTO log").
		WillReturnResult(sqlmock.NewResult(2, 1))

	reqPKFinish := httptest.NewRequest(http.MethodPost, "/login/passkey/finish", bytes.NewReader(pkAssertBody))
	reqPKFinish.RemoteAddr = "198.51.100.20:12345"
	reqPKFinish.Header.Set("Content-Type", "application/json")
	reqPKFinish.AddCookie(pkCookie)
	recPKFinish := httptest.NewRecorder()
	h.FinishPasskeyLogin(recPKFinish, reqPKFinish)
	if recPKFinish.Code != http.StatusOK {
		t.Fatalf("FinishPasskeyLogin status = %d, body = %s", recPKFinish.Code, recPKFinish.Body.String())
	}
	if !strings.Contains(recPKFinish.Body.String(), `"/mailboxes/edit/7"`) {
		t.Fatalf("expected self-service landing redirect for regular user passkey login, got: %s", recPKFinish.Body.String())
	}

	// --- Part C: Forged userHandle in Passkey Login is rejected with 401 ---
	resetRateLimiters()
	var hashBad, jsonBad string
	mock.ExpectExec("INSERT INTO webauthn_ceremonies").
		WithArgs(captureStringArg{&hashBad}, "passkey", 0, "", captureStringArg{&jsonBad}, sqlmock.AnyArg()).
		WillReturnResult(sqlmock.NewResult(0, 1))

	reqBadBegin := httptest.NewRequest(http.MethodPost, "/login/passkey/begin", nil)
	reqBadBegin.RemoteAddr = "198.51.100.30:12345"
	recBadBegin := httptest.NewRecorder()
	h.BeginPasskeyLogin(recBadBegin, reqBadBegin)
	_ = json.Unmarshal(recBadBegin.Body.Bytes(), &assertOpts)
	var badCookie *http.Cookie
	for _, c := range recBadBegin.Result().Cookies() {
		if c.Name == WebAuthnCeremonyCookieName {
			badCookie = c
		}
	}

	forgedHandle := computeWebAuthnUserHandle(cfg, 999)
	badAssertBody := vk.buildAssertionJSON(t, "mail.example.com", "https://mail.example.com", assertOpts.PublicKey.Challenge, forgedHandle)

	mock.ExpectQuery("FROM webauthn_ceremonies WHERE token_hash = \\?").
		WithArgs(hashBad).
		WillReturnRows(sqlmock.NewRows(webAuthnCeremonyColumns).AddRow(
			hashBad, "passkey", 0, "", jsonBad, time.Now().Add(5*time.Minute), now,
		))
	mock.ExpectExec("DELETE FROM webauthn_ceremonies WHERE token_hash = \\?").
		WithArgs(hashBad).
		WillReturnResult(sqlmock.NewResult(0, 1))
	mock.ExpectQuery("FROM webauthn_credentials WHERE rp_id = \\? AND credential_id = \\?").
		WithArgs("mail.example.com", vk.credID).
		WillReturnRows(storedCredRow(3))

	reqBadFinish := httptest.NewRequest(http.MethodPost, "/login/passkey/finish", bytes.NewReader(badAssertBody))
	reqBadFinish.RemoteAddr = "198.51.100.30:12345"
	reqBadFinish.Header.Set("Content-Type", "application/json")
	reqBadFinish.AddCookie(badCookie)
	recBadFinish := httptest.NewRecorder()
	h.FinishPasskeyLogin(recBadFinish, reqBadFinish)
	if recBadFinish.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 Unauthorized on forged userHandle, got %d (%s)", recBadFinish.Code, recBadFinish.Body.String())
	}

	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatalf("unmet sqlmock expectations: %v", err)
	}
}
