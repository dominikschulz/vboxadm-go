package handler

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/DATA-DOG/go-sqlmock"
	"github.com/pquerna/otp/totp"
	"github.com/dominikschulz/vboxadm-go/internal/auditlog"
	"github.com/dominikschulz/vboxadm-go/internal/authz"
	"github.com/dominikschulz/vboxadm-go/internal/config"
	"github.com/dominikschulz/vboxadm-go/internal/crypto"
	"github.com/dominikschulz/vboxadm-go/internal/crypto/argon2id"
	"github.com/dominikschulz/vboxadm-go/internal/dnshealth"
	"github.com/dominikschulz/vboxadm-go/internal/oidc"
	"github.com/dominikschulz/vboxadm-go/internal/ratelimit"
	"github.com/dominikschulz/vboxadm-go/internal/session"
	"github.com/dominikschulz/vboxadm-go/internal/store"
)

func TestPhase5_StepUpPasswordChangeAndSessionRevocation(t *testing.T) {
	session.UseStore(session.NewInMemoryStore())
	db, mock, err := sqlmock.New()
	if err != nil {
		t.Fatalf("sqlmock.New: %v", err)
	}
	defer db.Close()

	cfg := &config.Config{}
	cfg.Auth.EnableRegularUsers = true
	cfg.Auth.EnableTOTP = true
	cfg.Totp.EncryptionKey = newTestEncryptionKey(t)
	st := store.New(db)
	h := NewAuthHandler(cfg, st, newTestRenderer(t, cfg), auditlog.NewWithStore(st))

	// Create 2 sessions for user 42
	tok1, _ := session.NewWithOptions(session.NewSessionOptions{
		UserID: 42, DomainID: 1, Email: "alice@example.com", IPAddress: "198.51.100.1", UserAgent: "Firefox/128.0",
	})
	tok2, _ := session.NewWithOptions(session.NewSessionOptions{
		UserID: 42, DomainID: 1, Email: "alice@example.com", IPAddress: "198.51.100.2", UserAgent: "Chrome/128.0",
	})
	sess1, _ := session.Get(tok1)

	// 1. ChangePasswordPost without step-up is rejected without touching DB
	formPw := url.Values{"new_password": {"VeryStrongNewPass!99"}, "confirm_password": {"VeryStrongNewPass!99"}}
	reqNoStep := httptest.NewRequest(http.MethodPost, "/security/password", strings.NewReader(formPw.Encode())).
		WithContext(session.ContextWithSession(t.Context(), sess1))
	reqNoStep.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	recNoStep := httptest.NewRecorder()
	h.ChangePasswordPost(recNoStep, reqNoStep)
	if recNoStep.Code != http.StatusSeeOther || !hasFlashCookie(recNoStep, "error") {
		t.Fatalf("expected error flash when changing password without step-up, got %d", recNoStep.Code)
	}

	// 2. StepUpPost with valid password + TOTP unlocks step-up on tok1
	pwHash, _ := argon2id.Generate("CurrentStrongPass!1", 0)
	key, _ := totp.Generate(totp.GenerateOpts{Issuer: "vboxadm", AccountName: "alice@example.com"})
	encSec, _ := crypto.Encrypt([]byte(key.Secret()), cfg.Totp.EncryptionKey)
	totpCode, _ := totp.GenerateCode(key.Secret(), time.Now())

	mock.ExpectQuery(regexp.QuoteMeta("SELECT password FROM mailboxes WHERE id = ? AND deleted_at IS NULL")).
		WithArgs(42).
		WillReturnRows(sqlmock.NewRows([]string{"password"}).AddRow(pwHash))
	mock.ExpectQuery(regexp.QuoteMeta("SELECT secret, last_used_step FROM totp_secrets WHERE mailbox_id = ? AND is_active = 1")).
		WithArgs(42).
		WillReturnRows(sqlmock.NewRows([]string{"secret", "last_used_step"}).AddRow(encSec, nil))
	mock.ExpectExec(regexp.QuoteMeta("UPDATE totp_secrets")).
		WithArgs(sqlmock.AnyArg(), 42, sqlmock.AnyArg()).
		WillReturnResult(sqlmock.NewResult(0, 1))
	mock.ExpectExec(regexp.QuoteMeta("INSERT INTO log")).
		WithArgs(42, "step_up_auth", "user", 42, "{}", sqlmock.AnyArg()).
		WillReturnResult(sqlmock.NewResult(1, 1))

	stepForm := url.Values{"current_password": {"CurrentStrongPass!1"}, "totp_code": {totpCode}}
	reqStep := httptest.NewRequest(http.MethodPost, "/security/step-up", strings.NewReader(stepForm.Encode())).
		WithContext(session.ContextWithSession(t.Context(), sess1))
	reqStep.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	reqStep.AddCookie(&http.Cookie{Name: session.CookieName, Value: tok1})
	recStep := httptest.NewRecorder()
	h.StepUpPost(recStep, reqStep)
	if recStep.Code != http.StatusSeeOther || !hasFlashCookie(recStep, "success") {
		t.Fatalf("expected successful step-up redirect, got %d", recStep.Code)
	}

	// Reload sess1 -> HasRecentStepUp is now true!
	sess1, _ = session.Get(tok1)
	if !sess1.HasRecentStepUp(session.DefaultStepUpWindow) {
		t.Fatal("expected StepUpAt to be set after StepUpPost")
	}

	// 3. ChangePasswordPost rejects password violating policy (too short)
	shortForm := url.Values{"new_password": {"short1!"}, "confirm_password": {"short1!"}}
	reqShort := httptest.NewRequest(http.MethodPost, "/security/password", strings.NewReader(shortForm.Encode())).
		WithContext(session.ContextWithSession(t.Context(), sess1))
	reqShort.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	recShort := httptest.NewRecorder()
	h.ChangePasswordPost(recShort, reqShort)
	if !hasFlashCookie(recShort, "error") {
		t.Fatal("expected password policy violation flash error for short password")
	}

	// 4. ChangePasswordPost with valid strong password updates hash and revokes tok2 while keeping tok1
	mock.ExpectExec(regexp.QuoteMeta("UPDATE mailboxes SET password = ?, pw_ts = NOW() WHERE id = ? AND deleted_at IS NULL")).
		WithArgs(sqlmock.AnyArg(), 42).
		WillReturnResult(sqlmock.NewResult(0, 1))
	mock.ExpectExec(regexp.QuoteMeta("INSERT INTO log")).
		WithArgs(42, "change_password", "mailbox", 42, "{}", sqlmock.AnyArg()).
		WillReturnResult(sqlmock.NewResult(2, 1))

	reqOK := httptest.NewRequest(http.MethodPost, "/security/password", strings.NewReader(formPw.Encode())).
		WithContext(session.ContextWithSession(t.Context(), sess1))
	reqOK.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	recOK := httptest.NewRecorder()
	h.ChangePasswordPost(recOK, reqOK)
	if recOK.Code != http.StatusSeeOther || !hasFlashCookie(recOK, "success") {
		t.Fatalf("expected successful password update, got %d", recOK.Code)
	}
	if _, ok := session.Get(tok1); !ok {
		t.Fatal("expected current session tok1 to remain valid after own password change")
	}
	if _, ok := session.Get(tok2); ok {
		t.Fatal("expected other session tok2 to be revoked on own password change")
	}

	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatalf("unmet expectations: %v", err)
	}
}

func TestPhase5_Mandatory2FAForcedEnrollmentGateAndRotation(t *testing.T) {
	resetRateLimiters()
	session.UseStore(session.NewInMemoryStore())

	db, mock, err := sqlmock.New()
	if err != nil {
		t.Fatalf("sqlmock.New: %v", err)
	}
	defer db.Close()

	cfg := &config.Config{}
	cfg.Auth.EnableRegularUsers = true
	cfg.Auth.EnableTOTP = true
	cfg.Auth.Require2FA = "admins"
	cfg.Totp.EncryptionKey = newTestEncryptionKey(t)

	az, err := authz.New(cfg)
	if err != nil {
		t.Fatalf("authz.New: %v", err)
	}
	st := store.New(db)
	h := NewAuthHandler(cfg, st, newTestRenderer(t, cfg), auditlog.NewWithStore(st)).WithAuthorizer(az)

	pwHash, _ := argon2id.Generate("AdminSecretPass123!", 0)

	// Admin logs in without any 2FA enrolled -> redirected to /security with Requires2FASetup=true
	mock.ExpectQuery("SELECT\\s+m\\.id,\\s+m\\.password,\\s+s\\.secret\\s+FROM\\s+mailboxes m").
		WithArgs("admin", "example.com").
		WillReturnRows(sqlmock.NewRows([]string{"id", "password", "secret"}).AddRow(10, pwHash, nil))
	mock.ExpectQuery("SELECT\\s+m\\.local_part").
		WithArgs(10).
		WillReturnRows(sqlmock.NewRows([]string{"local_part", "name", "domain_id", "is_site_admin", "is_domain_admin"}).
			AddRow("admin", "example.com", 1, true, false))
	mock.ExpectExec(regexp.QuoteMeta("INSERT INTO log")).
		WithArgs(10, "login", "user", 10, "{}", sqlmock.AnyArg()).
		WillReturnResult(sqlmock.NewResult(1, 1))

	loginForm := url.Values{"email": {"admin@example.com"}, "password": {"AdminSecretPass123!"}}
	req := httptest.NewRequest(http.MethodPost, "/login", strings.NewReader(loginForm.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.RemoteAddr = "198.51.100.50:1234"
	rec := httptest.NewRecorder()
	h.LoginPost(rec, req)

	if rec.Code != http.StatusSeeOther || rec.Header().Get("Location") != "/security" {
		t.Fatalf("expected mandatory 2FA redirect to /security, got %d (%s)", rec.Code, rec.Header().Get("Location"))
	}

	var origCookie *http.Cookie
	for _, c := range rec.Result().Cookies() {
		if c.Name == session.CookieName {
			origCookie = c
		}
	}
	if origCookie == nil {
		t.Fatal("expected restricted session cookie")
	}
	origSess, ok := session.Get(origCookie.Value)
	if !ok || !origSess.Requires2FASetup {
		t.Fatalf("expected Requires2FASetup=true session, got ok=%v sess=%+v", ok, origSess)
	}

	// Enrolling TOTP rotates session ID and clears Requires2FASetup
	key, _ := totp.Generate(totp.GenerateOpts{Issuer: "vboxadm", AccountName: "admin@example.com"})
	session.UpdateWithTOTPSecret(origCookie.Value, key.Secret())
	origSess, _ = session.Get(origCookie.Value)
	code, _ := totp.GenerateCode(key.Secret(), time.Now())

	now := time.Now()
	mock.ExpectQuery(regexp.QuoteMeta("SELECT is_active, updated_at FROM totp_secrets WHERE mailbox_id = ?")).
		WithArgs(10).
		WillReturnRows(sqlmock.NewRows([]string{"is_active", "updated_at"}))
	mock.ExpectQuery(regexp.QuoteMeta("SELECT id, mailbox_id, is_active, created_at, updated_at FROM totp_secrets WHERE mailbox_id = ?")).
		WithArgs(10).
		WillReturnError(sql.ErrNoRows)
	mock.ExpectExec(regexp.QuoteMeta("INSERT INTO totp_secrets")).
		WithArgs(10, sqlmock.AnyArg()).
		WillReturnResult(sqlmock.NewResult(1, 1))
	mock.ExpectQuery(regexp.QuoteMeta("SELECT id, mailbox_id, is_active, created_at, updated_at FROM totp_secrets WHERE mailbox_id = ?")).
		WithArgs(10).
		WillReturnRows(sqlmock.NewRows([]string{"id", "mailbox_id", "is_active", "created_at", "updated_at"}).AddRow(1, 10, true, now, now))
	mock.ExpectExec(regexp.QuoteMeta("INSERT INTO log")).
		WithArgs(10, "update_totp", "totp", 10, sqlmock.AnyArg(), sqlmock.AnyArg()).
		WillReturnResult(sqlmock.NewResult(2, 1))

	verifyForm := url.Values{"action": {"verify"}, "totp_code": {code}}
	reqEnroll := httptest.NewRequest(http.MethodPost, "/security", strings.NewReader(verifyForm.Encode())).
		WithContext(session.ContextWithSession(t.Context(), origSess))
	reqEnroll.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	reqEnroll.AddCookie(origCookie)
	recEnroll := httptest.NewRecorder()
	h.Enroll2FA(recEnroll, reqEnroll)

	if recEnroll.Code != http.StatusSeeOther {
		t.Fatalf("expected 303 after TOTP enrollment, got %d", recEnroll.Code)
	}
	var rotatedCookie *http.Cookie
	for _, c := range recEnroll.Result().Cookies() {
		if c.Name == session.CookieName {
			rotatedCookie = c
		}
	}
	if rotatedCookie == nil || rotatedCookie.Value == origCookie.Value {
		t.Fatal("expected session ID to rotate upon clearing Requires2FASetup")
	}
	if _, stillValid := session.Get(origCookie.Value); stillValid {
		t.Fatal("expected old restricted session token to be revoked after rotation")
	}
	newSess, ok := session.Get(rotatedCookie.Value)
	if !ok || newSess.Requires2FASetup {
		t.Fatalf("expected rotated session with Requires2FASetup=false, got ok=%v sess=%+v", ok, newSess)
	}

	// Attempting to disable TOTP while mandatory 2FA applies (and no WebAuthn key exists) must be blocked!
	newSess.StepUpAt = time.Now()
	mock.ExpectQuery(regexp.QuoteMeta("SELECT is_active, updated_at FROM totp_secrets WHERE mailbox_id = ?")).
		WithArgs(10).
		WillReturnRows(sqlmock.NewRows([]string{"is_active", "updated_at"}).AddRow(true, now))

	disableForm := url.Values{"action": {"disable"}}
	reqDis := httptest.NewRequest(http.MethodPost, "/security", strings.NewReader(disableForm.Encode())).
		WithContext(session.ContextWithSession(t.Context(), newSess))
	reqDis.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	recDis := httptest.NewRecorder()
	h.Enroll2FA(recDis, reqDis)
	if recDis.Code != http.StatusOK || !strings.Contains(recDis.Body.String(), "mandatory for your account") {
		t.Fatalf("expected mandatory 2FA block on TOTP disable, got %d", recDis.Code)
	}
}

func TestPhase5_TOTPReplayProtectionAndRecoveryCodes(t *testing.T) {
	resetRateLimiters()
	session.UseStore(session.NewInMemoryStore())

	// 1. Direct unit test of validateTOTPWithReplay
	key, _ := totp.Generate(totp.GenerateOpts{Issuer: "vboxadm", AccountName: "replay@example.com"})
	now := time.Now().UTC()
	code, _ := totp.GenerateCode(key.Secret(), now)

	step, ok := validateTOTPWithReplay(code, key.Secret(), now, sql.NullInt64{Valid: false})
	if !ok || step <= 0 {
		t.Fatalf("expected first TOTP use to succeed, got step=%d ok=%v", step, ok)
	}
	if _, okReplay := validateTOTPWithReplay(code, key.Secret(), now, sql.NullInt64{Int64: step, Valid: true}); okReplay {
		t.Fatal("expected replayed TOTP code in same step to be rejected")
	}

	// 2. Recovery code generation & single-use login consumption
	plainCodes, hashes, err := store.GenerateRecoveryCodes(10)
	if err != nil || len(plainCodes) != 10 || len(hashes) != 10 {
		t.Fatalf("GenerateRecoveryCodes: len=%d err=%v", len(plainCodes), err)
	}
	if !store.VerifyRecoveryCode(plainCodes[0], hashes[0]) {
		t.Fatal("expected generated recovery code to verify against its salted hash")
	}
	if !store.VerifyRecoveryCode(strings.ToLower(strings.ReplaceAll(plainCodes[0], "-", " ")), hashes[0]) {
		t.Fatal("expected case/dash-insensitive recovery code verification")
	}
	if store.VerifyRecoveryCode("WRONG-WRONG-WRONG", hashes[0]) {
		t.Fatal("expected wrong recovery code to fail verification")
	}

	// 3. Recovery code login flow via Verify2FAPost
	db, mock, err := sqlmock.New()
	if err != nil {
		t.Fatalf("sqlmock.New: %v", err)
	}
	defer db.Close()

	cfg := &config.Config{}
	cfg.Auth.EnableTOTP = true
	cfg.Totp.EncryptionKey = newTestEncryptionKey(t)
	st := store.New(db)
	h := NewAuthHandler(cfg, st, newTestRenderer(t, cfg), auditlog.NewWithStore(st))

	preTok, _ := session.NewPre2FA(77)
	mock.ExpectQuery(regexp.QuoteMeta("SELECT id, mailbox_id, code_hash, used_at, created_at FROM totp_recovery_codes WHERE mailbox_id = ? AND used_at IS NULL")).
		WithArgs(77).
		WillReturnRows(sqlmock.NewRows([]string{"id", "mailbox_id", "code_hash", "used_at", "created_at"}).
			AddRow(5, 77, hashes[0], sql.NullTime{}, now))
	mock.ExpectExec(regexp.QuoteMeta("UPDATE totp_recovery_codes")).
		WithArgs(5, 77).
		WillReturnResult(sqlmock.NewResult(0, 1))
	mock.ExpectQuery("SELECT\\s+m\\.local_part").
		WithArgs(77).
		WillReturnRows(sqlmock.NewRows([]string{"local_part", "name", "domain_id", "is_site_admin", "is_domain_admin"}).
			AddRow("alice", "example.com", 1, true, false))
	mock.ExpectExec(regexp.QuoteMeta("INSERT INTO log")).
		WithArgs(77, "login", "user", 77, "{}", sqlmock.AnyArg()).
		WillReturnResult(sqlmock.NewResult(1, 1))
	mock.ExpectExec(regexp.QuoteMeta("INSERT INTO log")).
		WithArgs(77, "use_recovery_code", "totp", 77, "{}", sqlmock.AnyArg()).
		WillReturnResult(sqlmock.NewResult(2, 1))

	recForm := url.Values{"recovery_code": {plainCodes[0]}}
	reqRec := httptest.NewRequest(http.MethodPost, "/login/2fa", strings.NewReader(recForm.Encode()))
	reqRec.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	reqRec.RemoteAddr = "198.51.100.77:1234"
	reqRec.AddCookie(&http.Cookie{Name: Pre2FACookieName, Value: preTok})
	recRec := httptest.NewRecorder()
	h.Verify2FAPost(recRec, reqRec)

	if recRec.Code != http.StatusSeeOther || recRec.Header().Get("Location") != "/domains" {
		t.Fatalf("expected redirect to /domains after valid recovery code, got %d (%s)", recRec.Code, recRec.Header().Get("Location"))
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatalf("unmet expectations: %v", err)
	}
}

func TestPhase5_DovecotHTTPAuth_2FABlocksMainPW_AppPasswordScopesCIDRs_MasterUser_AuthPolicy(t *testing.T) {
	db, mock, err := sqlmock.New()
	if err != nil {
		t.Fatalf("sqlmock.New: %v", err)
	}
	defer db.Close()

	cfg := &config.Config{}
	cfg.Dovecot.Enabled = true
	cfg.Dovecot.AuthToken = "super-secret-dovecot-token"
	cfg.Dovecot.MailHomeFormat = "/srv/vmail/%d/%n"
	cfg.Dovecot.MailUID = 150
	cfg.Dovecot.MailGID = 150

	tracker := ratelimit.New(ratelimit.Options{})
	st := store.New(db)
	dh := NewDovecotHandler(cfg, st, tracker)

	dovecotCols := []string{
		"id", "domain_id", "local_part", "name", "password", "quota",
		"is_active", "is_active", "has_totp", "webauthn_count",
	}
	appPwCols := []string{
		"id", "mailbox_id", "name", "prefix", "password_hash", "scopes",
		"allowed_cidrs", "expires_at", "last_used_at", "last_used_ip", "created_at", "revoked_at",
	}

	callJSON := func(handlerFn http.HandlerFunc, target string, token string, body any) *httptest.ResponseRecorder {
		raw, _ := json.Marshal(body)
		req := httptest.NewRequest(http.MethodPost, target, bytes.NewReader(raw))
		req.Header.Set("Content-Type", "application/json")
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		rec := httptest.NewRecorder()
		handlerFn(rec, req)
		return rec
	}

	// 1. Missing/invalid bearer token -> 401
	recUnauth := callJSON(dh.Auth, "/internal/dovecot/auth", "wrong-token", map[string]string{"user": "a@b.c", "password": "x"})
	if recUnauth.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 for wrong bearer token, got %d", recUnauth.Code)
	}

	// 2. STRICT POLICY: Mailbox with active 2FA (TOTP) CANNOT use main account password over IMAP!
	mainHash, _ := argon2id.Generate("MainAccountPass123!", 0)
	mock.ExpectQuery("FROM mailboxes m").
		WithArgs("alice", "example.com").
		WillReturnRows(sqlmock.NewRows(dovecotCols).AddRow(
			42, 1, "alice", "example.com", mainHash, int64(52428800), true, true, true, 0,
		))
	recBlocked := callJSON(dh.Auth, "/internal/dovecot/auth", cfg.Dovecot.AuthToken, map[string]string{
		"user": "alice@example.com", "password": "MainAccountPass123!", "rip": "192.0.2.10", "service": "imap",
	})
	if recBlocked.Code != http.StatusUnauthorized || !strings.Contains(recBlocked.Body.String(), "2fa_requires_app_password") {
		t.Fatalf("expected 401 2fa_requires_app_password for 2FA user using main password, got %d: %s", recBlocked.Code, recBlocked.Body.String())
	}

	// 3. Same 2FA user succeeds with valid scoped & CIDR-matched App Password!
	prefix, fullAppPw, appHash, err := store.GenerateAppPasswordToken()
	if err != nil {
		t.Fatalf("GenerateAppPasswordToken: %v", err)
	}
	now := time.Now().UTC()
	mock.ExpectQuery("FROM mailboxes m").
		WithArgs("alice", "example.com").
		WillReturnRows(sqlmock.NewRows(dovecotCols).AddRow(
			42, 1, "alice", "example.com", mainHash, int64(52428800), true, true, true, 1,
		))
	mock.ExpectQuery("FROM app_passwords").
		WithArgs(42, prefix).
		WillReturnRows(sqlmock.NewRows(appPwCols).AddRow(
			9, 42, "Thunderbird", prefix, appHash, "imap,smtp", "192.0.2.0/24", sql.NullTime{}, sql.NullTime{}, sql.NullString{}, now, sql.NullTime{},
		))
	mock.ExpectExec(regexp.QuoteMeta("UPDATE app_passwords SET last_used_at = NOW(), last_used_ip = ? WHERE id = ?")).
		WithArgs("192.0.2.10", 9).
		WillReturnResult(sqlmock.NewResult(0, 1))

	recAppOK := callJSON(dh.Auth, "/internal/dovecot/auth", cfg.Dovecot.AuthToken, map[string]string{
		"user": "alice@example.com", "password": fullAppPw, "rip": "192.0.2.10", "service": "imap",
	})
	if recAppOK.Code != http.StatusOK || !strings.Contains(recAppOK.Body.String(), `"authenticated":true`) || !strings.Contains(recAppOK.Body.String(), `"*:bytes=52428800"`) {
		t.Fatalf("expected 200 OK for valid App Password, got %d: %s", recAppOK.Code, recAppOK.Body.String())
	}

	// 4. App Password scope check rejects pop3 when scopes = "imap,smtp"
	mock.ExpectQuery("FROM mailboxes m").
		WithArgs("alice", "example.com").
		WillReturnRows(sqlmock.NewRows(dovecotCols).AddRow(
			42, 1, "alice", "example.com", mainHash, int64(52428800), true, true, true, 1,
		))
	mock.ExpectQuery("FROM app_passwords").
		WithArgs(42, prefix).
		WillReturnRows(sqlmock.NewRows(appPwCols).AddRow(
			9, 42, "Thunderbird", prefix, appHash, "imap,smtp", "192.0.2.0/24", sql.NullTime{}, sql.NullTime{}, sql.NullString{}, now, sql.NullTime{},
		))
	recBadScope := callJSON(dh.Auth, "/internal/dovecot/auth", cfg.Dovecot.AuthToken, map[string]string{
		"user": "alice@example.com", "password": fullAppPw, "rip": "192.0.2.10", "service": "pop3",
	})
	if recBadScope.Code != http.StatusUnauthorized || !strings.Contains(recBadScope.Body.String(), "scope_denied") {
		t.Fatalf("expected 401 scope_denied for pop3 on imap,smtp app password, got %d: %s", recBadScope.Code, recBadScope.Body.String())
	}

	// 5. App Password CIDR check rejects IP outside 192.0.2.0/24
	mock.ExpectQuery("FROM mailboxes m").
		WithArgs("alice", "example.com").
		WillReturnRows(sqlmock.NewRows(dovecotCols).AddRow(
			42, 1, "alice", "example.com", mainHash, int64(52428800), true, true, true, 1,
		))
	mock.ExpectQuery("FROM app_passwords").
		WithArgs(42, prefix).
		WillReturnRows(sqlmock.NewRows(appPwCols).AddRow(
			9, 42, "Thunderbird", prefix, appHash, "imap,smtp", "192.0.2.0/24", sql.NullTime{}, sql.NullTime{}, sql.NullString{}, now, sql.NullTime{},
		))
	recBadCIDR := callJSON(dh.Auth, "/internal/dovecot/auth", cfg.Dovecot.AuthToken, map[string]string{
		"user": "alice@example.com", "password": fullAppPw, "rip": "198.51.100.99", "service": "imap",
	})
	if recBadCIDR.Code != http.StatusUnauthorized || !strings.Contains(recBadCIDR.Body.String(), "ip_not_allowed") {
		t.Fatalf("expected 401 ip_not_allowed for out-of-CIDR IP, got %d: %s", recBadCIDR.Code, recBadCIDR.Body.String())
	}

	// 6. Mailbox WITHOUT 2FA with legacy {PLAIN} password succeeds and transparently upgrades to Argon2id
	mock.ExpectQuery("FROM mailboxes m").
		WithArgs("bob", "example.com").
		WillReturnRows(sqlmock.NewRows(dovecotCols).AddRow(
			43, 1, "bob", "example.com", "{PLAIN}OldLegacyPass!", int64(10485760), true, true, false, 0,
		))
	mock.ExpectExec(regexp.QuoteMeta("UPDATE mailboxes SET password = ?, pw_ts = NOW() WHERE id = ? AND deleted_at IS NULL")).
		WithArgs(sqlmock.AnyArg(), 43).
		WillReturnResult(sqlmock.NewResult(0, 1))
	recLegacy := callJSON(dh.Auth, "/internal/dovecot/auth", cfg.Dovecot.AuthToken, map[string]string{
		"user": "bob@example.com", "password": "OldLegacyPass!", "rip": "192.0.2.20", "service": "imap",
	})
	if recLegacy.Code != http.StatusOK {
		t.Fatalf("expected 200 OK for non-2FA legacy rehash, got %d: %s", recLegacy.Code, recLegacy.Body.String())
	}

	// 7. Master User /internal/dovecot/user-check succeeds without password even when 2FA is active
	mock.ExpectQuery("FROM mailboxes m").
		WithArgs("alice", "example.com").
		WillReturnRows(sqlmock.NewRows(dovecotCols).AddRow(
			42, 1, "alice", "example.com", mainHash, int64(52428800), true, true, true, 1,
		))
	recUC := callJSON(dh.UserCheck, "/internal/dovecot/user-check", cfg.Dovecot.AuthToken, map[string]string{
		"user": "alice@example.com", "rip": "127.0.0.1", "service": "imap",
	})
	if recUC.Code != http.StatusOK || !strings.Contains(recUC.Body.String(), `"exists":true`) {
		t.Fatalf("expected 200 OK for active user-check, got %d: %s", recUC.Code, recUC.Body.String())
	}

	// 8. /internal/dovecot/auth-policy shares tracker: 5 failed reports -> allow returns status: -1
	for range 5 {
		recRep := callJSON(dh.AuthPolicy, "/internal/dovecot/auth-policy?command=report", cfg.Dovecot.AuthToken, map[string]any{
			"login": "victim@example.com", "remote": "203.0.113.55", "service": "imap", "success": false,
		})
		if recRep.Code != http.StatusOK {
			t.Fatalf("auth-policy report failed: %d", recRep.Code)
		}
	}
	recAllow := callJSON(dh.AuthPolicy, "/internal/dovecot/auth-policy?command=allow", cfg.Dovecot.AuthToken, map[string]any{
		"login": "victim@example.com", "remote": "203.0.113.55", "service": "imap",
	})
	if recAllow.Code != http.StatusOK || !strings.Contains(recAllow.Body.String(), `"status":-1`) {
		t.Fatalf("expected auth-policy status:-1 after 5 failures, got %d: %s", recAllow.Code, recAllow.Body.String())
	}

	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatalf("unmet expectations: %v", err)
	}
}

func TestPhase5_OIDCFullFlow_Discovery_JWKS_Authorize_PKCE_Token_UserInfo_Logout(t *testing.T) {
	session.UseStore(session.NewInMemoryStore())
	db, mock, err := sqlmock.New()
	if err != nil {
		t.Fatalf("sqlmock.New: %v", err)
	}
	defer db.Close()

	keyFile := filepath.Join(t.TempDir(), "oidc-es256.pem")
	signer, err := oidc.LoadOrGenerateSigner(keyFile)
	if err != nil {
		t.Fatalf("LoadOrGenerateSigner: %v", err)
	}

	secDigest := sha256.Sum256([]byte("webmail-client-secret"))
	cfg := &config.Config{}
	cfg.OIDC = config.OIDCConfig{
		Enabled:        true,
		Issuer:         "https://vboxadm.example.com",
		SigningKeyFile: keyFile,
		Clients: []config.OIDCClientConfig{
			{
				ID:                     "webmail",
				Name:                   "Example Webmail",
				SecretHash:             "sha256:" + hex.EncodeToString(secDigest[:]),
				RedirectURIs:           []string{"https://webmail.example.com/auth/callback"},
				PostLogoutRedirectURIs: []string{"https://webmail.example.com/logged-out"},
				SkipConsent:            true,
				AllowedScopes:          []string{"openid", "email", "profile"},
			},
		},
	}
	st := store.New(db)
	h := NewOIDCHandler(cfg, st, signer, newTestRenderer(t, cfg), auditlog.NewWithStore(st))

	// 1. Discovery matches exact contract with ../webmail
	recDisc := httptest.NewRecorder()
	h.Discovery(recDisc, httptest.NewRequest(http.MethodGet, "/.well-known/openid-configuration", nil))
	if recDisc.Code != http.StatusOK {
		t.Fatalf("Discovery status = %d", recDisc.Code)
	}
	var disc map[string]any
	if err := json.Unmarshal(recDisc.Body.Bytes(), &disc); err != nil {
		t.Fatalf("unmarshal discovery: %v", err)
	}
	if disc["issuer"] != "https://vboxadm.example.com" ||
		disc["authorization_endpoint"] != "https://vboxadm.example.com/oauth/authorize" ||
		disc["token_endpoint"] != "https://vboxadm.example.com/oauth/token" ||
		disc["userinfo_endpoint"] != "https://vboxadm.example.com/oauth/userinfo" ||
		disc["jwks_uri"] != "https://vboxadm.example.com/oauth/jwks.json" ||
		disc["end_session_endpoint"] != "https://vboxadm.example.com/oauth/logout" {
		t.Fatalf("discovery endpoints mismatch: %+v", disc)
	}

	// 2. JWKS serves ES256 P-256 key with matching kid
	recJWKS := httptest.NewRecorder()
	h.JWKS(recJWKS, httptest.NewRequest(http.MethodGet, "/oauth/jwks.json", nil))
	if recJWKS.Code != http.StatusOK || !strings.Contains(recJWKS.Body.String(), signer.KeyID()) || !strings.Contains(recJWKS.Body.String(), `"ES256"`) {
		t.Fatalf("unexpected JWKS response (%d): %s", recJWKS.Code, recJWKS.Body.String())
	}

	// 3. Unauthenticated /oauth/authorize redirects to /login?return_to=...
	verifier := "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk-extra-entropy"
	vSum := sha256.Sum256([]byte(verifier))
	challenge := base64.RawURLEncoding.EncodeToString(vSum[:])

	authURL := "/oauth/authorize?" + url.Values{
		"client_id":             {"webmail"},
		"redirect_uri":          {"https://webmail.example.com/auth/callback"},
		"response_type":         {"code"},
		"scope":                 {"openid email profile"},
		"state":                 {"st-999"},
		"nonce":                 {"nonce-abc"},
		"code_challenge":        {challenge},
		"code_challenge_method": {"S256"},
	}.Encode()

	recUnauth := httptest.NewRecorder()
	h.Authorize(recUnauth, httptest.NewRequest(http.MethodGet, authURL, nil))
	if recUnauth.Code != http.StatusSeeOther || !strings.HasPrefix(recUnauth.Header().Get("Location"), "/login?return_to=") {
		t.Fatalf("expected unauthenticated authorize redirect to /login?return_to=..., got %d (%s)", recUnauth.Code, recUnauth.Header().Get("Location"))
	}

	// 4. Authenticated user with Requires2FASetup=true is blocked and redirected to /security
	gateTok, _ := session.NewWithOptions(session.NewSessionOptions{
		UserID: 42, DomainID: 1, Email: "alice@example.com", Requires2FASetup: true, AuthMethods: []string{"pwd"},
	})
	mock.ExpectQuery("SELECT\\s+m\\.id,\\s+m\\.domain_id").
		WithArgs(42).
		WillReturnRows(sqlmock.NewRows([]string{
			"id", "domain_id", "local_part", "name", "is_active", "is_active", "is_site_admin", "is_domain_admin",
		}).AddRow(42, 1, "alice", "example.com", true, true, false, false))
	reqGate := httptest.NewRequest(http.MethodGet, authURL, nil)
	reqGate.AddCookie(&http.Cookie{Name: session.CookieName, Value: gateTok})
	recGate := httptest.NewRecorder()
	h.Authorize(recGate, reqGate)
	if recGate.Code != http.StatusSeeOther || recGate.Header().Get("Location") != "/security" {
		t.Fatalf("expected Requires2FASetup user to be redirected to /security from /oauth/authorize, got %d (%s)", recGate.Code, recGate.Header().Get("Location"))
	}

	// 5. Authenticated 2FA user receives single-use code (stored SHA-256 hashed)
	okTok, _ := session.NewWithOptions(session.NewSessionOptions{
		UserID: 42, DomainID: 1, Email: "alice@example.com", AuthMethods: []string{"pwd", "otp"},
	})
	var storedCodeHash string
	mock.ExpectQuery("SELECT\\s+m\\.id,\\s+m\\.domain_id").
		WithArgs(42).
		WillReturnRows(sqlmock.NewRows([]string{
			"id", "domain_id", "local_part", "name", "is_active", "is_active", "is_site_admin", "is_domain_admin",
		}).AddRow(42, 1, "alice", "example.com", true, true, false, false))
	mock.ExpectExec("INSERT INTO oauth_authorization_codes").
		WithArgs(captureStringArg{&storedCodeHash}, "webmail", 42, "https://webmail.example.com/auth/callback", "openid email profile", challenge, "nonce-abc", "pwd,otp", sqlmock.AnyArg()).
		WillReturnResult(sqlmock.NewResult(0, 1))
	mock.ExpectExec(regexp.QuoteMeta("INSERT INTO log")).
		WithArgs(42, "oidc_authorize", "oidc_client", 42, "{}", sqlmock.AnyArg()).
		WillReturnResult(sqlmock.NewResult(1, 1))

	reqAuth := httptest.NewRequest(http.MethodGet, authURL, nil)
	reqAuth.AddCookie(&http.Cookie{Name: session.CookieName, Value: okTok})
	recAuth := httptest.NewRecorder()
	h.Authorize(recAuth, reqAuth)
	if recAuth.Code != http.StatusFound {
		t.Fatalf("expected 302 redirect with auth code, got %d: %s", recAuth.Code, recAuth.Body.String())
	}
	cbURL, _ := url.Parse(recAuth.Header().Get("Location"))
	rawCode := cbURL.Query().Get("code")
	if rawCode == "" || cbURL.Query().Get("state") != "st-999" {
		t.Fatalf("unexpected callback redirect: %s", recAuth.Header().Get("Location"))
	}
	if storedCodeHash != session.HashToken(rawCode) {
		t.Fatalf("expected SHA-256(code) stored in DB, got %q != %q", storedCodeHash, session.HashToken(rawCode))
	}

	// 6. POST /oauth/token exchanges code + PKCE verifier -> ES256 id_token + access_token
	now := time.Now().UTC()
	var storedAccessHash string
	mock.ExpectExec("UPDATE oauth_authorization_codes").
		WithArgs(storedCodeHash).
		WillReturnResult(sqlmock.NewResult(0, 1))
	mock.ExpectQuery("FROM oauth_authorization_codes WHERE code_hash = \\?").
		WithArgs(storedCodeHash).
		WillReturnRows(sqlmock.NewRows([]string{
			"code_hash", "client_id", "mailbox_id", "redirect_uri", "scope", "code_challenge", "nonce", "amr", "expires_at", "used_at", "created_at",
		}).AddRow(storedCodeHash, "webmail", 42, "https://webmail.example.com/auth/callback", "openid email profile", challenge, "nonce-abc", "pwd,otp", now.Add(time.Minute), sql.NullTime{Time: now, Valid: true}, now))
	mock.ExpectQuery("SELECT m\\.id, m\\.local_part, d\\.name, m\\.name, m\\.is_active, d\\.is_active").
		WithArgs(42).
		WillReturnRows(sqlmock.NewRows([]string{"id", "local_part", "name", "name", "is_active", "is_active"}).
			AddRow(42, "Alice", "Example.COM", "Alice User", true, true))
	mock.ExpectExec("INSERT INTO oauth_access_tokens").
		WithArgs(captureStringArg{&storedAccessHash}, "webmail", 42, "openid email profile", sqlmock.AnyArg()).
		WillReturnResult(sqlmock.NewResult(0, 1))

	tokForm := url.Values{
		"grant_type":    {"authorization_code"},
		"code":          {rawCode},
		"redirect_uri":  {"https://webmail.example.com/auth/callback"},
		"code_verifier": {verifier},
	}
	reqTok := httptest.NewRequest(http.MethodPost, "/oauth/token", strings.NewReader(tokForm.Encode()))
	reqTok.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	reqTok.SetBasicAuth("webmail", "webmail-client-secret")
	recTok := httptest.NewRecorder()
	h.Token(recTok, reqTok)
	if recTok.Code != http.StatusOK {
		t.Fatalf("Token status = %d, body = %s", recTok.Code, recTok.Body.String())
	}

	var tokResp struct {
		AccessToken string `json:"access_token"`
		TokenType   string `json:"token_type"`
		ExpiresIn   int    `json:"expires_in"`
		IDToken     string `json:"id_token"`
		Scope       string `json:"scope"`
	}
	if err := json.Unmarshal(recTok.Body.Bytes(), &tokResp); err != nil {
		t.Fatalf("unmarshal token resp: %v", err)
	}
	if tokResp.TokenType != "Bearer" || tokResp.ExpiresIn != 300 || tokResp.AccessToken == "" {
		t.Fatalf("unexpected token response: %+v", tokResp)
	}
	if storedAccessHash != session.HashToken(tokResp.AccessToken) {
		t.Fatal("expected SHA-256(access_token) stored in DB")
	}

	// Verify ES256 id_token claims match exact contract!
	claims, err := signer.VerifyIDToken(tokResp.IDToken, now)
	if err != nil {
		t.Fatalf("VerifyIDToken: %v", err)
	}
	if claims.Iss != "https://vboxadm.example.com" ||
		claims.Sub != "mailbox:42" ||
		claims.Aud != "webmail" ||
		claims.Nonce != "nonce-abc" ||
		claims.Email != "alice@example.com" ||
		!claims.EmailVerified ||
		claims.PreferredUsername != "alice@example.com" ||
		claims.Name != "Alice User" ||
		len(claims.AMR) != 2 || claims.AMR[0] != "pwd" || claims.AMR[1] != "otp" {
		t.Fatalf("id_token claims mismatch: %+v", claims)
	}

	// 7. GET /oauth/userinfo with Bearer access_token
	mock.ExpectQuery("FROM oauth_access_tokens WHERE token_hash = \\?").
		WithArgs(storedAccessHash).
		WillReturnRows(sqlmock.NewRows([]string{"token_hash", "client_id", "mailbox_id", "scope", "expires_at", "created_at"}).
			AddRow(storedAccessHash, "webmail", 42, "openid email profile", now.Add(5*time.Minute), now))
	mock.ExpectQuery("SELECT m\\.id, m\\.local_part, d\\.name, m\\.name, m\\.is_active, d\\.is_active").
		WithArgs(42).
		WillReturnRows(sqlmock.NewRows([]string{"id", "local_part", "name", "name", "is_active", "is_active"}).
			AddRow(42, "Alice", "Example.COM", "Alice User", true, true))

	reqUI := httptest.NewRequest(http.MethodGet, "/oauth/userinfo", nil)
	reqUI.Header.Set("Authorization", "Bearer "+tokResp.AccessToken)
	recUI := httptest.NewRecorder()
	h.UserInfo(recUI, reqUI)
	if recUI.Code != http.StatusOK || !strings.Contains(recUI.Body.String(), `"sub":"mailbox:42"`) || !strings.Contains(recUI.Body.String(), `"email":"alice@example.com"`) {
		t.Fatalf("unexpected userinfo (%d): %s", recUI.Code, recUI.Body.String())
	}

	// 8a. GET /oauth/logout WITHOUT id_token_hint is rejected (prevents GET Logout CSRF)
	reqCSRFLogout := httptest.NewRequest(http.MethodGet, "/oauth/logout?post_logout_redirect_uri="+url.QueryEscape("https://webmail.example.com/logged-out"), nil)
	reqCSRFLogout.AddCookie(&http.Cookie{Name: session.CookieName, Value: okTok})
	recCSRFLogout := httptest.NewRecorder()
	h.Logout(recCSRFLogout, reqCSRFLogout)
	if recCSRFLogout.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for GET /oauth/logout without id_token_hint, got %d", recCSRFLogout.Code)
	}
	if _, stillAlive := session.Get(okTok); !stillAlive {
		t.Fatal("expected session to remain alive when GET /oauth/logout lacks id_token_hint")
	}

	// 8b. GET /oauth/logout WITH valid id_token_hint clears session and redirects only to validated post_logout_redirect_uri
	mock.ExpectExec(regexp.QuoteMeta("INSERT INTO log")).
		WithArgs(42, "oidc_logout", "user", 42, "{}", "{}").
		WillReturnResult(sqlmock.NewResult(2, 1))
	mock.ExpectExec(regexp.QuoteMeta("DELETE FROM oauth_authorization_codes WHERE mailbox_id = ?")).
		WithArgs(42).
		WillReturnResult(sqlmock.NewResult(0, 1))
	mock.ExpectExec(regexp.QuoteMeta("DELETE FROM oauth_access_tokens WHERE mailbox_id = ?")).
		WithArgs(42).
		WillReturnResult(sqlmock.NewResult(0, 1))

	reqLogout := httptest.NewRequest(http.MethodGet, "/oauth/logout?id_token_hint="+url.QueryEscape(tokResp.IDToken)+"&post_logout_redirect_uri="+url.QueryEscape("https://webmail.example.com/logged-out")+"&state=bye", nil)
	reqLogout.AddCookie(&http.Cookie{Name: session.CookieName, Value: okTok})
	recLogout := httptest.NewRecorder()
	h.Logout(recLogout, reqLogout)
	if recLogout.Code != http.StatusFound || recLogout.Header().Get("Location") != "https://webmail.example.com/logged-out?state=bye" {
		t.Fatalf("expected redirect to validated post_logout_redirect_uri, got %d (%s)", recLogout.Code, recLogout.Header().Get("Location"))
	}
	if _, stillAlive := session.Get(okTok); stillAlive {
		t.Fatal("expected vboxadm session to be deleted on /oauth/logout")
	}

	// Unvalidated evil post_logout_redirect_uri falls back to /login
	recEvil := httptest.NewRecorder()
	h.Logout(recEvil, httptest.NewRequest(http.MethodGet, "/oauth/logout?post_logout_redirect_uri=https://evil.example/phish", nil))
	if recEvil.Code != http.StatusSeeOther || recEvil.Header().Get("Location") != "/login" {
		t.Fatalf("expected /login fallback for unvalidated post_logout_redirect_uri, got %d (%s)", recEvil.Code, recEvil.Header().Get("Location"))
	}

	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatalf("unmet expectations: %v", err)
	}
}

type mockDNSResolver struct{}

func (mockDNSResolver) LookupMX(_ context.Context, _ string) ([]*net.MX, error) {
	return []*net.MX{{Host: "mail.example.com.", Pref: 10}}, nil
}
func (mockDNSResolver) LookupTXT(_ context.Context, name string) ([]string, error) {
	switch name {
	case "example.com":
		return []string{"v=spf1 mx -all"}, nil
	case "_dmarc.example.com":
		return []string{"v=DMARC1; p=reject"}, nil
	case "_mta-sts.example.com":
		return []string{"v=STSv1; id=20261130"}, nil
	case "_smtp._tls.example.com":
		return []string{"v=TLSRPTv1; rua=mailto:tls@example.com"}, nil
	default:
		return nil, sql.ErrNoRows
	}
}
func (mockDNSResolver) LookupTLSA(_ context.Context, _ string) ([]string, error) {
	return []string{"3 1 1 deadbeef"}, nil
}

func TestPhase5_DomainsDNSCheckEndpoint(t *testing.T) {
	db, mock, err := sqlmock.New()
	if err != nil {
		t.Fatalf("sqlmock.New: %v", err)
	}
	defer db.Close()

	cfg := &config.Config{}
	st := store.New(db)
	h := NewDomainsHandler(cfg, st, newTestRenderer(t, cfg), auditlog.NewWithStore(st)).
		WithDNSChecker(&dnshealth.Checker{Resolver: mockDNSResolver{}})

	// Regular user is forbidden (403)
	regCtx := session.ContextWithSession(t.Context(), session.SessionData{UserID: 9, DomainID: 1, Email: "user@example.com"})
	reqForb := httptest.NewRequest(http.MethodGet, "/domains/dns-check/1", nil).WithContext(regCtx)
	reqForb.SetPathValue("id", "1")
	recForb := httptest.NewRecorder()
	h.CheckDomainDNS(recForb, reqForb)
	if recForb.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for regular user on dns-check, got %d", recForb.Code)
	}

	// Site Admin receives full 6-check JSON report for DB domain #1
	now := time.Now()
	mock.ExpectQuery(regexp.QuoteMeta("SELECT id, name, is_active, is_relay_domain, created_at, updated_at FROM domains WHERE id = ? AND deleted_at IS NULL")).
		WithArgs(1).
		WillReturnRows(sqlmock.NewRows([]string{"id", "name", "is_active", "is_relay_domain", "created_at", "updated_at"}).
			AddRow(1, "example.com", true, false, now, now))

	adminCtx := session.ContextWithSession(t.Context(), session.SessionData{UserID: 1, DomainID: 1, Email: "root@example.com", IsSiteAdmin: true})
	reqOK := httptest.NewRequest(http.MethodGet, "/domains/dns-check/1", nil).WithContext(adminCtx)
	reqOK.SetPathValue("id", "1")
	recOK := httptest.NewRecorder()
	h.CheckDomainDNS(recOK, reqOK)
	if recOK.Code != http.StatusOK {
		t.Fatalf("expected 200 OK for admin dns-check, got %d: %s", recOK.Code, recOK.Body.String())
	}
	var rep dnshealth.Report
	if err := json.Unmarshal(recOK.Body.Bytes(), &rep); err != nil || rep.Domain != "example.com" || len(rep.Checks) != 6 {
		t.Fatalf("unexpected dns-check JSON report: err=%v rep=%+v", err, rep)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatalf("unmet expectations: %v", err)
	}
}
