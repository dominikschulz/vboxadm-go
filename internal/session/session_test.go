package session

import (
	"bytes"
	"encoding/hex"
	"errors"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/DATA-DOG/go-sqlmock"
)

func TestInMemoryStore_AdminAndPre2FASeparation(t *testing.T) {
	SetEncryptionKey("")
	mem := NewInMemoryStore()
	UseStore(mem)

	// 1. Authenticated Domain Admin session preserves IsAdmin and stores SHA-256 hash
	sessID, err := New(42, 7, "admin@example.com", false, true)
	if err != nil {
		t.Fatalf("New failed: %v", err)
	}
	mem.mutex.RLock()
	_, rawExists := mem.data[sessID]
	_, hashExists := mem.data[HashToken(sessID)]
	mem.mutex.RUnlock()
	if rawExists {
		t.Fatal("raw bearer token must NOT be stored as map key")
	}
	if !hashExists {
		t.Fatal("SHA-256(token) must be stored as map key")
	}

	got, ok := Get(sessID)
	if !ok {
		t.Fatal("expected authenticated session to be found")
	}
	if !got.IsAdmin || !got.IsDomainAdmin || got.IsSiteAdmin || got.DomainID != 7 || got.IDHash != HashToken(sessID) {
		t.Fatalf("unexpected session flags: %+v", got)
	}
	if _, ok := GetPre2FA(sessID); ok {
		t.Fatal("authenticated session must not be accepted as pre-2FA session")
	}

	// 2. Regular user has IsAdmin = false; Site Admin has IsAdmin = true
	regID, err := New(50, 7, "user@example.com", false, false)
	if err != nil {
		t.Fatalf("New regular user failed: %v", err)
	}
	if regSess, ok := Get(regID); !ok || regSess.IsAdmin {
		t.Fatalf("expected regular user IsAdmin=false, got ok=%v sess=%+v", ok, regSess)
	}

	siteID, err := New(1, 1, "root@example.com", true, false)
	if err != nil {
		t.Fatalf("New site admin failed: %v", err)
	}
	if siteSess, ok := Get(siteID); !ok || !siteSess.IsAdmin || !siteSess.IsSiteAdmin {
		t.Fatalf("expected site admin IsAdmin=true, got ok=%v sess=%+v", ok, siteSess)
	}

	// 3. Pre-2FA session cannot be used as an authenticated session
	preToken, err := NewPre2FA(99)
	if err != nil {
		t.Fatalf("NewPre2FA failed: %v", err)
	}
	if _, ok := Get(preToken); ok {
		t.Fatal("pre-2FA token must NOT be accepted by session.Get")
	}
	preSess, ok := GetPre2FA(preToken)
	if !ok || preSess.UserID != 99 || !preSess.IsPre2FA {
		t.Fatalf("unexpected pre-2FA session: ok=%v, sess=%+v", ok, preSess)
	}

	// 4. Increment attempts
	for want := 1; want <= 3; want++ {
		n, err := IncrementPre2FAAttempts(preToken)
		if err != nil {
			t.Fatalf("IncrementPre2FAAttempts failed: %v", err)
		}
		if n != want {
			t.Fatalf("attempts = %d, want %d", n, want)
		}
	}
	if _, err := IncrementPre2FAAttempts(sessID); !errors.Is(err, ErrSessionNotFound) {
		t.Fatalf("expected ErrSessionNotFound when incrementing non-pre2fa session, got %v", err)
	}
}

func TestInMemoryStore_RevocationListingStepUpAndEncryption(t *testing.T) {
	testKey := hex.EncodeToString(bytes.Repeat([]byte{0xab}, 32))
	SetEncryptionKey(testKey)
	t.Cleanup(func() { SetEncryptionKey("") })

	mem := NewInMemoryStore()
	UseStore(mem)

	tok1, err := NewWithOptions(NewSessionOptions{
		UserID:      77,
		DomainID:    2,
		Email:       "alice@example.com",
		IPAddress:   "198.51.100.1",
		UserAgent:   "Mozilla/5.0 (X11; Linux x86_64; rv:128.0) Gecko/20100101 Firefox/128.0",
		AuthMethods: []string{"pwd", "otp"},
	})
	if err != nil {
		t.Fatalf("NewWithOptions 1: %v", err)
	}
	tok2, err := NewWithOptions(NewSessionOptions{
		UserID:    77,
		DomainID:  2,
		Email:     "alice@example.com",
		IPAddress: "198.51.100.2",
		UserAgent: "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_0) AppleWebKit/605.1.15 Safari/605.1.15",
	})
	if err != nil {
		t.Fatalf("NewWithOptions 2: %v", err)
	}
	tokOther, err := New(88, 2, "bob@example.com", false, false)
	if err != nil {
		t.Fatalf("New other user: %v", err)
	}

	// Encrypted TOTP enrollment secret stored in map must NOT be plaintext
	UpdateWithTOTPSecret(tok1, "JBSWY3DPEHPK3PXP")
	mem.mutex.RLock()
	rawStored := mem.data[HashToken(tok1)].TOTPEnrollSecret
	mem.mutex.RUnlock()
	if !strings.HasPrefix(rawStored, totpEncPrefix) || strings.Contains(rawStored, "JBSWY3DPEHPK3PXP") {
		t.Fatalf("expected AES-GCM encrypted totp_enroll_secret, got %q", rawStored)
	}
	loaded1, ok := Get(tok1)
	if !ok || loaded1.TOTPEnrollSecret != "JBSWY3DPEHPK3PXP" {
		t.Fatalf("expected decrypted TOTP secret on Get, got ok=%v secret=%q", ok, loaded1.TOTPEnrollSecret)
	}

	// Step-up tracking
	if loaded1.HasRecentStepUp(DefaultStepUpWindow) {
		t.Fatal("expected HasRecentStepUp=false before step-up")
	}
	if err := MarkStepUp(tok1, []string{"otp"}); err != nil {
		t.Fatalf("MarkStepUp: %v", err)
	}
	loaded1, _ = Get(tok1)
	if !loaded1.HasRecentStepUp(DefaultStepUpWindow) {
		t.Fatal("expected HasRecentStepUp=true after MarkStepUp")
	}

	// ListByUserID returns both sessions for user 77 (omitting enrollment secrets)
	list, err := ListByUserID(77)
	if err != nil || len(list) != 2 {
		t.Fatalf("ListByUserID(77) = len %d, err=%v; want 2", len(list), err)
	}
	for _, s := range list {
		if s.TOTPEnrollSecret != "" {
			t.Fatal("ListByUserID must never return TOTPEnrollSecret")
		}
	}

	// DeleteByUserIDExcept keeps tok1 and deletes tok2, leaves user 88 untouched
	if err := DeleteByUserIDExcept(77, HashToken(tok1)); err != nil {
		t.Fatalf("DeleteByUserIDExcept: %v", err)
	}
	if _, ok := Get(tok1); !ok {
		t.Fatal("expected tok1 to survive DeleteByUserIDExcept")
	}
	if _, ok := Get(tok2); ok {
		t.Fatal("expected tok2 to be revoked by DeleteByUserIDExcept")
	}
	if _, ok := Get(tokOther); !ok {
		t.Fatal("expected other user's session to survive")
	}

	// Rotate issues new token and revokes old
	rotated, err := Rotate(tok1, loaded1)
	if err != nil {
		t.Fatalf("Rotate: %v", err)
	}
	if rotated == tok1 {
		t.Fatal("expected Rotate to produce a new token")
	}
	if _, ok := Get(tok1); ok {
		t.Fatal("expected old token to be revoked after Rotate")
	}
	if _, ok := Get(rotated); !ok {
		t.Fatal("expected rotated token to be valid")
	}

	// DeleteByUserID revokes remaining sessions for user 77
	if err := DeleteByUserID(77); err != nil {
		t.Fatalf("DeleteByUserID: %v", err)
	}
	if _, ok := Get(rotated); ok {
		t.Fatal("expected rotated token to be revoked by DeleteByUserID")
	}
}

func TestInMemoryStore_ExpirationTOTPEnrollmentAndDelete(t *testing.T) {
	SetEncryptionKey("")
	mem := NewInMemoryStore()
	UseStore(mem)

	// Expired authenticated session is evicted on Get
	expAuthID, err := mem.Create(SessionData{
		UserID:    11,
		Email:     "expired@example.com",
		ExpiresAt: time.Now().Add(-time.Minute),
	})
	if err != nil {
		t.Fatalf("mem.Create: %v", err)
	}
	if _, ok := Get(expAuthID); ok {
		t.Fatal("expected expired session to be rejected by Get")
	}
	if _, rawFound := mem.Get(expAuthID); rawFound {
		t.Fatal("expected expired session to be deleted from store on Get")
	}

	// Expired pre-2FA session is evicted on GetPre2FA
	expPreID, err := mem.Create(SessionData{
		UserID:    12,
		ExpiresAt: time.Now().Add(-time.Minute),
		IsPre2FA:  true,
	})
	if err != nil {
		t.Fatalf("mem.Create pre2fa: %v", err)
	}
	if _, ok := GetPre2FA(expPreID); ok {
		t.Fatal("expected expired pre-2FA session to be rejected")
	}

	// TOTP enrollment secret lifecycle
	sessID, err := New(21, 2, "enroll@example.com", false, false)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	UpdateWithTOTPSecret(sessID, "JBSWY3DPEHPK3PXP")
	withSecret, ok := Get(sessID)
	if !ok || withSecret.TOTPEnrollSecret != "JBSWY3DPEHPK3PXP" || time.Now().After(withSecret.TOTPEnrollSecretExpiresAt) {
		t.Fatalf("expected TOTP enrollment secret to be stored with future expiry, got %+v", withSecret)
	}

	ClearTOTPSecret(sessID)
	cleared, ok := Get(sessID)
	if !ok || cleared.TOTPEnrollSecret != "" || !cleared.TOTPEnrollSecretExpiresAt.IsZero() {
		t.Fatalf("expected TOTP enrollment secret to be cleared, got %+v", cleared)
	}

	Delete(sessID)
	if _, ok := Get(sessID); ok {
		t.Fatal("expected deleted session not to be found")
	}
	if err := mem.UpdateTOTPSecret("nonexistent", "SEC", time.Now().Add(time.Minute)); !errors.Is(err, ErrSessionNotFound) {
		t.Fatalf("expected ErrSessionNotFound on UpdateTOTPSecret for missing session, got %v", err)
	}
	if err := mem.ClearTOTPSecret("nonexistent"); !errors.Is(err, ErrSessionNotFound) {
		t.Fatalf("expected ErrSessionNotFound on ClearTOTPSecret for missing session, got %v", err)
	}
}

func TestSQLStore_CRUDLifecycleHashedTokensAndEncryption(t *testing.T) {
	testKey := hex.EncodeToString(bytes.Repeat([]byte{0xcd}, 32))
	SetEncryptionKey(testKey)
	t.Cleanup(func() { SetEncryptionKey("") })

	db, mock, err := sqlmock.New()
	if err != nil {
		t.Fatalf("sqlmock.New: %v", err)
	}
	defer db.Close()

	st, stop := NewSQLStore(db)
	defer stop()

	// 1. Create inserts row keyed by SHA-256(token)
	mock.ExpectExec(regexp.QuoteMeta("INSERT INTO sessions")).
		WillReturnResult(sqlmock.NewResult(0, 1))
	createdID, err := st.Create(SessionData{
		UserID:        10,
		Email:         "domadmin@example.com",
		ExpiresAt:     time.Now().Add(time.Hour),
		DomainID:      3,
		IsDomainAdmin: true,
		IPAddress:     "10.0.0.1",
		UserAgent:     "Firefox/128.0",
		AuthMethods:   []string{"pwd", "otp"},
	})
	if err != nil || len(createdID) != 64 {
		t.Fatalf("expected 64-char hex token from SQLStore.Create, got %q (err=%v)", createdID, err)
	}

	// 2. Get looks up by HashToken("tok123"), computes IsAdmin, decrypts AES-GCM TOTP secret
	now := time.Now().UTC()
	expires := now.Add(time.Hour)
	totpExp := now.Add(5 * time.Minute)
	encSecret, err := encryptEnrollSecret("SECRET32")
	if err != nil {
		t.Fatalf("encryptEnrollSecret: %v", err)
	}
	rows := sqlmock.NewRows([]string{
		"user_id", "email", "expires_at", "domain_id",
		"is_domain_admin", "is_site_admin",
		"totp_enroll_secret", "totp_enroll_secret_expires_at",
		"is_pre_2fa", "pre_2fa_attempts",
		"created_at", "last_seen_at", "ip_address", "user_agent",
		"auth_methods", "step_up_at", "requires_2fa_setup",
	}).AddRow(10, "domadmin@example.com", expires, 3, true, false, encSecret, totpExp, false, 0,
		now, now, "10.0.0.1", "Firefox/128.0", "pwd,otp", now, false)

	tokHash := HashToken("tok123")
	mock.ExpectQuery(regexp.QuoteMeta("SELECT user_id, email, expires_at")).
		WithArgs(tokHash).
		WillReturnRows(rows)

	sess, ok := st.Get("tok123")
	if !ok || !sess.IsAdmin || sess.TOTPEnrollSecret != "SECRET32" || sess.DomainID != 3 || sess.IDHash != tokHash {
		t.Fatalf("unexpected SQLStore.Get result: ok=%v sess=%+v", ok, sess)
	}
	if len(sess.AuthMethods) != 2 || sess.AuthMethods[0] != "pwd" || sess.AuthMethods[1] != "otp" {
		t.Fatalf("unexpected AuthMethods: %+v", sess.AuthMethods)
	}

	// 3. IncrementPre2FAAttempts uses hashed key
	preHash := HashToken("pretok")
	mock.ExpectExec(regexp.QuoteMeta("UPDATE sessions")).
		WithArgs(preHash).
		WillReturnResult(sqlmock.NewResult(0, 1))
	mock.ExpectQuery(regexp.QuoteMeta("SELECT pre_2fa_attempts FROM sessions")).
		WithArgs(preHash).
		WillReturnRows(sqlmock.NewRows([]string{"pre_2fa_attempts"}).AddRow(2))

	attempts, err := st.IncrementPre2FAAttempts("pretok")
	if err != nil || attempts != 2 {
		t.Fatalf("IncrementPre2FAAttempts = (%d, %v), want (2, nil)", attempts, err)
	}

	// IncrementPre2FAAttempts returns ErrSessionNotFound when 0 rows updated
	mock.ExpectExec(regexp.QuoteMeta("UPDATE sessions")).
		WithArgs(HashToken("missing")).
		WillReturnResult(sqlmock.NewResult(0, 0))
	if _, err := st.IncrementPre2FAAttempts("missing"); !errors.Is(err, ErrSessionNotFound) {
		t.Fatalf("expected ErrSessionNotFound, got %v", err)
	}

	// 4. UpdateTOTPSecret encrypts secret and updates by hashed session_id
	mock.ExpectExec(regexp.QuoteMeta("UPDATE sessions SET totp_enroll_secret = ?, totp_enroll_secret_expires_at = ? WHERE session_id = ?")).
		WithArgs(sqlmock.AnyArg(), sqlmock.AnyArg(), tokHash).
		WillReturnResult(sqlmock.NewResult(0, 1))
	if err := st.UpdateTOTPSecret("tok123", "NEWSEC", totpExp); err != nil {
		t.Fatalf("UpdateTOTPSecret: %v", err)
	}

	mock.ExpectExec(regexp.QuoteMeta("UPDATE sessions SET totp_enroll_secret = NULL, totp_enroll_secret_expires_at = NULL WHERE session_id = ?")).
		WithArgs(tokHash).
		WillReturnResult(sqlmock.NewResult(0, 1))
	if err := st.ClearTOTPSecret("tok123"); err != nil {
		t.Fatalf("ClearTOTPSecret: %v", err)
	}

	// 5. Delete, DeleteByUserID, DeleteByUserIDExcept, DeleteByHash
	mock.ExpectExec(regexp.QuoteMeta("DELETE FROM sessions WHERE session_id = ?")).
		WithArgs(tokHash).
		WillReturnResult(sqlmock.NewResult(0, 1))
	if err := st.Delete("tok123"); err != nil {
		t.Fatalf("Delete: %v", err)
	}

	mock.ExpectExec(regexp.QuoteMeta("DELETE FROM sessions WHERE user_id = ? AND session_id <> ?")).
		WithArgs(10, tokHash).
		WillReturnResult(sqlmock.NewResult(0, 2))
	if err := st.DeleteByUserIDExcept(10, tokHash); err != nil {
		t.Fatalf("DeleteByUserIDExcept: %v", err)
	}

	mock.ExpectExec(regexp.QuoteMeta("DELETE FROM sessions WHERE user_id = ?")).
		WithArgs(10).
		WillReturnResult(sqlmock.NewResult(0, 1))
	if err := st.DeleteByUserID(10); err != nil {
		t.Fatalf("DeleteByUserID: %v", err)
	}

	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatalf("unmet expectations: %v", err)
	}
}

func TestParseUserAgentSummary(t *testing.T) {
	tests := []struct {
		ua   string
		want string
	}{
		{"Mozilla/5.0 (X11; Linux x86_64; rv:128.0) Gecko/20100101 Firefox/128.0", "Firefox on Linux"},
		{"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/120.0.0.0 Safari/537.36 Edg/120.0.0.0", "Edge on Windows"},
		{"Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 Chrome/120.0.0.0 Safari/537.36", "Chrome on macOS"},
		{"Mozilla/5.0 (iPhone; CPU iPhone OS 17_0 like Mac OS X) AppleWebKit/605.1.15 Safari/604.1", "Safari on iOS"},
		{"", "Unknown client"},
	}
	for _, tc := range tests {
		if got := ParseUserAgentSummary(tc.ua); got != tc.want {
			t.Errorf("ParseUserAgentSummary(%q) = %q, want %q", tc.ua, got, tc.want)
		}
	}
}

func TestCookieSecureToggleAndClearCookie(t *testing.T) {
	t.Cleanup(func() { SetCookieSecure(true) })

	SetCookieSecure(false)
	rec := httptest.NewRecorder()
	SetCookie(rec, "abc")
	cookies := rec.Result().Cookies()
	if len(cookies) != 1 || cookies[0].Secure {
		t.Fatalf("expected Secure=false cookie, got %+v", cookies)
	}

	SetCookieSecure(true)
	rec2 := httptest.NewRecorder()
	SetPre2FACookie(rec2, "xyz")
	cookies2 := rec2.Result().Cookies()
	if len(cookies2) != 1 || !cookies2[0].Secure || !cookies2[0].HttpOnly {
		t.Fatalf("expected Secure=true HttpOnly=true cookie, got %+v", cookies2)
	}

	recClear := httptest.NewRecorder()
	ClearCookie(recClear, CookieName)
	cleared := recClear.Result().Cookies()
	if len(cleared) != 1 || cleared[0].MaxAge != -1 || cleared[0].Value != "" {
		t.Fatalf("expected cleared cookie with MaxAge=-1, got %+v", cleared)
	}
}
