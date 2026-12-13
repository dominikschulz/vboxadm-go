package handler

import (
	"crypto/rand"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/DATA-DOG/go-sqlmock"
	"github.com/pquerna/otp/totp"
	"github.com/dominikschulz/vboxadm-go/internal/auditlog"
	"github.com/dominikschulz/vboxadm-go/internal/config"
	"github.com/dominikschulz/vboxadm-go/internal/crypto"
	"github.com/dominikschulz/vboxadm-go/internal/iputil"
	"github.com/dominikschulz/vboxadm-go/internal/session"
	"github.com/dominikschulz/vboxadm-go/internal/store"
	"github.com/dominikschulz/vboxadm-go/internal/view"
)

func repoRoot(t *testing.T) string {
	t.Helper()
	_, file, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("runtime.Caller failed")
	}
	return filepath.Clean(filepath.Join(filepath.Dir(file), "..", "..", ".."))
}

func newTestRenderer(t *testing.T, cfg *config.Config) *view.TemplateRenderer {
	t.Helper()
	cfg.Web.TemplatesPrefix = repoRoot(t)
	r, err := view.New(cfg)
	if err != nil {
		t.Fatalf("view.New failed: %v", err)
	}
	return r
}

func resetRateLimiters() {
	defaultAuthTracker.Reset()
}

func TestGetIPForLimiter(t *testing.T) {
	t.Cleanup(iputil.ResetDefaultTrustedProxies)

	tests := []struct {
		name       string
		remoteAddr string
		want       string
	}{
		{
			name:       "IPv4 standard",
			remoteAddr: "192.168.1.5:12345",
			want:       "192.168.1.5",
		},
		{
			name:       "IPv6 standard",
			remoteAddr: "[2001:db8::1]:12345",
			want:       "2001:db8::",
		},
		{
			name:       "IPv6 different host same subnet",
			remoteAddr: "[2001:db8::5]:54321",
			want:       "2001:db8::",
		},
		{
			name:       "IPv6 different subnet",
			remoteAddr: "[2001:db8:1::1]:12345",
			want:       "2001:db8:1::",
		},
		{
			name:       "Invalid IP",
			remoteAddr: "invalid-ip",
			want:       "",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, "/", nil)
			req.RemoteAddr = tt.remoteAddr
			got := getIPForLimiter(req)
			if got != tt.want {
				t.Errorf("getIPForLimiter() = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestDualAxisRateLimiter_LegacyHashUpgrade(t *testing.T) {
	resetRateLimiters()
	t.Cleanup(resetRateLimiters)
	session.UseStore(session.NewInMemoryStore())

	db, mock, err := sqlmock.New()
	if err != nil {
		t.Fatalf("sqlmock.New: %v", err)
	}
	defer db.Close()

	cfg := &config.Config{}
	cfg.Auth.EnableRegularUsers = true
	cfg.Totp.EncryptionKey = newTestEncryptionKey(t)
	st := store.New(db)
	h := NewAuthHandler(cfg, st, newTestRenderer(t, cfg), auditlog.NewWithStore(st))

	// Legacy {PLAIN} hash should authenticate and transparently upgrade to {ARGON2ID}
	mock.ExpectQuery("SELECT\\s+m\\.id,\\s+m\\.password,\\s+s\\.secret\\s+FROM\\s+mailboxes m").
		WithArgs("legacy", "example.com").
		WillReturnRows(sqlmock.NewRows([]string{"id", "password", "secret"}).AddRow(55, "{PLAIN}LegacyPass123!", nil))

	mock.ExpectExec(regexp.QuoteMeta("UPDATE mailboxes SET password = ?, pw_ts = NOW() WHERE id = ? AND deleted_at IS NULL")).
		WithArgs(sqlmock.AnyArg(), 55).
		WillReturnResult(sqlmock.NewResult(0, 1))

	mock.ExpectQuery("SELECT\\s+m\\.local_part").
		WithArgs(55).
		WillReturnRows(sqlmock.NewRows([]string{"local_part", "name", "domain_id", "is_site_admin", "is_domain_admin"}).
			AddRow("legacy", "example.com", 2, false, false))

	mock.ExpectExec(regexp.QuoteMeta("INSERT INTO log")).
		WithArgs(55, "login", "user", 55, "{}", sqlmock.AnyArg()).
		WillReturnResult(sqlmock.NewResult(1, 1))

	form := url.Values{"email": {"legacy@example.com"}, "password": {"LegacyPass123!"}}
	req := httptest.NewRequest(http.MethodPost, "/login", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.RemoteAddr = "198.51.100.88:1234"
	rec := httptest.NewRecorder()
	h.LoginPost(rec, req)

	if rec.Code != http.StatusSeeOther || rec.Header().Get("Location") != "/mailboxes/edit/55" {
		t.Fatalf("expected successful login redirect after legacy hash upgrade, got %d (%s)", rec.Code, rec.Header().Get("Location"))
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatalf("unmet expectations: %v", err)
	}
}

func newTestEncryptionKey(t *testing.T) string {
	t.Helper()
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		t.Fatalf("rand.Read: %v", err)
	}
	return hex.EncodeToString(b)
}

func TestVerify2FA_RejectsForgedPlaintextUserIDCookie(t *testing.T) {
	resetRateLimiters()
	t.Cleanup(resetRateLimiters)
	session.UseStore(session.NewInMemoryStore())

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

	form := url.Values{"totp_code": {"123456"}}
	req := httptest.NewRequest(http.MethodPost, "/login/2fa", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.RemoteAddr = "198.51.100.20:12345"
	// Attacker forges plaintext userID cookie "1"
	req.AddCookie(&http.Cookie{Name: Pre2FACookieName, Value: "1"})

	rec := httptest.NewRecorder()
	h.Verify2FAPost(rec, req)

	if rec.Code != http.StatusSeeOther || rec.Header().Get("Location") != "/login" {
		t.Fatalf("expected redirect to /login for forged pre-2FA cookie, got %d (%s)", rec.Code, rec.Header().Get("Location"))
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatalf("expected zero DB queries for forged cookie: %v", err)
	}
}

func TestVerify2FA_SuccessLogsTwoFATrueAndConsumesPreSession(t *testing.T) {
	resetRateLimiters()
	t.Cleanup(resetRateLimiters)
	session.UseStore(session.NewInMemoryStore())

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

	key, err := totp.Generate(totp.GenerateOpts{Issuer: "vboxadm", AccountName: "admin@example.com"})
	if err != nil {
		t.Fatalf("totp.Generate: %v", err)
	}
	encSecret, err := crypto.Encrypt([]byte(key.Secret()), cfg.Totp.EncryptionKey)
	if err != nil {
		t.Fatalf("crypto.Encrypt: %v", err)
	}
	code, err := totp.GenerateCode(key.Secret(), time.Now())
	if err != nil {
		t.Fatalf("totp.GenerateCode: %v", err)
	}

	preToken, err := session.NewPre2FA(7)
	if err != nil {
		t.Fatalf("session.NewPre2FA: %v", err)
	}

	mock.ExpectQuery(regexp.QuoteMeta("SELECT secret, last_used_step FROM totp_secrets WHERE mailbox_id = ? AND is_active = 1")).
		WithArgs(7).
		WillReturnRows(sqlmock.NewRows([]string{"secret", "last_used_step"}).AddRow(encSecret, nil))

	mock.ExpectExec(regexp.QuoteMeta("UPDATE totp_secrets")).
		WithArgs(sqlmock.AnyArg(), 7, sqlmock.AnyArg()).
		WillReturnResult(sqlmock.NewResult(0, 1))

	mock.ExpectQuery(regexp.QuoteMeta("SELECT")).
		WithArgs(7).
		WillReturnRows(sqlmock.NewRows([]string{"local_part", "name", "domain_id", "is_site_admin", "is_domain_admin"}).
			AddRow("admin", "example.com", 1, true, false))

	mock.ExpectExec(regexp.QuoteMeta("INSERT INTO log")).
		WithArgs(7, "login", "user", 7, "{}", sqlmock.AnyArg()).
		WillReturnResult(sqlmock.NewResult(1, 1))

	form := url.Values{"totp_code": {code}}
	req := httptest.NewRequest(http.MethodPost, "/login/2fa", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.RemoteAddr = "198.51.100.21:12345"
	req.AddCookie(&http.Cookie{Name: Pre2FACookieName, Value: preToken})

	rec := httptest.NewRecorder()
	h.Verify2FAPost(rec, req)

	if rec.Code != http.StatusSeeOther || rec.Header().Get("Location") != "/domains" {
		t.Fatalf("expected redirect to /domains on valid TOTP, got %d (%s)", rec.Code, rec.Header().Get("Location"))
	}
	if _, ok := session.GetPre2FA(preToken); ok {
		t.Fatal("expected pre-2FA session token to be invalidated after successful verification")
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatalf("unmet DB expectations: %v", err)
	}
}

func TestVerify2FA_InvalidatesPreSessionAfterMaxFailedAttempts(t *testing.T) {
	resetRateLimiters()
	t.Cleanup(resetRateLimiters)
	session.UseStore(session.NewInMemoryStore())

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

	key, err := totp.Generate(totp.GenerateOpts{Issuer: "vboxadm", AccountName: "admin@example.com"})
	if err != nil {
		t.Fatalf("totp.Generate: %v", err)
	}
	encSecret, err := crypto.Encrypt([]byte(key.Secret()), cfg.Totp.EncryptionKey)
	if err != nil {
		t.Fatalf("crypto.Encrypt: %v", err)
	}

	preToken, err := session.NewPre2FA(9)
	if err != nil {
		t.Fatalf("session.NewPre2FA: %v", err)
	}

	for i := 1; i <= maxPre2FAAttempts; i++ {
		mock.ExpectQuery(regexp.QuoteMeta("SELECT secret, last_used_step FROM totp_secrets WHERE mailbox_id = ? AND is_active = 1")).
			WithArgs(9).
			WillReturnRows(sqlmock.NewRows([]string{"secret", "last_used_step"}).AddRow(encSecret, nil))
		if i < maxPre2FAAttempts {
			mock.ExpectQuery(regexp.QuoteMeta("SELECT COUNT(*) FROM totp_recovery_codes WHERE mailbox_id = ? AND used_at IS NULL")).
				WithArgs(9).
				WillReturnRows(sqlmock.NewRows([]string{"count"}).AddRow(0))
		}

		form := url.Values{"totp_code": {"000000"}}
		req := httptest.NewRequest(http.MethodPost, "/login/2fa", strings.NewReader(form.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		// Use distinct IPs per attempt to isolate per-session attempt limit from per-IP limiter
		req.RemoteAddr = "198.51.100." + string(rune('1'+i)) + ":1234"
		req.AddCookie(&http.Cookie{Name: Pre2FACookieName, Value: preToken})

		rec := httptest.NewRecorder()
		h.Verify2FAPost(rec, req)

		if i < maxPre2FAAttempts {
			if rec.Code != http.StatusOK {
				t.Fatalf("attempt %d: expected 200 re-render of 2FA form, got %d", i, rec.Code)
			}
		} else {
			if rec.Code != http.StatusSeeOther || rec.Header().Get("Location") != "/login?error=2fa_invalid" {
				t.Fatalf("attempt %d: expected redirect to /login?error=2fa_invalid, got %d (%s)", i, rec.Code, rec.Header().Get("Location"))
			}
		}
	}

	if _, ok := session.GetPre2FA(preToken); ok {
		t.Fatal("expected pre-2FA session to be deleted after max failed attempts")
	}
}

func TestIsSafeReturnToRejectsBackslashAndProtocolRelative(t *testing.T) {
	safe := []string{"/", "/security", "/oauth/authorize?client_id=webmail&state=abc"}
	for _, s := range safe {
		if !isSafeReturnTo(s) {
			t.Errorf("isSafeReturnTo(%q) = false, want true", s)
		}
	}
	unsafe := []string{
		"", "//evil.com", `/\evil.com`, "/\\evil.com/path",
		"https://evil.com", "javascript:alert(1)", "/foo\r\nLocation: https://evil.com",
	}
	for _, u := range unsafe {
		if isSafeReturnTo(u) {
			t.Errorf("isSafeReturnTo(%q) = true, want false", u)
		}
		if got := safeSecurityRedirect(u); got != "/security" {
			t.Errorf("safeSecurityRedirect(%q) = %q, want /security", u, got)
		}
	}
}
