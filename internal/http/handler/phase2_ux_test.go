package handler

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/DATA-DOG/go-sqlmock"
	"github.com/go-sql-driver/mysql"
	"github.com/pquerna/otp/totp"
	"github.com/dominikschulz/vboxadm-go/internal/auditlog"
	"github.com/dominikschulz/vboxadm-go/internal/config"
	"github.com/dominikschulz/vboxadm-go/internal/crypto"
	"github.com/dominikschulz/vboxadm-go/internal/crypto/argon2id"
	"github.com/dominikschulz/vboxadm-go/internal/session"
	"github.com/dominikschulz/vboxadm-go/internal/store"
)

func hasFlashCookie(rec *httptest.ResponseRecorder, name string) bool {
	for _, c := range rec.Result().Cookies() {
		if c.Name == "flash_"+name && c.Value != "" && c.MaxAge >= 0 {
			return true
		}
	}
	return false
}

func TestRegularUserLoginRedirectsToOwnMailboxAndLogoutSetsFlash(t *testing.T) {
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

	pwHash, err := argon2id.Generate("SecretPass123!", 0)
	if err != nil {
		t.Fatalf("argon2id.Generate: %v", err)
	}

	mock.ExpectQuery("SELECT\\s+m\\.id,\\s+m\\.password,\\s+s\\.secret\\s+FROM\\s+mailboxes m").
		WithArgs("alice", "example.com").
		WillReturnRows(sqlmock.NewRows([]string{"id", "password", "secret"}).AddRow(42, pwHash, nil))

	mock.ExpectQuery("SELECT\\s+m\\.local_part").
		WithArgs(42).
		WillReturnRows(sqlmock.NewRows([]string{"local_part", "name", "domain_id", "is_site_admin", "is_domain_admin"}).
			AddRow("alice", "example.com", 2, false, false))

	mock.ExpectExec(regexp.QuoteMeta("INSERT INTO log")).
		WithArgs(42, "login", "user", 42, "{}", sqlmock.AnyArg()).
		WillReturnResult(sqlmock.NewResult(1, 1))

	form := url.Values{"email": {"alice@example.com"}, "password": {"SecretPass123!"}}
	req := httptest.NewRequest(http.MethodPost, "/login", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.RemoteAddr = "198.51.100.50:1234"

	rec := httptest.NewRecorder()
	h.LoginPost(rec, req)

	if rec.Code != http.StatusSeeOther || rec.Header().Get("Location") != "/mailboxes/edit/42" {
		t.Fatalf("expected regular user login redirect to /mailboxes/edit/42, got %d (%s)", rec.Code, rec.Header().Get("Location"))
	}

	// Logout sets flash_success cookie
	reqLogout := httptest.NewRequest(http.MethodPost, "/logout", nil)
	recLogout := httptest.NewRecorder()
	h.LogoutPost(recLogout, reqLogout)
	if !hasFlashCookie(recLogout, "success") {
		t.Fatal("expected LogoutPost to set flash_success cookie")
	}

	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatalf("unmet DB expectations: %v", err)
	}
}

func TestDomainsHandler_ValidationCheckboxesDuplicateSoftDeleteHintAndFlash(t *testing.T) {
	db, mock, err := sqlmock.New()
	if err != nil {
		t.Fatalf("sqlmock.New: %v", err)
	}
	defer db.Close()

	cfg := &config.Config{}
	st := store.New(db)
	h := NewDomainsHandler(cfg, st, newTestRenderer(t, cfg), auditlog.NewWithStore(st))

	siteAdminCtx := session.ContextWithSession(t.Context(), session.SessionData{
		UserID:      1,
		DomainID:    1,
		Email:       "root@example.com",
		IsSiteAdmin: true,
	})

	// 1. Blank domain name returns human-readable error (not http: no such file) & preserves checkboxes
	emptyForm := url.Values{"name": {""}, "is_relay_domain": {"on"}}
	reqEmpty := httptest.NewRequest(http.MethodPost, "/domains/new", strings.NewReader(emptyForm.Encode())).WithContext(siteAdminCtx)
	reqEmpty.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	recEmpty := httptest.NewRecorder()
	h.CreateDomain(recEmpty, reqEmpty)

	bodyEmpty := recEmpty.Body.String()
	if strings.Contains(bodyEmpty, "no such file") || !strings.Contains(bodyEmpty, "Domain name is required.") {
		t.Fatalf("expected clear domain validation message, got:\n%s", bodyEmpty)
	}
	if !strings.Contains(bodyEmpty, `id="is_relay_domain" name="is_relay_domain" checked`) {
		t.Fatalf("expected is_relay_domain checked state to be preserved on error")
	}
	if strings.Contains(bodyEmpty, `id="is_active" name="is_active" checked`) {
		t.Fatalf("expected unchecked is_active state to be preserved on error")
	}

	// 2. Duplicate entry (1062) with soft-deleted domain renders helpful hint
	dupForm := url.Values{"name": {"old.example.com"}, "is_active": {"on"}, "is_relay_domain": {"on"}}
	mock.ExpectExec(regexp.QuoteMeta("INSERT INTO domains (name, is_active, is_relay_domain) VALUES (?, ?, ?)")).
		WithArgs("old.example.com", true, true).
		WillReturnError(&mysql.MySQLError{Number: 1062, Message: "Duplicate entry 'old.example.com' for key 'name'"})
	mock.ExpectQuery(regexp.QuoteMeta("SELECT COUNT(*) FROM domains WHERE name = ? AND deleted_at IS NOT NULL")).
		WithArgs("old.example.com").
		WillReturnRows(sqlmock.NewRows([]string{"count"}).AddRow(1))

	reqDup := httptest.NewRequest(http.MethodPost, "/domains/new", strings.NewReader(dupForm.Encode())).WithContext(siteAdminCtx)
	reqDup.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	recDup := httptest.NewRecorder()
	h.CreateDomain(recDup, reqDup)

	if recDup.Code != http.StatusOK || !strings.Contains(recDup.Body.String(), "soft-deleted domain awaiting cleanup") {
		t.Fatalf("expected soft-deleted domain hint on 1062 error, got %d:\n%s", recDup.Code, recDup.Body.String())
	}

	// 3. Successful CreateDomain respects is_active=false and is_relay_domain=true and sets flash_success
	now := time.Now()
	createForm := url.Values{"name": {"relay.example.com"}, "is_relay_domain": {"on"}}
	mock.ExpectExec(regexp.QuoteMeta("INSERT INTO domains (name, is_active, is_relay_domain) VALUES (?, ?, ?)")).
		WithArgs("relay.example.com", false, true).
		WillReturnResult(sqlmock.NewResult(10, 1))
	mock.ExpectQuery(regexp.QuoteMeta("SELECT id, name, is_active, is_relay_domain, created_at, updated_at FROM domains WHERE id = ? AND deleted_at IS NULL")).
		WithArgs(10).
		WillReturnRows(sqlmock.NewRows([]string{"id", "name", "is_active", "is_relay_domain", "created_at", "updated_at"}).
			AddRow(10, "relay.example.com", false, true, now, now))
	mock.ExpectExec(regexp.QuoteMeta("INSERT INTO log")).
		WithArgs(1, "create_domain", "domain", 10, "", sqlmock.AnyArg()).
		WillReturnResult(sqlmock.NewResult(1, 1))

	reqCreate := httptest.NewRequest(http.MethodPost, "/domains/new", strings.NewReader(createForm.Encode())).WithContext(siteAdminCtx)
	reqCreate.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	recCreate := httptest.NewRecorder()
	h.CreateDomain(recCreate, reqCreate)

	if recCreate.Code != http.StatusSeeOther || !hasFlashCookie(recCreate, "success") {
		t.Fatalf("expected 303 redirect with flash_success on CreateDomain, got %d", recCreate.Code)
	}

	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatalf("unmet DB expectations: %v", err)
	}
}

func TestTLSPolicyAndAliases_FormFieldsValidationAndFullEmail(t *testing.T) {
	db, mock, err := sqlmock.New()
	if err != nil {
		t.Fatalf("sqlmock.New: %v", err)
	}
	defer db.Close()

	cfg := &config.Config{}
	renderer := newTestRenderer(t, cfg)
	st := store.New(db)
	logger := auditlog.NewWithStore(st)
	tlsHandler := NewTLSPolicyHandler(st, renderer, logger)
	aliasHandler := NewAliasesHandler(cfg, st, renderer, logger)

	siteAdminCtx := session.ContextWithSession(t.Context(), session.SessionData{
		UserID:      1,
		DomainID:    1,
		Email:       "root@example.com",
		IsSiteAdmin: true,
	})

	// 1. TLS policy duplicate error preserves domain, policy, params, stays in Create mode, and has no nested <main>
	mock.ExpectExec(regexp.QuoteMeta("INSERT INTO tlspolicies (domain, policy, params) VALUES (?, ?, ?)")).
		WithArgs("secure.example.com", "verify", "match=.example.com").
		WillReturnError(errors.New("Error 1062 (23000): Duplicate entry 'secure.example.com'"))

	tlsForm := url.Values{
		"domain": {"secure.example.com"},
		"policy": {"verify"},
		"params": {"match=.example.com"},
	}
	reqTLS := httptest.NewRequest(http.MethodPost, "/tlspolicies/new", strings.NewReader(tlsForm.Encode())).WithContext(siteAdminCtx)
	reqTLS.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	recTLS := httptest.NewRecorder()
	tlsHandler.CreatePolicy(recTLS, reqTLS)

	tlsHTML := recTLS.Body.String()
	if strings.Count(tlsHTML, "<main") != 1 {
		t.Fatalf("expected exactly 1 <main> element in tlspolicy_form.html, got %d", strings.Count(tlsHTML, "<main"))
	}
	if !strings.Contains(tlsHTML, `name="params" value="match=.example.com"`) {
		t.Fatalf("expected params input to preserve submitted value, got:\n%s", tlsHTML)
	}
	if !strings.Contains(tlsHTML, `action="/tlspolicies/new"`) || strings.Contains(tlsHTML, "readonly") {
		t.Fatalf("expected failed create to remain in Create mode (editable domain), got:\n%s", tlsHTML)
	}
	if !strings.Contains(tlsHTML, "already exists") {
		t.Fatalf("expected friendly duplicate TLS policy message, got:\n%s", tlsHTML)
	}

	// 2. EditAlias renders full alias email (sales@example.com, not sales@...)
	now := time.Now()
	mock.ExpectQuery("SELECT\\s+a\\.id").
		WithArgs(5).
		WillReturnRows(sqlmock.NewRows([]string{"id", "domain_id", "local_part", "goto", "is_active", "created_at", "updated_at", "name"}).
			AddRow(5, 1, "sales", "team@example.com", true, now, now, "example.com"))
	mock.ExpectQuery("SELECT\\s+id\\s*,\\s*name\\s+FROM\\s+domains").
		WillReturnRows(sqlmock.NewRows([]string{"id", "name"}).AddRow(1, "example.com"))

	reqAlias := httptest.NewRequest(http.MethodGet, "/aliases/edit/5", nil).WithContext(siteAdminCtx)
	reqAlias.SetPathValue("id", "5")
	recAlias := httptest.NewRecorder()
	aliasHandler.EditAlias(recAlias, reqAlias)

	aliasHTML := recAlias.Body.String()
	if !strings.Contains(aliasHTML, "Edit Alias: sales@example.com") {
		t.Fatalf("expected full alias email in heading, got:\n%s", aliasHTML)
	}

	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatalf("unmet DB expectations: %v", err)
	}
}

func TestMailboxesHandler_ValidationListColumnsPaginationAndReset2FA(t *testing.T) {
	db, mock, err := sqlmock.New()
	if err != nil {
		t.Fatalf("sqlmock.New: %v", err)
	}
	defer db.Close()

	cfg := &config.Config{}
	cfg.Auth.EnableTOTP = true
	st := store.New(db)
	h := NewMailboxesHandler(cfg, st, newTestRenderer(t, cfg), auditlog.NewWithStore(st))

	siteAdminCtx := session.ContextWithSession(t.Context(), session.SessionData{
		UserID:      1,
		DomainID:    1,
		Email:       "root@example.com",
		IsSiteAdmin: true,
	})
	domAdminCtx := session.ContextWithSession(t.Context(), session.SessionData{
		UserID:        20,
		DomainID:      2,
		Email:         "domadmin@domain2.test",
		IsDomainAdmin: true,
	})

	// 1. Vacation end date before start date is rejected
	mock.ExpectQuery("SELECT\\s+id\\s*,\\s*name\\s+FROM\\s+domains").
		WillReturnRows(sqlmock.NewRows([]string{"id", "name"}).AddRow(1, "example.com"))

	badDates := url.Values{
		"domain_id":           {"1"},
		"local_part":          {"carol"},
		"password":            {"StrongPass1!"},
		"password_confirm":    {"StrongPass1!"},
		"vacation_is_on":      {"on"},
		"vacation_start_date": {"2026-12-20"},
		"vacation_end_date":   {"2026-12-10"},
	}
	reqDates := httptest.NewRequest(http.MethodPost, "/mailboxes/new", strings.NewReader(badDates.Encode())).WithContext(siteAdminCtx)
	reqDates.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	recDates := httptest.NewRecorder()
	h.CreateMailbox(recDates, reqDates)
	if !strings.Contains(recDates.Body.String(), "Vacation end date must be on or after the start date.") {
		t.Fatalf("expected vacation date order validation error, got:\n%s", recDates.Body.String())
	}

	// 2. Password confirmation mismatch is rejected
	mock.ExpectQuery("SELECT\\s+id\\s*,\\s*name\\s+FROM\\s+domains").
		WillReturnRows(sqlmock.NewRows([]string{"id", "name"}).AddRow(1, "example.com"))

	badPw := url.Values{
		"domain_id":        {"1"},
		"local_part":       {"carol"},
		"password":         {"StrongPass1!"},
		"password_confirm": {"DifferentPass2!"},
	}
	reqPw := httptest.NewRequest(http.MethodPost, "/mailboxes/new", strings.NewReader(badPw.Encode())).WithContext(siteAdminCtx)
	reqPw.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	recPw := httptest.NewRecorder()
	h.CreateMailbox(recPw, reqPw)
	if !strings.Contains(recPw.Body.String(), "Passwords do not match.") {
		t.Fatalf("expected password mismatch error, got:\n%s", recPw.Body.String())
	}

	// 3. Mailboxes list shows Quota MB, Vacation badge, 2FA badge, active domain filter pill, and Reset 2FA button
	mock.ExpectQuery("SELECT COUNT\\(\\*\\)\\s+FROM mailboxes m").
		WithArgs("example.com").
		WillReturnRows(sqlmock.NewRows([]string{"count"}).AddRow(1))
	mock.ExpectQuery("SELECT\\s+m\\.id,\\s+m\\.domain_id").
		WithArgs("example.com", 10, 0).
		WillReturnRows(sqlmock.NewRows([]string{
			"id", "domain_id", "local_part", "domain_name", "name",
			"quota", "is_active", "is_site_admin", "is_domain_admin",
			"vacation_is_on", "vacation_start_date", "vacation_end_date", "has_2fa",
			"bytes", "messages", "updated_at",
		}).AddRow(8, 1, "carol", "example.com", "Carol", int64(250*1024*1024), true, false, false, true, nil, nil, true, nil, nil, nil))
	mock.ExpectQuery("SELECT\\s+id\\s*,\\s*name\\s+FROM\\s+domains").
		WillReturnRows(sqlmock.NewRows([]string{"id", "name"}).AddRow(1, "example.com"))

	reqList := httptest.NewRequest(http.MethodGet, "/mailboxes?domain=example.com&per_page=10", nil).WithContext(siteAdminCtx)
	recList := httptest.NewRecorder()
	h.Mailboxes(recList, reqList)

	listHTML := recList.Body.String()
	for _, want := range []string{"250 MB", "badge-vacation", "Enabled", "Filtered by domain:", "[Clear]", "/mailboxes/reset-2fa/8"} {
		if !strings.Contains(listHTML, want) {
			t.Errorf("expected mailboxes list HTML to contain %q, got:\n%s", want, listHTML)
		}
	}

	// 4. Domain Admin blocked from resetting Site Admin's 2FA, allowed for regular user in own domain
	mock.ExpectQuery(regexp.QuoteMeta("FROM mailboxes")).
		WithArgs(1).
		WillReturnRows(sampleMailboxRow(1, 2, "boss", true, false))

	reqResetForbidden := httptest.NewRequest(http.MethodPost, "/mailboxes/reset-2fa/1", nil).WithContext(domAdminCtx)
	reqResetForbidden.SetPathValue("id", "1")
	recResetForbidden := httptest.NewRecorder()
	h.Reset2FA(recResetForbidden, reqResetForbidden)
	if recResetForbidden.Code != http.StatusForbidden {
		t.Fatalf("expected 403 when Domain Admin tries to reset Site Admin 2FA, got %d", recResetForbidden.Code)
	}

	now := time.Now()
	mock.ExpectQuery(regexp.QuoteMeta("FROM mailboxes")).
		WithArgs(25).
		WillReturnRows(sampleMailboxRow(25, 2, "lockeduser", false, false))
	mock.ExpectQuery(regexp.QuoteMeta("SELECT id, mailbox_id, is_active, created_at, updated_at FROM totp_secrets WHERE mailbox_id = ?")).
		WithArgs(25).
		WillReturnRows(sqlmock.NewRows([]string{"id", "mailbox_id", "is_active", "created_at", "updated_at"}).
			AddRow(3, 25, true, now, now))
	mock.ExpectExec(regexp.QuoteMeta("UPDATE totp_secrets SET is_active = 0, secret = '', last_used_step = NULL WHERE mailbox_id = ?")).
		WithArgs(25).
		WillReturnResult(sqlmock.NewResult(0, 1))
	mock.ExpectQuery(regexp.QuoteMeta("SELECT id, mailbox_id, is_active, created_at, updated_at FROM totp_secrets WHERE mailbox_id = ?")).
		WithArgs(25).
		WillReturnRows(sqlmock.NewRows([]string{"id", "mailbox_id", "is_active", "created_at", "updated_at"}).
			AddRow(3, 25, false, now, now))
	mock.ExpectExec(regexp.QuoteMeta("INSERT INTO log")).
		WithArgs(20, "reset_totp", "totp", 25, sqlmock.AnyArg(), sqlmock.AnyArg()).
		WillReturnResult(sqlmock.NewResult(1, 1))

	reqResetOK := httptest.NewRequest(http.MethodPost, "/mailboxes/reset-2fa/25", nil).WithContext(domAdminCtx)
	reqResetOK.SetPathValue("id", "25")
	recResetOK := httptest.NewRecorder()
	h.Reset2FA(recResetOK, reqResetOK)
	if recResetOK.Code != http.StatusSeeOther || !hasFlashCookie(recResetOK, "success") {
		t.Fatalf("expected 303 + flash_success on Domain Admin 2FA reset, got %d", recResetOK.Code)
	}

	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatalf("unmet DB expectations: %v", err)
	}
}

func TestEnroll2FA_StatusFriendlyErrorAndDisableFlow(t *testing.T) {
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

	now := time.Now()
	key, err := totp.Generate(totp.GenerateOpts{Issuer: "vboxadm", AccountName: "alice@example.com"})
	if err != nil {
		t.Fatalf("totp.Generate: %v", err)
	}

	// 1. Invalid verification code re-renders enroll_2fa.html (200 OK) with error banner instead of 400 plain-text
	enrollCtx := session.ContextWithSession(t.Context(), session.SessionData{
		UserID:                    42,
		DomainID:                  2,
		Email:                     "alice@example.com",
		TOTPEnrollSecret:          key.Secret(),
		TOTPEnrollSecretExpiresAt: now.Add(10 * time.Minute),
	})
	mock.ExpectQuery(regexp.QuoteMeta("SELECT is_active, updated_at FROM totp_secrets WHERE mailbox_id = ?")).
		WithArgs(42).
		WillReturnRows(sqlmock.NewRows([]string{"is_active", "updated_at"}))

	badVerify := url.Values{"action": {"verify"}, "totp_code": {"000000"}}
	reqBad := httptest.NewRequest(http.MethodPost, "/2fa/enroll", strings.NewReader(badVerify.Encode())).WithContext(enrollCtx)
	reqBad.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	recBad := httptest.NewRecorder()
	h.Enroll2FA(recBad, reqBad)

	if recBad.Code != http.StatusOK || !strings.Contains(recBad.Body.String(), "Invalid verification code.") || !strings.Contains(recBad.Body.String(), key.Secret()) {
		t.Fatalf("expected friendly HTML re-render preserving secret on invalid TOTP, got %d:\n%s", recBad.Code, recBad.Body.String())
	}

	// 2. GET /2fa/enroll when already enrolled shows Enabled status + Disable/Regenerate options without generating QR code
	mock.ExpectQuery(regexp.QuoteMeta("SELECT is_active, updated_at FROM totp_secrets WHERE mailbox_id = ?")).
		WithArgs(42).
		WillReturnRows(sqlmock.NewRows([]string{"is_active", "updated_at"}).AddRow(true, now))

	reqStatus := httptest.NewRequest(http.MethodGet, "/2fa/enroll", nil).WithContext(enrollCtx)
	recStatus := httptest.NewRecorder()
	h.Enroll2FA(recStatus, reqStatus)

	statusHTML := recStatus.Body.String()
	if !strings.Contains(statusHTML, "Enabled") || !strings.Contains(statusHTML, "Disable 2FA") || !strings.Contains(statusHTML, "Regenerate 2FA Secret") {
		t.Fatalf("expected enrolled 2FA management view, got:\n%s", statusHTML)
	}
	if strings.Contains(statusHTML, "data:image/png;base64,") {
		t.Fatalf("expected GET /2fa/enroll NOT to generate a new QR code when already enrolled")
	}

	// 3. POST action=disable with TOTP alone (missing password & no step-up) is rejected
	encSecret, err := crypto.Encrypt([]byte(key.Secret()), cfg.Totp.EncryptionKey)
	if err != nil {
		t.Fatalf("crypto.Encrypt: %v", err)
	}
	validCode, err := totp.GenerateCode(key.Secret(), time.Now())
	if err != nil {
		t.Fatalf("totp.GenerateCode: %v", err)
	}
	pwHash, err := argon2id.Generate("CurrentPass123!", 0)
	if err != nil {
		t.Fatalf("argon2id.Generate: %v", err)
	}

	mock.ExpectQuery(regexp.QuoteMeta("SELECT is_active, updated_at FROM totp_secrets WHERE mailbox_id = ?")).
		WithArgs(42).
		WillReturnRows(sqlmock.NewRows([]string{"is_active", "updated_at"}).AddRow(true, now))

	disableTotpOnly := url.Values{"action": {"disable"}, "totp_code": {validCode}}
	reqDisableOnly := httptest.NewRequest(http.MethodPost, "/2fa/enroll", strings.NewReader(disableTotpOnly.Encode())).WithContext(enrollCtx)
	reqDisableOnly.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	recDisableOnly := httptest.NewRecorder()
	h.Enroll2FA(recDisableOnly, reqDisableOnly)
	if recDisableOnly.Code != http.StatusOK || !strings.Contains(recDisableOnly.Body.String(), "Verification failed") {
		t.Fatalf("expected TOTP-only disable without password or step-up to fail, got %d", recDisableOnly.Code)
	}

	// 4. POST action=disable with BOTH current_password AND valid TOTP code succeeds
	mock.ExpectQuery(regexp.QuoteMeta("SELECT is_active, updated_at FROM totp_secrets WHERE mailbox_id = ?")).
		WithArgs(42).
		WillReturnRows(sqlmock.NewRows([]string{"is_active", "updated_at"}).AddRow(true, now))
	mock.ExpectQuery(regexp.QuoteMeta("SELECT password FROM mailboxes WHERE id = ? AND deleted_at IS NULL")).
		WithArgs(42).
		WillReturnRows(sqlmock.NewRows([]string{"password"}).AddRow(pwHash))
	mock.ExpectQuery(regexp.QuoteMeta("SELECT secret, last_used_step FROM totp_secrets WHERE mailbox_id = ? AND is_active = 1")).
		WithArgs(42).
		WillReturnRows(sqlmock.NewRows([]string{"secret", "last_used_step"}).AddRow(encSecret, nil))
	mock.ExpectExec(regexp.QuoteMeta("UPDATE totp_secrets")).
		WithArgs(sqlmock.AnyArg(), 42, sqlmock.AnyArg()).
		WillReturnResult(sqlmock.NewResult(0, 1))
	mock.ExpectQuery(regexp.QuoteMeta("SELECT id, mailbox_id, is_active, created_at, updated_at FROM totp_secrets WHERE mailbox_id = ?")).
		WithArgs(42).
		WillReturnRows(sqlmock.NewRows([]string{"id", "mailbox_id", "is_active", "created_at", "updated_at"}).
			AddRow(5, 42, true, now, now))
	mock.ExpectExec(regexp.QuoteMeta("UPDATE totp_secrets SET is_active = 0, secret = '', last_used_step = NULL WHERE mailbox_id = ?")).
		WithArgs(42).
		WillReturnResult(sqlmock.NewResult(0, 1))
	mock.ExpectQuery(regexp.QuoteMeta("SELECT id, mailbox_id, is_active, created_at, updated_at FROM totp_secrets WHERE mailbox_id = ?")).
		WithArgs(42).
		WillReturnRows(sqlmock.NewRows([]string{"id", "mailbox_id", "is_active", "created_at", "updated_at"}).
			AddRow(5, 42, false, now, now))
	mock.ExpectExec(regexp.QuoteMeta("INSERT INTO log")).
		WithArgs(42, "disable_totp", "totp", 42, sqlmock.AnyArg(), sqlmock.AnyArg()).
		WillReturnResult(sqlmock.NewResult(1, 1))

	disableForm := url.Values{"action": {"disable"}, "current_password": {"CurrentPass123!"}, "totp_code": {validCode}}
	reqDisable := httptest.NewRequest(http.MethodPost, "/2fa/enroll", strings.NewReader(disableForm.Encode())).WithContext(enrollCtx)
	reqDisable.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	recDisable := httptest.NewRecorder()
	h.Enroll2FA(recDisable, reqDisable)

	if recDisable.Code != http.StatusSeeOther || (recDisable.Header().Get("Location") != "/2fa/enroll" && recDisable.Header().Get("Location") != "/security") || !hasFlashCookie(recDisable, "success") {
		t.Fatalf("expected 303 redirect with flash_success on 2FA disable, got %d (%s)", recDisable.Code, recDisable.Header().Get("Location"))
	}

	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatalf("unmet DB expectations: %v", err)
	}
}
