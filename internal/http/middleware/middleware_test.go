package middleware

import (
	"net/http"
	"net/http/httptest"
	"regexp"
	"testing"
	"time"

	"github.com/DATA-DOG/go-sqlmock"
	"github.com/dominikschulz/vboxadm-go/internal/config"
	"github.com/dominikschulz/vboxadm-go/internal/crypto/argon2id"
	"github.com/dominikschulz/vboxadm-go/internal/session"
	"github.com/dominikschulz/vboxadm-go/internal/store"
)

func TestBasicAuthMiddleware_AcceptsValidAndRejectsInvalid(t *testing.T) {
	db, mock, err := sqlmock.New()
	if err != nil {
		t.Fatalf("sqlmock.New: %v", err)
	}
	defer db.Close()

	hash, err := argon2id.Generate("correct-horse", 0)
	if err != nil {
		t.Fatalf("argon2id.Generate: %v", err)
	}

	cfg := &config.Config{}
	mw := NewAuthMiddleware(store.New(db), cfg)

	called := false
	protected := mw.Auth(func(w http.ResponseWriter, r *http.Request) {
		called = true
		u, ok := session.GetUserFromContext(r.Context())
		if !ok || !u.IsSiteAdmin || !u.IsAdmin {
			t.Errorf("expected site admin in context, got ok=%v u=%+v", ok, u)
		}
		w.WriteHeader(http.StatusOK)
	})

	// 1. Valid password succeeds
	mock.ExpectQuery(regexp.QuoteMeta("SELECT")).
		WithArgs("admin", "example.com").
		WillReturnRows(sqlmock.NewRows([]string{"id", "domain_id", "is_site_admin", "is_domain_admin", "password"}).
			AddRow(1, 1, true, false, hash))

	req := httptest.NewRequest(http.MethodGet, "/domains", nil)
	req.SetBasicAuth("admin@example.com", "correct-horse")
	rec := httptest.NewRecorder()
	protected(rec, req)
	if rec.Code != http.StatusOK || !called {
		t.Fatalf("expected 200 OK for valid password, got %d (called=%v)", rec.Code, called)
	}

	// 2. Wrong password fails with 401
	called = false
	mock.ExpectQuery(regexp.QuoteMeta("SELECT")).
		WithArgs("admin", "example.com").
		WillReturnRows(sqlmock.NewRows([]string{"id", "domain_id", "is_site_admin", "is_domain_admin", "password"}).
			AddRow(1, 1, true, false, hash))

	req2 := httptest.NewRequest(http.MethodGet, "/domains", nil)
	req2.SetBasicAuth("admin@example.com", "wrong-password")
	rec2 := httptest.NewRecorder()
	protected(rec2, req2)
	if rec2.Code != http.StatusUnauthorized || called {
		t.Fatalf("expected 401 Unauthorized for wrong password, got %d", rec2.Code)
	}
}

func TestSessionAuthMiddleware_EnforcesFullAuthenticatedSession(t *testing.T) {
	session.UseStore(session.NewInMemoryStore())

	protected := SessionAuth(func(w http.ResponseWriter, r *http.Request) {
		u, ok := session.GetUserFromContext(r.Context())
		if !ok || u.UserID != 15 {
			t.Errorf("unexpected session context: ok=%v u=%+v", ok, u)
		}
		w.WriteHeader(http.StatusOK)
	})

	// Missing cookie -> redirect to /login
	recNoCookie := httptest.NewRecorder()
	protected(recNoCookie, httptest.NewRequest(http.MethodGet, "/domains", nil))
	if recNoCookie.Code != http.StatusSeeOther || recNoCookie.Header().Get("Location") != "/login" {
		t.Fatalf("expected 303 redirect to /login without cookie, got %d", recNoCookie.Code)
	}

	// Pre-2FA token stuffed into vboxadm_session cookie -> rejected
	preTok, err := session.NewPre2FA(15)
	if err != nil {
		t.Fatalf("NewPre2FA: %v", err)
	}
	reqPre := httptest.NewRequest(http.MethodGet, "/domains", nil)
	reqPre.AddCookie(&http.Cookie{Name: session.CookieName, Value: preTok})
	recPre := httptest.NewRecorder()
	protected(recPre, reqPre)
	if recPre.Code != http.StatusSeeOther {
		t.Fatalf("expected pre-2FA token in main session cookie to be rejected, got %d", recPre.Code)
	}

	// Valid authenticated session -> 200 OK
	authTok, err := session.New(15, 1, "admin@example.com", true, false)
	if err != nil {
		t.Fatalf("session.New: %v", err)
	}
	reqOK := httptest.NewRequest(http.MethodGet, "/domains", nil)
	reqOK.AddCookie(&http.Cookie{Name: session.CookieName, Value: authTok})
	recOK := httptest.NewRecorder()
	protected(recOK, reqOK)
	if recOK.Code != http.StatusOK {
		t.Fatalf("expected 200 OK for valid session, got %d", recOK.Code)
	}
}

func TestIsPasswordValidConstantTime_NoTwoSecondSleep(t *testing.T) {
	hash, err := argon2id.Generate("secret", 0)
	if err != nil {
		t.Fatalf("argon2id.Generate: %v", err)
	}

	start := time.Now()
	if !IsPasswordValidConstantTime("secret", hash) {
		t.Fatal("expected valid password to pass")
	}
	if elapsed := time.Since(start); elapsed >= 1500*time.Millisecond {
		t.Fatalf("expected fast Argon2id check without 2s sleep, took %v", elapsed)
	}
}

func TestCSRFAndSecurityHeaders(t *testing.T) {
	csrfMw, err := NewCSRFProtection(nil)
	if err != nil {
		t.Fatalf("NewCSRFProtection: %v", err)
	}

	h := SecurityHeaders(csrfMw(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	})))

	// Cross-site POST via Sec-Fetch-Site must be blocked
	req := httptest.NewRequest(http.MethodPost, "https://vboxadm.example.com/domains/delete/1", nil)
	req.Header.Set("Sec-Fetch-Site", "cross-site")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 Forbidden on cross-site POST, got %d", rec.Code)
	}

	// Cross-origin POST via Origin header mismatch must be blocked
	reqOrigin := httptest.NewRequest(http.MethodPost, "https://vboxadm.example.com/domains/delete/1", nil)
	reqOrigin.Host = "vboxadm.example.com"
	reqOrigin.Header.Set("Origin", "https://evil.example")
	recOrigin := httptest.NewRecorder()
	h.ServeHTTP(recOrigin, reqOrigin)
	if recOrigin.Code != http.StatusForbidden {
		t.Fatalf("expected 403 Forbidden on mismatched Origin POST, got %d", recOrigin.Code)
	}

	// Same-origin POST succeeds and includes security headers
	reqOK := httptest.NewRequest(http.MethodPost, "https://vboxadm.example.com/domains/delete/1", nil)
	reqOK.Host = "vboxadm.example.com"
	reqOK.Header.Set("Sec-Fetch-Site", "same-origin")
	recOK := httptest.NewRecorder()
	h.ServeHTTP(recOK, reqOK)
	if recOK.Code != http.StatusOK {
		t.Fatalf("expected 200 OK on same-origin POST, got %d", recOK.Code)
	}
	for _, hdr := range []string{"X-Content-Type-Options", "X-Frame-Options", "Referrer-Policy", "Content-Security-Policy", "Permissions-Policy", "Cache-Control"} {
		if recOK.Header().Get(hdr) == "" {
			t.Errorf("missing expected security header %s", hdr)
		}
	}
	if recOK.Header().Get("Cache-Control") != "no-store" {
		t.Errorf("Cache-Control = %q, want no-store", recOK.Header().Get("Cache-Control"))
	}
}

func TestSecurityHeadersWithConfig_HSTSAndStaticCache(t *testing.T) {
	cfg := &config.Config{}
	tBool := true
	cfg.Auth.CookieSecure = &tBool

	h := SecurityHeadersWithConfig(cfg)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))

	// Dynamic route gets no-store + HSTS
	recDyn := httptest.NewRecorder()
	h.ServeHTTP(recDyn, httptest.NewRequest(http.MethodGet, "/security", nil))
	if recDyn.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("expected Cache-Control: no-store on /security, got %q", recDyn.Header().Get("Cache-Control"))
	}
	if recDyn.Header().Get("Strict-Transport-Security") == "" {
		t.Fatal("expected Strict-Transport-Security when cookie_secure=true")
	}

	// Static route omits no-store
	recStatic := httptest.NewRecorder()
	h.ServeHTTP(recStatic, httptest.NewRequest(http.MethodGet, "/static/css/style.css", nil))
	if recStatic.Header().Get("Cache-Control") == "no-store" {
		t.Fatal("did not expect Cache-Control: no-store on /static/ asset")
	}
}

func TestMaxBodyBytes_LimitsPOSTBody(t *testing.T) {
	h := MaxBodyBytes(16)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if err := r.ParseForm(); err != nil {
			http.Error(w, "too large", http.StatusRequestEntityTooLarge)
			return
		}
		w.WriteHeader(http.StatusOK)
	}))

	reqBig := httptest.NewRequest(http.MethodPost, "/login", http.NoBody)
	reqBig.Body = http.MaxBytesReader(nil, reqBig.Body, 100)
	// Actually send a 64-byte payload
	rec := httptest.NewRecorder()
	_ = reqBig
	// Use sliceReader via helper
	body := make([]byte, 64)
	for i := range body {
		body[i] = 'a'
	}
	reqOver := httptest.NewRequest(http.MethodPost, "/login", &sliceReader{b: body})
	reqOver.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	h.ServeHTTP(rec, reqOver)
	if rec.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("expected 413 for oversized POST body, got %d", rec.Code)
	}
}

type sliceReader struct {
	b []byte
	i int
}

func (s *sliceReader) Read(p []byte) (int, error) {
	if s.i >= len(s.b) {
		return 0, http.ErrBodyReadAfterClose
	}
	n := copy(p, s.b[s.i:])
	s.i += n
	return n, nil
}

func TestNewSessionAuth_LiveFreshnessAnd2FASetupGate(t *testing.T) {
	session.UseStore(session.NewInMemoryStore())
	db, mock, err := sqlmock.New()
	if err != nil {
		t.Fatalf("sqlmock.New: %v", err)
	}
	defer db.Close()

	cfg := &config.Config{}
	cfg.Auth.EnableRegularUsers = true
	authMW := NewSessionAuth(store.New(db), cfg)

	// 1. Deactivated mailbox is immediately rejected and session deleted
	tok1, err := session.New(10, 2, "alice@example.com", false, true)
	if err != nil {
		t.Fatalf("session.New: %v", err)
	}
	mock.ExpectQuery(regexp.QuoteMeta("SELECT")).
		WithArgs(10).
		WillReturnRows(sqlmock.NewRows([]string{
			"id", "domain_id", "local_part", "name", "is_active", "is_active", "is_site_admin", "is_domain_admin",
		}).AddRow(10, 2, "alice", "example.com", false, true, false, true))

	rec1 := httptest.NewRecorder()
	req1 := httptest.NewRequest(http.MethodGet, "/domains", nil)
	req1.AddCookie(&http.Cookie{Name: session.CookieName, Value: tok1})
	authMW(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusOK) })(rec1, req1)
	if rec1.Code != http.StatusSeeOther || rec1.Header().Get("Location") != "/login" {
		t.Fatalf("expected redirect to /login for deactivated mailbox, got %d", rec1.Code)
	}
	if _, ok := session.Get(tok1); ok {
		t.Fatal("expected session of deactivated mailbox to be revoked")
	}

	// 2. Role downgrade updates session flags in real time
	tok2, err := session.New(11, 2, "bob@example.com", true, false)
	if err != nil {
		t.Fatalf("session.New: %v", err)
	}
	mock.ExpectQuery(regexp.QuoteMeta("SELECT")).
		WithArgs(11).
		WillReturnRows(sqlmock.NewRows([]string{
			"id", "domain_id", "local_part", "name", "is_active", "is_active", "is_site_admin", "is_domain_admin",
		}).AddRow(11, 2, "bob", "example.com", true, true, false, false))

	var gotUser session.SessionData
	rec2 := httptest.NewRecorder()
	req2 := httptest.NewRequest(http.MethodGet, "/mailboxes", nil)
	req2.AddCookie(&http.Cookie{Name: session.CookieName, Value: tok2})
	authMW(func(w http.ResponseWriter, r *http.Request) {
		gotUser, _ = session.GetUserFromContext(r.Context())
		w.WriteHeader(http.StatusOK)
	})(rec2, req2)
	if rec2.Code != http.StatusOK || gotUser.IsSiteAdmin || gotUser.IsAdmin {
		t.Fatalf("expected downgraded role flags in context, got code=%d user=%+v", rec2.Code, gotUser)
	}

	// 3. Requires2FASetup gate redirects /domains to /security but allows /security
	tok3, err := session.NewWithOptions(session.NewSessionOptions{
		UserID:           12,
		DomainID:         2,
		Email:            "carol@example.com",
		SiteAdmin:        true,
		Requires2FASetup: true,
	})
	if err != nil {
		t.Fatalf("NewWithOptions: %v", err)
	}
	mock.ExpectQuery(regexp.QuoteMeta("SELECT")).
		WithArgs(12).
		WillReturnRows(sqlmock.NewRows([]string{
			"id", "domain_id", "local_part", "name", "is_active", "is_active", "is_site_admin", "is_domain_admin",
		}).AddRow(12, 2, "carol", "example.com", true, true, true, false))

	rec3 := httptest.NewRecorder()
	req3 := httptest.NewRequest(http.MethodGet, "/domains", nil)
	req3.AddCookie(&http.Cookie{Name: session.CookieName, Value: tok3})
	authMW(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusOK) })(rec3, req3)
	if rec3.Code != http.StatusSeeOther || rec3.Header().Get("Location") != "/security" {
		t.Fatalf("expected redirect to /security when Requires2FASetup=true, got %d (%s)", rec3.Code, rec3.Header().Get("Location"))
	}

	mock.ExpectQuery(regexp.QuoteMeta("SELECT")).
		WithArgs(12).
		WillReturnRows(sqlmock.NewRows([]string{
			"id", "domain_id", "local_part", "name", "is_active", "is_active", "is_site_admin", "is_domain_admin",
		}).AddRow(12, 2, "carol", "example.com", true, true, true, false))

	rec4 := httptest.NewRecorder()
	req4 := httptest.NewRequest(http.MethodGet, "/security", nil)
	req4.AddCookie(&http.Cookie{Name: session.CookieName, Value: tok3})
	authMW(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusOK) })(rec4, req4)
	if rec4.Code != http.StatusOK {
		t.Fatalf("expected 200 OK on /security during forced 2FA setup, got %d", rec4.Code)
	}

	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatalf("unmet expectations: %v", err)
	}
}
