package handler

import (
	"bytes"
	"database/sql"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/DATA-DOG/go-sqlmock"
	"github.com/dominikschulz/vboxadm-go/internal/config"
	"github.com/dominikschulz/vboxadm-go/internal/ratelimit"
	"github.com/dominikschulz/vboxadm-go/internal/store"
)

func TestDovecotAuthPolicyReportDeduplicatesAuthFailure(t *testing.T) {
	db, mock, err := sqlmock.New()
	if err != nil {
		t.Fatalf("sqlmock.New: %v", err)
	}
	defer db.Close()

	cfg := &config.Config{}
	cfg.Dovecot.Enabled = true
	cfg.Dovecot.AuthToken = "super-secret-dovecot-token"

	st := store.New(db)
	tr := ratelimit.New(ratelimit.Options{})
	dh := NewDovecotHandler(cfg, st, tr)

	callJSON := func(fn http.HandlerFunc, target string, payload map[string]any) *httptest.ResponseRecorder {
		b, _ := json.Marshal(payload)
		req := httptest.NewRequest(http.MethodPost, target, bytes.NewReader(b))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Authorization", "Bearer "+cfg.Dovecot.AuthToken)
		rec := httptest.NewRecorder()
		fn(rec, req)
		return rec
	}

	// Simulate 4 failed Dovecot Lua auth attempts, each immediately followed by auth_policy ?command=report.
	// Without deduplication, 4 attempts would be recorded as 8 failures (triggering a 2-minute lockout).
	// With deduplication, 4 attempts must count as exactly 4 failures (still allowed).
	for i := range 4 {
		mock.ExpectQuery(`FROM mailboxes m`).WithArgs("bob", "example.com").WillReturnError(sql.ErrNoRows)

		recAuth := callJSON(dh.Auth, "/internal/dovecot/auth", map[string]any{
			"user": "bob@example.com", "password": "wrong", "rip": "198.51.100.77", "service": "imap",
		})
		if recAuth.Code != http.StatusNotFound {
			t.Fatalf("attempt %d: expected 404, got %d: %s", i+1, recAuth.Code, recAuth.Body.String())
		}

		recRep := callJSON(dh.AuthPolicy, "/internal/dovecot/auth-policy?command=report", map[string]any{
			"login": "bob@example.com", "remote": "198.51.100.77", "service": "imap", "success": false,
		})
		if recRep.Code != http.StatusOK || !strings.Contains(recRep.Body.String(), `"already_recorded"`) {
			t.Fatalf("attempt %d: expected deduplicated already_recorded report, got %d: %s", i+1, recRep.Code, recRep.Body.String())
		}
	}

	dec := tr.PeekStatus("198.51.100.77", "bob@example.com", "imap")
	if !dec.Allowed || dec.Failures != 4 {
		t.Fatalf("expected 4 failures and Allowed=true after 4 deduplicated attempts, got %+v", dec)
	}

	// A 5th failed attempt + report must bring total to 5 and trigger lockout.
	mock.ExpectQuery(`FROM mailboxes m`).WithArgs("bob", "example.com").WillReturnError(sql.ErrNoRows)
	callJSON(dh.Auth, "/internal/dovecot/auth", map[string]any{
		"user": "bob@example.com", "password": "wrong", "rip": "198.51.100.77", "service": "imap",
	})
	callJSON(dh.AuthPolicy, "/internal/dovecot/auth-policy?command=report", map[string]any{
		"login": "bob@example.com", "remote": "198.51.100.77", "service": "imap", "success": false,
	})

	recAllow := callJSON(dh.AuthPolicy, "/internal/dovecot/auth-policy?command=allow", map[string]any{
		"login": "bob@example.com", "remote": "198.51.100.77", "service": "imap",
	})
	if recAllow.Code != http.StatusOK || !strings.Contains(recAllow.Body.String(), `"status":-1`) {
		t.Fatalf("expected status:-1 lockout after 5th attempt, got %d: %s", recAllow.Code, recAllow.Body.String())
	}

	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatalf("unmet expectations: %v", err)
	}
}

func TestDovecotRateLimitReset(t *testing.T) {
	cfg := &config.Config{}
	cfg.Dovecot.Enabled = true
	cfg.Dovecot.AuthToken = "reset-secret-token"

	tr := ratelimit.New(ratelimit.Options{})
	dh := NewDovecotHandler(cfg, nil, tr)

	callJSON := func(token string, payload map[string]any) *httptest.ResponseRecorder {
		b, _ := json.Marshal(payload)
		req := httptest.NewRequest(http.MethodPost, "/internal/dovecot/ratelimit-reset", bytes.NewReader(b))
		req.Header.Set("Content-Type", "application/json")
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		rec := httptest.NewRecorder()
		dh.RateLimitReset(rec, req)
		return rec
	}

	// Unauthorized without valid Bearer token.
	if rec := callJSON("wrong", map[string]any{"all": true}); rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 with wrong token, got %d", rec.Code)
	}

	// Empty selector returns 400.
	if rec := callJSON(cfg.Dovecot.AuthToken, map[string]any{}); rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 with empty body, got %d", rec.Code)
	}

	// Lock out account & IP.
	for range 5 {
		tr.RecordFailure("198.51.100.10", "alice@example.com", "imap", "invalid_credentials")
	}
	if dec := tr.PeekStatus("198.51.100.10", "alice@example.com", "imap"); dec.Allowed {
		t.Fatalf("expected lockout before reset")
	}

	// Clear only account + IP.
	rec := callJSON(cfg.Dovecot.AuthToken, map[string]any{"account": "alice@example.com", "ip": "198.51.100.10"})
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"cleared_account":true`) || !strings.Contains(rec.Body.String(), `"cleared_ip":true`) {
		t.Fatalf("expected 200 cleared account & ip, got %d: %s", rec.Code, rec.Body.String())
	}
	if dec := tr.PeekStatus("198.51.100.10", "alice@example.com", "imap"); !dec.Allowed {
		t.Fatalf("expected allowed after clearing account and IP, got %+v", dec)
	}

	// Lock out another account and clear all.
	for range 5 {
		tr.RecordFailure("198.51.100.20", "bob@example.com", "imap", "invalid_credentials")
	}
	recAll := callJSON(cfg.Dovecot.AuthToken, map[string]any{"all": true})
	if recAll.Code != http.StatusOK || !strings.Contains(recAll.Body.String(), `"cleared_all":true`) {
		t.Fatalf("expected 200 cleared_all, got %d: %s", recAll.Code, recAll.Body.String())
	}
	if ipN, acctN := tr.Stats(); ipN != 0 || acctN != 0 {
		t.Fatalf("expected empty tracker after all reset, got ips=%d accts=%d", ipN, acctN)
	}
}

func TestDovecotAuthRateLimitDiagnosticsAndStatus(t *testing.T) {
	cfg := &config.Config{}
	cfg.Dovecot.Enabled = true
	cfg.Dovecot.AuthToken = "status-secret-token"

	tr := ratelimit.New(ratelimit.Options{})
	dh := NewDovecotHandler(cfg, nil, tr)

	// Record a known-good login for owner, then 5 external failures against the account.
	tr.RecordSuccess("2001:db8::7ab0", "info@example.com")
	for i := range 5 {
		tr.RecordFailure("70.182.12."+string(rune('1'+i)), "info@example.com", "smtp", "invalid_password")
	}

	// Unknown IP hitting /internal/dovecot/auth gets 429 with detailed diagnostic fields.
	authPayload, _ := json.Marshal(map[string]any{
		"user":     "info@example.com",
		"password": "secret",
		"rip":      "103.28.121.33",
		"service":  "smtp",
	})
	reqAuth := httptest.NewRequest(http.MethodPost, "/internal/dovecot/auth", bytes.NewReader(authPayload))
	reqAuth.Header.Set("Content-Type", "application/json")
	reqAuth.Header.Set("Authorization", "Bearer "+cfg.Dovecot.AuthToken)
	recAuth := httptest.NewRecorder()
	dh.Auth(recAuth, reqAuth)
	if recAuth.Code != http.StatusTooManyRequests {
		t.Fatalf("expected 429, got %d: %s", recAuth.Code, recAuth.Body.String())
	}
	var authResp dovecotAuthResponse
	if err := json.Unmarshal(recAuth.Body.Bytes(), &authResp); err != nil {
		t.Fatalf("unmarshal auth response: %v", err)
	}
	if authResp.Reason != "rate_limited" || authResp.BlockedBy != "account" || authResp.LimitType != "lockout" || authResp.RetryAfterSec <= 0 || authResp.Failures != 5 {
		t.Fatalf("unexpected 429 diagnostic payload: %+v", authResp)
	}

	// /internal/dovecot/ratelimit-status requires Bearer auth.
	unauthReq := httptest.NewRequest(http.MethodPost, "/internal/dovecot/ratelimit-status", bytes.NewReader([]byte(`{"account":"info@example.com"}`)))
	unauthRec := httptest.NewRecorder()
	dh.RateLimitStatus(unauthRec, unauthReq)
	if unauthRec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 without bearer token, got %d", unauthRec.Code)
	}

	// Authenticated /internal/dovecot/ratelimit-status returns full snapshot.
	statusPayload, _ := json.Marshal(map[string]any{
		"account": "info@example.com",
		"ip":      "2001:db8::52e5",
	})
	reqStatus := httptest.NewRequest(http.MethodPost, "/internal/dovecot/ratelimit-status", bytes.NewReader(statusPayload))
	reqStatus.Header.Set("Content-Type", "application/json")
	reqStatus.Header.Set("Authorization", "Bearer "+cfg.Dovecot.AuthToken)
	recStatus := httptest.NewRecorder()
	dh.RateLimitStatus(recStatus, reqStatus)
	if recStatus.Code != http.StatusOK {
		t.Fatalf("expected 200 from ratelimit-status, got %d: %s", recStatus.Code, recStatus.Body.String())
	}
	var snap ratelimit.StatusSnapshot
	if err := json.Unmarshal(recStatus.Body.Bytes(), &snap); err != nil {
		t.Fatalf("unmarshal status snapshot: %v", err)
	}
	if !snap.EffectiveAllowed || !snap.KnownGood || snap.Account == nil || !snap.Account.Locked || snap.IP == nil || snap.IP.Key != "2001:db8::" {
		t.Fatalf("unexpected ratelimit-status snapshot: %+v", snap)
	}
}
