package main

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/dominikschulz/vboxadm-go/internal/config"
	"github.com/dominikschulz/vboxadm-go/internal/http/handler"
	"github.com/dominikschulz/vboxadm-go/internal/ratelimit"
)

func TestCheckNotRoot(t *testing.T) {
	tests := []struct {
		name    string
		uid     int
		euid    int
		wantErr bool
	}{
		{name: "root uid and euid", uid: 0, euid: 0, wantErr: true},
		{name: "root euid (setuid)", uid: 1000, euid: 0, wantErr: true},
		{name: "root real uid", uid: 0, euid: 1000, wantErr: true},
		{name: "unprivileged user", uid: 1000, euid: 1000, wantErr: false},
		{name: "non-posix (-1)", uid: -1, euid: -1, wantErr: false},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			err := checkNotRoot(tc.uid, tc.euid)
			if tc.wantErr && err == nil {
				t.Fatalf("expected error for uid=%d euid=%d, got nil", tc.uid, tc.euid)
			}
			if !tc.wantErr && err != nil {
				t.Fatalf("unexpected error for uid=%d euid=%d: %v", tc.uid, tc.euid, err)
			}
		})
	}
}

func TestManagementAndAuthMuxSeparation(t *testing.T) {
	cfg := &config.Config{}
	cfg.Dovecot.Enabled = true
	cfg.Dovecot.AuthToken = "test-secret-token"

	dovecotHandler := handler.NewDovecotHandler(cfg, nil, ratelimit.New(ratelimit.Options{}))
	mgmtMux := newManagementMux()
	authMux := newAuthMux(dovecotHandler)

	authRoutes := []string{
		"/internal/dovecot/auth",
		"/internal/dovecot/user-check",
		"/internal/dovecot/auth-policy",
		"/internal/dovecot/auth-policy/",
		"/internal/dovecot/ratelimit-status",
		"/internal/dovecot/ratelimit-reset",
	}

	// Management mux must serve /metrics and must NOT expose any /internal/dovecot/* route.
	rec := httptest.NewRecorder()
	mgmtMux.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("mgmtMux GET /metrics = %d, want 200", rec.Code)
	}
	for _, path := range authRoutes {
		rec := httptest.NewRecorder()
		mgmtMux.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, path, nil))
		if rec.Code != http.StatusNotFound {
			t.Errorf("mgmtMux POST %s = %d, want 404 (must not expose auth routes on management mux)", path, rec.Code)
		}
	}

	// Auth mux must NOT expose /metrics and must route all /internal/dovecot/* endpoints.
	rec = httptest.NewRecorder()
	authMux.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	if rec.Code != http.StatusNotFound {
		t.Fatalf("authMux GET /metrics = %d, want 404", rec.Code)
	}
	for _, path := range authRoutes {
		rec := httptest.NewRecorder()
		authMux.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, path, nil))
		if rec.Code != http.StatusUnauthorized {
			t.Errorf("authMux POST %s without Bearer token = %d, want 401", path, rec.Code)
		}
	}
}
