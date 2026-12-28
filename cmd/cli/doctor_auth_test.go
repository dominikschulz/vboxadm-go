package main

import (
	"bytes"
	"encoding/json"
	"flag"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/dominikschulz/vboxadm-go/internal/config"
	"github.com/dominikschulz/vboxadm-go/internal/ratelimit"
)

func TestAuthBaseURL(t *testing.T) {
	tests := []struct {
		in   string
		want string
	}{
		{"", "http://127.0.0.1:9091"},
		{"127.0.0.1:9091", "http://127.0.0.1:9091"},
		{":9091", "http://127.0.0.1:9091"},
		{"0.0.0.0:9091", "http://127.0.0.1:9091"},
		{"[::1]:9091", "http://[::1]:9091"},
		{"http://127.0.0.1:9091/", "http://127.0.0.1:9091"},
	}
	for _, tc := range tests {
		if got := authBaseURL(tc.in); got != tc.want {
			t.Errorf("authBaseURL(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

func TestInspectDovecotLua(t *testing.T) {
	dir := t.TempDir()

	// 1. Missing file -> SKIP
	checks := inspectDovecotLua(filepath.Join(dir, "missing.lua"), "tok", "http://127.0.0.1:9091")
	if len(checks) != 1 || checks[0].Status != statusSkip {
		t.Fatalf("expected 1 SKIP check for missing file, got %+v", checks)
	}

	// 2. Healthy Lua script (0600, matching token, matching URL, skip_password_check present)
	goodPath := filepath.Join(dir, "good.lua")
	//nolint:dupword // Lua syntax uses nested 'end' blocks
	goodContent := `
local VBOXADM_BASE_URL = "http://127.0.0.1:9091"
local VBOXADM_AUTH_TOKEN = "real-secret-token"
function auth_password_verify(request, password)
  if request.skip_password_check then
    return auth_passdb_lookup(request)
  end
end
`
	if err := os.WriteFile(goodPath, []byte(goodContent), 0o600); err != nil {
		t.Fatalf("write good.lua: %v", err)
	}
	goodChecks := inspectDovecotLua(goodPath, "real-secret-token", "http://127.0.0.1:9091")
	for _, c := range goodChecks {
		if c.Status != statusPass {
			t.Errorf("expected PASS for good.lua check %q, got %s: %s", c.Name, c.Status, c.Message)
		}
	}

	// 3. Broken Lua script (0644 world-readable, placeholder token, missing skip_password_check)
	badPath := filepath.Join(dir, "bad.lua")
	badContent := `
local VBOXADM_BASE_URL = "http://127.0.0.1:9999"
local VBOXADM_AUTH_TOKEN = "REPLACE_WITH_DOVECOT_AUTH_TOKEN"
function auth_password_verify(request, password)
end
`
	if err := os.WriteFile(badPath, []byte(badContent), 0o644); err != nil {
		t.Fatalf("write bad.lua: %v", err)
	}
	badChecks := inspectDovecotLua(badPath, "real-secret-token", "http://127.0.0.1:9091")
	var hasTokenFail, hasPermWarn, hasMasterWarn, hasURLWarn bool
	for _, c := range badChecks {
		switch c.Name {
		case "Lua VBOXADM_AUTH_TOKEN":
			hasTokenFail = c.Status == statusFail
		case "Lua script permissions":
			hasPermWarn = c.Status == statusWarn
		case "Lua Master User support":
			hasMasterWarn = c.Status == statusWarn
		case "Lua VBOXADM_BASE_URL":
			hasURLWarn = c.Status == statusWarn
		}
	}
	if !hasTokenFail || !hasPermWarn || !hasMasterWarn || !hasURLWarn {
		t.Fatalf("expected all 4 issues detected on bad.lua, got %+v", badChecks)
	}
}

func TestParseFlagsFlexible(t *testing.T) {
	fs := flag.NewFlagSet("test", flag.ContinueOnError)
	svc := fs.String("service", "imap", "")
	asJSON := fs.Bool("json", false, "")
	pos, err := parseFlagsFlexible(fs, []string{"alice@example.com", "--service", "smtp", "--json"})
	if err != nil {
		t.Fatalf("parseFlagsFlexible: %v", err)
	}
	if len(pos) != 1 || pos[0] != "alice@example.com" || *svc != "smtp" || !*asJSON {
		t.Fatalf("unexpected parse result: pos=%v service=%q json=%v", pos, *svc, *asJSON)
	}
}

func TestPasswordHashScheme(t *testing.T) {
	if got := passwordHashScheme("{ARGON2ID}$argon2id$v=19$..."); got != "ARGON2ID" {
		t.Fatalf("got %q, want ARGON2ID", got)
	}
	if got := passwordHashScheme("{SHA512-CRYPT}$6$..."); got != "SHA512-CRYPT" {
		t.Fatalf("got %q, want SHA512-CRYPT", got)
	}
	if got := passwordHashScheme("$argon2id$v=19$..."); got != "ARGON2ID" {
		t.Fatalf("got %q, want ARGON2ID", got)
	}
}

func TestRunAuthTestAndResetRateLimit(t *testing.T) {
	cfg := &config.Config{}
	cfg.Dovecot.Enabled = true
	cfg.Dovecot.AuthToken = "cli-test-token"

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer cli-test-token" {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/internal/dovecot/auth":
			var req map[string]string
			_ = json.NewDecoder(r.Body).Decode(&req)
			if req["password"] == "app_good" {
				_ = json.NewEncoder(w).Encode(map[string]any{
					"authenticated": true,
					"auth_method":   "app_password",
					"user":          req["user"],
				})
			} else {
				w.WriteHeader(http.StatusUnauthorized)
				_ = json.NewEncoder(w).Encode(map[string]any{
					"authenticated": false,
					"reason":        "2fa_requires_app_password",
				})
			}
		case "/internal/dovecot/ratelimit-reset":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"ok":              true,
				"cleared_account": true,
				"cleared_ip":      false,
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	var out bytes.Buffer
	if code := runAuthTest(cfg, srv.URL, "alice@example.com", "app_good", "127.0.0.1", "imap", false, srv.Client(), &out); code != 0 {
		t.Fatalf("expected exit 0 for valid app password, got %d: %s", code, out.String())
	}
	if !strings.Contains(out.String(), "PASS (HTTP 200)") {
		t.Fatalf("unexpected output: %s", out.String())
	}

	out.Reset()
	if code := runAuthTest(cfg, srv.URL, "alice@example.com", "main-pw", "127.0.0.1", "imap", false, srv.Client(), &out); code != 1 {
		t.Fatalf("expected exit 1 for 2FA rejection, got %d: %s", code, out.String())
	}
	if !strings.Contains(out.String(), "2fa_requires_app_password") {
		t.Fatalf("expected reason hint in output, got: %s", out.String())
	}

	out.Reset()
	if code := runAuthResetRateLimit(cfg, srv.URL, "alice@example.com", "", false, false, srv.Client(), &out); code != 0 {
		t.Fatalf("expected exit 0 for reset-ratelimit, got %d: %s", code, out.String())
	}
	if !strings.Contains(out.String(), "cleared_account=true") {
		t.Fatalf("unexpected reset output: %s", out.String())
	}
}

func TestInspectRateLimitStatusAndPrint(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/internal/dovecot/ratelimit-status" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(ratelimit.StatusSnapshot{
			Account: &ratelimit.AxisStatus{
				Key:           "info@foobar.de",
				Tracked:       true,
				Failures:      6,
				Locked:        true,
				LockedUntil:   "2026-12-28T10:45:00Z",
				RetryAfterSec: 12,
				Tokens:        4.5,
				Burst:         6,
				RateEverySec:  15,
				LastSeen:      "2026-12-28T10:44:48Z",
			},
			IP: &ratelimit.AxisStatus{
				Key:          "2001:db8::",
				Tracked:      false,
				Tokens:       10,
				Burst:        10,
				RateEverySec: 12,
			},
			KnownGood:            true,
			KnownGoodLastSuccess: "2026-12-28T10:20:00Z",
			KnownGoodIPs: []ratelimit.KnownGoodIP{
				{IP: "2001:db8::", LastSuccess: "2026-12-28T10:20:00Z"},
			},
			EffectiveAllowed:     true,
			TotalTrackedIPs:      4,
			TotalTrackedAccounts: 1,
			TotalKnownGood:       2,
		})
	}))
	defer srv.Close()

	detail := inspectRateLimitStatusHTTP(t.Context(), srv.Client(), srv.URL, "tok", "info@foobar.de", "2001:db8::7ab0")
	if detail.Error != "" || detail.Snapshot == nil {
		t.Fatalf("unexpected detail: %+v", detail)
	}

	var out bytes.Buffer
	printAuthInspect(&out, authInspectResult{
		Email:           "info@foobar.de",
		Service:         "imap",
		RemoteIP:        "2001:db8::7ab0",
		RateLimitDetail: detail,
	})
	rendered := out.String()
	for _, want := range []string{
		"[Live Rate Limit Axes (/internal/dovecot/ratelimit-status)]",
		"known-good IP bypasses account-axis lockouts",
		"Account axis:",
		"LOCKED (12s remaining",
		"IP axis:",
		"2001:db8::",
		"Known-Good IPs:",
		"Tracker totals: ips=4 accounts=1 known_good=2",
	} {
		if !strings.Contains(rendered, want) {
			t.Errorf("expected %q in rendered output:\n%s", want, rendered)
		}
	}
}
