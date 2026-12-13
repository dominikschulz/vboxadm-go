package view

import (
	"database/sql"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/dominikschulz/vboxadm-go/internal/authz"
	"github.com/dominikschulz/vboxadm-go/internal/config"
	"github.com/dominikschulz/vboxadm-go/internal/model"
	"github.com/dominikschulz/vboxadm-go/internal/session"
	"github.com/dominikschulz/vboxadm-go/internal/store"
)

func testRepoRoot(t *testing.T) string {
	t.Helper()
	_, file, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("runtime.Caller failed")
	}
	return filepath.Clean(filepath.Join(filepath.Dir(file), "..", ".."))
}

func TestTemplateHelpers(t *testing.T) {
	if got := toMB(0); got != 0 {
		t.Fatalf("toMB(0) = %d, want 0", got)
	}
	if got := toMB(50 * 1024 * 1024); got != 50 {
		t.Fatalf("toMB(50MB) = %d, want 50", got)
	}

	if got := formatDate(sql.NullTime{Valid: false}); got != "" {
		t.Fatalf("formatDate(invalid) = %q, want empty", got)
	}
	dt := time.Date(2026, 11, 10, 0, 0, 0, 0, time.UTC)
	if got := formatDate(sql.NullTime{Time: dt, Valid: true}); got != "2026-11-10" {
		t.Fatalf("formatDate(valid) = %q, want 2026-11-10", got)
	}

	diffText := "--- before\n+++ after\n@@ -1,2 +1,2 @@\n-old\n+new\n unchanged\n"
	lines := diffLines(diffText)
	if len(lines) != 6 {
		t.Fatalf("expected 6 diff lines, got %d", len(lines))
	}
	wantClasses := []string{"diff-header", "diff-header", "diff-hunk", "diff-del", "diff-add", "diff-ctx"}
	for i, wc := range wantClasses {
		if lines[i].Class != wc {
			t.Errorf("line %d (%q) class = %q, want %q", i, lines[i].Text, lines[i].Class, wc)
		}
	}
}

func TestFlashCookiesAndRoleAwareHeaderRendering(t *testing.T) {
	cfg := &config.Config{}
	cfg.Web.TemplatesPrefix = testRepoRoot(t)
	tr, err := New(cfg)
	if err != nil {
		t.Fatalf("view.New: %v", err)
	}

	// 1. SetFlash sets cookie and GetFlash consumes + expires it
	recSet := httptest.NewRecorder()
	SetFlash(recSet, "success", "Domain created!")
	cookies := recSet.Result().Cookies()
	if len(cookies) != 1 || cookies[0].Name != "flash_success" {
		t.Fatalf("expected flash_success cookie, got %+v", cookies)
	}

	// 2. Regular user render: shows flash banner, hides admin links, shows user email + User badge
	regCtx := session.ContextWithSession(t.Context(), session.SessionData{
		UserID:   42,
		DomainID: 2,
		Email:    "alice@example.com",
	})
	reqReg := httptest.NewRequest(http.MethodGet, "/aliases", nil).WithContext(regCtx)
	reqReg.AddCookie(cookies[0])
	recReg := httptest.NewRecorder()
	tr.Render(recReg, reqReg, "aliases.html", map[string]any{"Title": "Aliases", "ActiveNav": "aliases"})

	bodyReg := recReg.Body.String()
	if !strings.Contains(bodyReg, "Domain created!") || !strings.Contains(bodyReg, "alert-success") {
		t.Fatalf("expected rendered alert-success flash message, got:\n%s", bodyReg)
	}
	if !strings.Contains(bodyReg, "alice@example.com") || !strings.Contains(bodyReg, "user-badge") {
		t.Fatalf("expected regular user email and User badge in header, got:\n%s", bodyReg)
	}
	if strings.Contains(bodyReg, `href="/domains"`) || strings.Contains(bodyReg, `href="/domain-aliases"`) || strings.Contains(bodyReg, `href="/tlspolicies"`) || strings.Contains(bodyReg, `href="/trash"`) {
		t.Fatalf("expected admin nav links to be hidden for regular user, got:\n%s", bodyReg)
	}

	// Verify flash cookie was expired in response
	expiredFound := false
	for _, c := range recReg.Result().Cookies() {
		if c.Name == "flash_success" && c.MaxAge < 0 {
			expiredFound = true
		}
	}
	if !expiredFound {
		t.Fatal("expected flash_success cookie to be expired on read")
	}

	// Verify forged/unsigned flash cookie is rejected
	reqForged := httptest.NewRequest(http.MethodGet, "/aliases", nil).WithContext(regCtx)
	reqForged.AddCookie(&http.Cookie{Name: "flash_success", Value: "Rm9yZ2Vk.deadbeef"})
	recForged := httptest.NewRecorder()
	if got := GetFlash(recForged, reqForged, "success"); got != "" {
		t.Fatalf("expected forged flash cookie to be rejected, got %q", got)
	}

	// 3. Site Admin render: shows Domains, Domain Aliases, TLS Policies, Trash, and Site Admin badge
	adminCtx := session.ContextWithSession(t.Context(), session.SessionData{
		UserID:      1,
		DomainID:    1,
		Email:       "root@example.com",
		IsSiteAdmin: true,
	})
	reqAdmin := httptest.NewRequest(http.MethodGet, "/trash", nil).WithContext(adminCtx)
	recAdmin := httptest.NewRecorder()
	tr.Render(recAdmin, reqAdmin, "trash.html", map[string]any{"Title": "Trash", "ActiveNav": "trash"})

	bodyAdmin := recAdmin.Body.String()
	for _, want := range []string{`href="/domains"`, `href="/domain-aliases"`, `href="/tlspolicies"`, `href="/trash"`, "Site Admin", "root@example.com", "No soft-deleted domains awaiting cleanup.", "No soft-deleted mailboxes awaiting cleanup."} {
		if !strings.Contains(bodyAdmin, want) {
			t.Errorf("expected Site Admin trash render to contain %q", want)
		}
	}
	if strings.Contains(strings.ToLower(bodyAdmin), "<script>") || strings.Contains(strings.ToLower(bodyAdmin), "onclick=") || strings.Contains(strings.ToLower(bodyAdmin), "onsubmit=") {
		t.Fatalf("expected strict CSP compliance (no inline <script> or on*= handlers) in rendered HTML")
	}
}

func TestPhase4LocaleWebmailCELAndCSP(t *testing.T) {
	cfg := &config.Config{}
	cfg.Web.TemplatesPrefix = testRepoRoot(t)
	cfg.Webmail.Enabled = true
	cfg.Webmail.URL = "https://webmail.example.com/?_user={email}"
	cfg.Webmail.Label = "Roundcube"
	cfg.Authz.RoleBindings = map[string][]string{
		"auditor": {"auditor@example.com"},
	}
	cfg.Authz.Rules = []config.AuthzRuleConfig{
		{
			Name:       "auditor-read-only",
			Effect:     "allow",
			Expression: `'auditor' in user.roles && action in ['domain.nav', 'domain.list', 'domain.list_all', 'tlspolicy.list', 'trash.view', 'log.view', 'log.view_all']`,
		},
	}

	az, err := authz.New(cfg)
	if err != nil {
		t.Fatalf("authz.New: %v", err)
	}
	tr, err := New(cfg)
	if err != nil {
		t.Fatalf("view.New: %v", err)
	}
	tr.WithAuthorizer(az)

	// 1. German Accept-Language negotiation + custom Auditor CEL role + Webmail launch link
	auditorCtx := session.ContextWithSession(t.Context(), session.SessionData{
		UserID:   88,
		DomainID: 1,
		Email:    "auditor@example.com",
	})
	reqDE := httptest.NewRequest(http.MethodGet, "/trash", nil).WithContext(auditorCtx)
	reqDE.Header.Set("Accept-Language", "de-DE,de;q=0.9,en;q=0.8")
	recDE := httptest.NewRecorder()
	tr.Render(recDE, reqDE, "trash.html", map[string]any{
		"Title":     "Papierkorb",
		"ActiveNav": "trash",
		"DeletedDomains": []store.SoftDeletedDomain{
			{ID: 3, Name: "old.example.com", DeletedAt: time.Date(2026, 11, 10, 10, 0, 0, 0, time.UTC)},
		},
	})

	bodyDE := recDE.Body.String()
	for _, want := range []string{
		`<html lang="de">`,
		"Auditor",
		`href="https://webmail.example.com/?_user=auditor%40example.com"`,
		"Roundcube",
		`href="/domains"`,
		`href="/tlspolicies"`,
		`href="/trash"`,
		"Gelöschte Domains &amp; Postfächer",
		"Abmelden",
	} {
		if !strings.Contains(bodyDE, want) {
			t.Errorf("expected German Auditor render to contain %q, got:\n%s", want, bodyDE)
		}
	}
	// Auditor must NOT see Restore or Purge forms on /trash
	if strings.Contains(bodyDE, "/trash/domains/restore/") || strings.Contains(bodyDE, "/trash/domains/purge/") {
		t.Fatalf("expected read-only auditor to have Restore/Purge buttons hidden, got:\n%s", bodyDE)
	}

	// 2. Strict CSP check across WebAuthn login, 2FA verification, Security enrollment, and OOO assistant
	templatesToCheck := []struct {
		name string
		data map[string]any
	}{
		{
			name: "login.html",
			data: map[string]any{"Title": "Login", "EnablePasskeyLogin": true},
		},
		{
			name: "verify_2fa.html",
			data: map[string]any{"Title": "2FA", "HasTOTP": true, "HasWebAuthn": true},
		},
		{
			name: "enroll_2fa.html",
			data: map[string]any{"Title": "Security", "IsEnrolled": true, "WebAuthnEnabled": true},
		},
		{
			name: "mailbox_form.html",
			data: map[string]any{
				"Title":                   "Mailbox",
				"Mailbox":                 model.Mailbox{ID: 88, LocalPart: "auditor", DomainID: 1, VacationIsOn: true},
				"DomainName":              "example.com",
				"CanEditProfile":          true,
				"EnableVacationAssistant": true,
			},
		},
	}

	for _, tc := range templatesToCheck {
		req := httptest.NewRequest(http.MethodGet, "/", nil).WithContext(auditorCtx)
		req.AddCookie(&http.Cookie{Name: "vboxadm_lang", Value: "de"})
		rec := httptest.NewRecorder()
		tr.Render(rec, req, tc.name, tc.data)
		out := strings.ToLower(rec.Body.String())
		if rec.Code != http.StatusOK {
			t.Fatalf("template %s returned status %d", tc.name, rec.Code)
		}
		for _, forbidden := range []string{"<script>", "onclick=", "onchange=", "onsubmit=", "onload="} {
			if strings.Contains(out, forbidden) {
				t.Fatalf("CSP violation in %s: found forbidden inline pattern %q", tc.name, forbidden)
			}
		}
	}
}

func TestQuotaViewHelpers(t *testing.T) {
	byteCases := []struct {
		in   int64
		want string
	}{
		{-5, "0 B"},
		{0, "0 B"},
		{512, "512 B"},
		{1024, "1 KB"},
		{1536, "1.5 KB"},
		{250 * 1024 * 1024, "250 MB"},
		{142*1024*1024 + 307*1024, "142.3 MB"},
		{2 * 1024 * 1024 * 1024, "2 GB"},
	}
	for _, tc := range byteCases {
		if got := formatBytes(tc.in); got != tc.want {
			t.Errorf("formatBytes(%d) = %q, want %q", tc.in, got, tc.want)
		}
	}

	if got := quotaPercent(50, 100); got != 50 {
		t.Errorf("quotaPercent(50, 100) = %d, want 50", got)
	}
	if got := quotaPercent(120, 100); got != 100 {
		t.Errorf("quotaPercent(120, 100) = %d, want 100 (clamped)", got)
	}
	if got := quotaPercentExact(120, 100); got != 120 {
		t.Errorf("quotaPercentExact(120, 100) = %d, want 120", got)
	}
	if got := quotaPercent(50, 0); got != 0 {
		t.Errorf("quotaPercent(50, 0) = %d, want 0", got)
	}

	if got := quotaStatusClass(50, 100); got != "quota-ok" {
		t.Errorf("quotaStatusClass(50, 100) = %q, want quota-ok", got)
	}
	if got := quotaStatusClass(85, 100); got != "quota-warn" {
		t.Errorf("quotaStatusClass(85, 100) = %q, want quota-warn", got)
	}
	if got := quotaStatusClass(95, 100); got != "quota-danger" {
		t.Errorf("quotaStatusClass(95, 100) = %q, want quota-danger", got)
	}
	if got := quotaStatusClass(110, 100); got != "quota-danger" {
		t.Errorf("quotaStatusClass(110, 100) = %q, want quota-danger", got)
	}

	if got := formatDateTime(sql.NullTime{}); got != "" {
		t.Errorf("formatDateTime(invalid) = %q, want empty", got)
	}
	ts := time.Date(2026, 12, 12, 16, 30, 0, 0, time.UTC)
	if got := formatDateTime(sql.NullTime{Time: ts, Valid: true}); got != "2026-12-12 16:30 UTC" {
		t.Errorf("formatDateTime(valid) = %q, want 2026-12-12 16:30 UTC", got)
	}
}
