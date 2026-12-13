package handler

import (
	"bytes"
	"database/sql"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/DATA-DOG/go-sqlmock"
	"github.com/dominikschulz/vboxadm-go/internal/auditlog"
	"github.com/dominikschulz/vboxadm-go/internal/authz"
	"github.com/dominikschulz/vboxadm-go/internal/config"
	"github.com/dominikschulz/vboxadm-go/internal/i18n"
	"github.com/dominikschulz/vboxadm-go/internal/session"
	"github.com/dominikschulz/vboxadm-go/internal/store"
)

func TestLanguageHandlerSwitchAndOpenRedirectProtection(t *testing.T) {
	cfg := &config.Config{}
	lh := NewLangHandler(cfg)

	// 1. Valid switch to German with safe relative return_to
	form := url.Values{"lang": {"de"}, "return_to": {"/mailboxes?page=2"}}
	req := httptest.NewRequest(http.MethodPost, "/lang", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec := httptest.NewRecorder()
	lh.SwitchLanguage(rec, req)

	if rec.Code != http.StatusSeeOther {
		t.Fatalf("expected 303 redirect, got %d", rec.Code)
	}
	if loc := rec.Header().Get("Location"); loc != "/mailboxes?page=2" {
		t.Fatalf("Location = %q, want /mailboxes?page=2", loc)
	}
	var foundCookie bool
	for _, c := range rec.Result().Cookies() {
		if c.Name == i18n.CookieName && c.Value == "de" {
			foundCookie = true
		}
	}
	if !foundCookie {
		t.Fatal("expected vboxadm_lang=de cookie to be set")
	}

	// 2. Open redirect protection on //evil.example and https://evil.example
	for _, unsafeTarget := range []string{"//evil.example/phish", "https://evil.example/phish"} {
		badForm := url.Values{"lang": {"en"}, "return_to": {unsafeTarget}}
		badReq := httptest.NewRequest(http.MethodPost, "/lang", strings.NewReader(badForm.Encode()))
		badReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		badRec := httptest.NewRecorder()
		lh.SwitchLanguage(badRec, badReq)
		if gotLoc := badRec.Header().Get("Location"); gotLoc != "/" {
			t.Fatalf("unsafe return_to %q redirected to %q, want /", unsafeTarget, gotLoc)
		}
	}
}

func TestVacationAssistantHandler_BuiltinAndOpenAIProviders(t *testing.T) {
	// 1. Disabled returns 404
	disabledCfg := &config.Config{}
	disabledHandler := NewVacationAssistantHandler(disabledCfg)

	userCtx := session.ContextWithSession(t.Context(), session.SessionData{
		UserID:   42,
		DomainID: 1,
		Email:    "alice@example.com",
	})

	reqDisabled := httptest.NewRequest(http.MethodPost, "/api/vacation/draft", strings.NewReader(`{}`)).WithContext(userCtx)
	recDisabled := httptest.NewRecorder()
	disabledHandler.Draft(recDisabled, reqDisabled)
	if recDisabled.Code != http.StatusNotFound {
		t.Fatalf("expected 404 when ai.enabled is false, got %d", recDisabled.Code)
	}

	// 2. Builtin provider: English & German drafts + date validation
	builtinCfg := &config.Config{}
	builtinCfg.AI.Enabled = true
	builtinCfg.AI.Provider = "builtin"
	builtinHandler := NewVacationAssistantHandler(builtinCfg)

	// Unauthenticated -> 401
	reqUnauth := httptest.NewRequest(http.MethodPost, "/api/vacation/draft", strings.NewReader(`{}`))
	recUnauth := httptest.NewRecorder()
	builtinHandler.Draft(recUnauth, reqUnauth)
	if recUnauth.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 for unauthenticated request, got %d", recUnauth.Code)
	}

	// German formal draft with start/end dates and backup contact
	dePayload, _ := json.Marshal(map[string]string{
		"language":   "de",
		"tone":       "formal",
		"start_date": "2026-12-24",
		"end_date":   "2026-12-31",
		"name":       "Alice Beispiel",
		"contact":    "team@example.com",
	})
	reqDE := httptest.NewRequest(http.MethodPost, "/api/vacation/draft", bytes.NewReader(dePayload)).WithContext(userCtx)
	recDE := httptest.NewRecorder()
	builtinHandler.Draft(recDE, reqDE)
	if recDE.Code != http.StatusOK {
		t.Fatalf("German builtin draft returned %d: %s", recDE.Code, recDE.Body.String())
	}
	var draftDE vacationDraftResponse
	if err := json.Unmarshal(recDE.Body.Bytes(), &draftDE); err != nil || !draftDE.OK {
		t.Fatalf("failed to decode German draft: %v (%s)", err, recDE.Body.String())
	}
	if !strings.Contains(draftDE.Subject, "Abwesenheitsnotiz") || !strings.Contains(draftDE.Subject, "24.12.2026") {
		t.Errorf("unexpected German subject: %q", draftDE.Subject)
	}
	if !strings.Contains(draftDE.Body, "Mit freundlichen Grüßen") || !strings.Contains(draftDE.Body, "team@example.com") || !strings.Contains(draftDE.Body, "Alice Beispiel") {
		t.Errorf("unexpected German body:\n%s", draftDE.Body)
	}

	// English concise & friendly tones
	for _, tone := range []string{"friendly", "concise"} {
		enPayload, _ := json.Marshal(map[string]string{
			"language":   "en",
			"tone":       tone,
			"start_date": "2026-08-01",
			"end_date":   "2026-08-10",
			"name":       "Alice",
			"contact":    "help@example.com",
		})
		reqEN := httptest.NewRequest(http.MethodPost, "/api/vacation/draft", bytes.NewReader(enPayload)).WithContext(userCtx)
		recEN := httptest.NewRecorder()
		builtinHandler.Draft(recEN, reqEN)
		if recEN.Code != http.StatusOK {
			t.Fatalf("English %s draft failed with %d", tone, recEN.Code)
		}
	}

	// End date before start date -> 400
	badDates, _ := json.Marshal(map[string]string{
		"language":   "en",
		"start_date": "2026-12-31",
		"end_date":   "2026-12-20",
	})
	reqBadDates := httptest.NewRequest(http.MethodPost, "/api/vacation/draft", bytes.NewReader(badDates)).WithContext(userCtx)
	recBadDates := httptest.NewRecorder()
	builtinHandler.Draft(recBadDates, reqBadDates)
	if recBadDates.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for end_date < start_date, got %d", recBadDates.Code)
	}

	// 3. OpenAI-compatible HTTP completions provider (including fenced JSON & Bearer auth)
	shouldFailUpstream := false
	mockLLM := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/chat/completions" {
			http.NotFound(w, r)
			return
		}
		if r.Header.Get("Authorization") != "Bearer test-secret-token" {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		if shouldFailUpstream {
			http.Error(w, "upstream error", http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"choices":[{"message":{"content":"` + "```json\\n{\\\"subject\\\":\\\"AI Out of Office\\\",\\\"body\\\":\\\"Hello from mock LLM.\\\"}\\n```" + `"}}]}`))
	}))
	defer mockLLM.Close()

	aiCfg := &config.Config{}
	aiCfg.AI.Enabled = true
	aiCfg.AI.Provider = "openai"
	aiCfg.AI.BaseURL = mockLLM.URL + "/v1"
	aiCfg.AI.APIKey = "test-secret-token"
	aiCfg.AI.Model = "gpt-test"
	aiHandler := NewVacationAssistantHandler(aiCfg)

	reqAI := httptest.NewRequest(http.MethodPost, "/api/vacation/draft", strings.NewReader(`{"language":"en","tone":"formal"}`)).WithContext(userCtx)
	recAI := httptest.NewRecorder()
	aiHandler.Draft(recAI, reqAI)
	if recAI.Code != http.StatusOK {
		t.Fatalf("OpenAI mock draft returned %d: %s", recAI.Code, recAI.Body.String())
	}
	var draftAI vacationDraftResponse
	_ = json.Unmarshal(recAI.Body.Bytes(), &draftAI)
	if draftAI.Subject != "AI Out of Office" || draftAI.Body != "Hello from mock LLM." {
		t.Fatalf("unexpected OpenAI draft: %+v", draftAI)
	}

	shouldFailUpstream = true
	reqAIFail := httptest.NewRequest(http.MethodPost, "/api/vacation/draft", strings.NewReader(`{"language":"en"}`)).WithContext(userCtx)
	recAIFail := httptest.NewRecorder()
	aiHandler.Draft(recAIFail, reqAIFail)
	if recAIFail.Code != http.StatusBadGateway {
		t.Fatalf("expected 502 Bad Gateway on upstream LLM error, got %d", recAIFail.Code)
	}
}

func TestCELRBACHandlers_AuditorReadOnlyAndHelpdeskPasswordResetOnly(t *testing.T) {
	db, mock, err := sqlmock.New()
	if err != nil {
		t.Fatalf("sqlmock.New: %v", err)
	}
	defer db.Close()

	cfg := &config.Config{}
	cfg.Authz.RoleBindings = map[string][]string{
		"auditor":  {"auditor@ops.test"},
		"helpdesk": {"support@ops.test"},
	}
	cfg.Authz.Rules = []config.AuthzRuleConfig{
		{
			Name:       "auditor-read-only",
			Effect:     "allow",
			Expression: `'auditor' in subject.roles && action in ['domain.nav', 'domain.list', 'domain.list_all', 'tlspolicy.list', 'trash.view', 'log.view', 'log.view_all']`,
		},
		{
			Name:       "helpdesk-password-reset",
			Effect:     "allow",
			Expression: `'helpdesk' in user.roles && !resource.target_is_site_admin && action in ['mailbox.list', 'mailbox.list_all', 'mailbox.reset_password', 'mailbox.reset_2fa']`,
		},
	}

	az, err := authz.New(cfg)
	if err != nil {
		t.Fatalf("authz.New: %v", err)
	}

	st := store.New(db)
	renderer := newTestRenderer(t, cfg).WithAuthorizer(az)
	auditLogger := auditlog.NewWithStore(st)

	domHandler := NewDomainsHandler(cfg, st, renderer, auditLogger).WithAuthorizer(az)
	tlsHandler := NewTLSPolicyHandler(st, renderer, auditLogger).WithConfig(cfg).WithAuthorizer(az)
	trashHandler := NewTrashHandler(st, renderer, auditLogger).WithConfig(cfg).WithAuthorizer(az)
	mbHandler := NewMailboxesHandler(cfg, st, renderer, auditLogger).WithAuthorizer(az)

	// --- 1. Auditor: Read-only GET allowed, mutating POST forbidden ---
	auditorCtx := session.ContextWithSession(t.Context(), session.SessionData{
		UserID:   50,
		DomainID: 1,
		Email:    "auditor@ops.test",
	})

	now := time.Date(2026, 11, 10, 16, 0, 0, 0, time.UTC)

	mock.ExpectQuery("SELECT\\s+d\\.id,\\s+d\\.name").
		WillReturnRows(sqlmock.NewRows([]string{"id", "name", "is_active", "is_relay_domain", "mailbox_count", "alias_count", "domain_alias_count"}).
			AddRow(1, "ops.test", true, false, 3, 1, 0))

	reqDomGet := httptest.NewRequest(http.MethodGet, "/domains", nil).WithContext(auditorCtx)
	recDomGet := httptest.NewRecorder()
	domHandler.Domains(recDomGet, reqDomGet)
	if recDomGet.Code != http.StatusOK {
		t.Fatalf("expected auditor GET /domains 200 OK, got %d", recDomGet.Code)
	}
	if strings.Contains(recDomGet.Body.String(), `href="/domains/new"`) || strings.Contains(recDomGet.Body.String(), "/domains/delete/") {
		t.Fatal("expected Create/Delete domain controls to be hidden for read-only auditor")
	}

	reqDomPost := httptest.NewRequest(http.MethodPost, "/domains/new", strings.NewReader("name=hack.test")).WithContext(auditorCtx)
	reqDomPost.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	recDomPost := httptest.NewRecorder()
	domHandler.CreateDomain(recDomPost, reqDomPost)
	if recDomPost.Code != http.StatusForbidden {
		t.Fatalf("expected auditor POST /domains/new 403 Forbidden, got %d", recDomPost.Code)
	}

	mock.ExpectQuery("SELECT domain, policy, params, created_at, updated_at FROM tlspolicies").
		WillReturnRows(sqlmock.NewRows([]string{"domain", "policy", "params", "created_at", "updated_at"}).
			AddRow("example.com", "secure", "", now, now))
	reqTLSGet := httptest.NewRequest(http.MethodGet, "/tlspolicies", nil).WithContext(auditorCtx)
	recTLSGet := httptest.NewRecorder()
	tlsHandler.Policies(recTLSGet, reqTLSGet)
	if recTLSGet.Code != http.StatusOK {
		t.Fatalf("expected auditor GET /tlspolicies 200 OK, got %d", recTLSGet.Code)
	}
	if strings.Contains(recTLSGet.Body.String(), "/tlspolicies/delete/") || strings.Contains(recTLSGet.Body.String(), `href="/tlspolicies/new"`) {
		t.Fatal("expected Create/Delete TLS policy controls to be hidden for read-only auditor")
	}

	reqTrashPurge := httptest.NewRequest(http.MethodPost, "/trash/domains/purge/1", nil).WithContext(auditorCtx)
	reqTrashPurge.SetPathValue("id", "1")
	recTrashPurge := httptest.NewRecorder()
	trashHandler.PurgeDomain(recTrashPurge, reqTrashPurge)
	if recTrashPurge.Code != http.StatusForbidden {
		t.Fatalf("expected auditor POST /trash/domains/purge/1 403 Forbidden, got %d", recTrashPurge.Code)
	}

	// --- 2. Helpdesk: Can reset regular user password ONLY (cannot tamper quota/roles, cannot touch Site Admin) ---
	helpdeskCtx := session.ContextWithSession(t.Context(), session.SessionData{
		UserID:   60,
		DomainID: 1,
		Email:    "support@ops.test",
	})

	// GET /mailboxes/edit/42 renders PasswordResetOnly form
	mock.ExpectQuery(regexp.QuoteMeta("FROM mailboxes")).
		WithArgs(42).
		WillReturnRows(sampleMailboxRow(42, 2, "customer", false, false))
	mock.ExpectQuery(regexp.QuoteMeta("SELECT id, name, is_active, is_relay_domain, created_at, updated_at FROM domains WHERE id = ? AND deleted_at IS NULL")).
		WithArgs(2).
		WillReturnRows(sqlmock.NewRows([]string{"id", "name", "is_active", "is_relay_domain", "created_at", "updated_at"}).
			AddRow(2, "cust.test", true, false, now, now))
	// handleMailboxFormGet falls back to GetDomainByID(2) because helpdesk is neither SiteAdmin nor DomainAdmin
	mock.ExpectQuery(regexp.QuoteMeta("SELECT id, name, is_active, is_relay_domain, created_at, updated_at FROM domains WHERE id = ? AND deleted_at IS NULL")).
		WithArgs(2).
		WillReturnRows(sqlmock.NewRows([]string{"id", "name", "is_active", "is_relay_domain", "created_at", "updated_at"}).
			AddRow(2, "cust.test", true, false, now, now))

	reqHelpGet := httptest.NewRequest(http.MethodGet, "/mailboxes/edit/42", nil).WithContext(helpdeskCtx)
	reqHelpGet.SetPathValue("id", "42")
	recHelpGet := httptest.NewRecorder()
	mbHandler.EditMailbox(recHelpGet, reqHelpGet)
	if recHelpGet.Code != http.StatusOK {
		t.Fatalf("expected helpdesk GET /mailboxes/edit/42 200 OK, got %d", recHelpGet.Code)
	}
	if !strings.Contains(recHelpGet.Body.String(), "Reset Password: customer@cust.test") {
		t.Fatalf("expected PasswordResetOnly heading in helpdesk view, got:\n%s", recHelpGet.Body.String())
	}
	if strings.Contains(recHelpGet.Body.String(), `name="is_site_admin"`) || strings.Contains(recHelpGet.Body.String(), `name="vacation_body"`) {
		t.Fatal("expected admin role checkboxes and vacation fields to be omitted in PasswordResetOnly mode")
	}

	// POST /mailboxes/edit/42 updates password ONLY (ignoring tampered quota/is_site_admin fields!)
	mock.ExpectQuery(regexp.QuoteMeta("FROM mailboxes")).
		WithArgs(42).
		WillReturnRows(sampleMailboxRow(42, 2, "customer", false, false))
	mock.ExpectQuery(regexp.QuoteMeta("SELECT id, name, is_active, is_relay_domain, created_at, updated_at FROM domains WHERE id = ? AND deleted_at IS NULL")).
		WithArgs(2).
		WillReturnRows(sqlmock.NewRows([]string{"id", "name", "is_active", "is_relay_domain", "created_at", "updated_at"}).
			AddRow(2, "cust.test", true, false, now, now))
	// UpdateMailboxSelfService MUST preserve original name ("Test User") and vacation fields,
	// never touch quota/admin columns, and update password + pw_ts!
	mock.ExpectExec("UPDATE mailboxes\\s+SET\\s+name = \\?").
		WithArgs(
			"Test User", false, "", "", sql.NullTime{}, sql.NullTime{}, sqlmock.AnyArg(), 42,
		).
		WillReturnResult(sqlmock.NewResult(0, 1))
	mock.ExpectQuery(regexp.QuoteMeta("FROM mailboxes")).
		WithArgs(42).
		WillReturnRows(sampleMailboxRow(42, 2, "customer", false, false))
	mock.ExpectExec("INSERT INTO log").
		WillReturnResult(sqlmock.NewResult(1, 1))

	pwForm := url.Values{
		"password":         {"NewStrongPass!2026"},
		"password_confirm": {"NewStrongPass!2026"},
		"name":             {"Tampered Name"},
		"quota":            {"99999"},
		"is_site_admin":    {"on"},
	}
	reqHelpPost := httptest.NewRequest(http.MethodPost, "/mailboxes/edit/42", strings.NewReader(pwForm.Encode())).WithContext(helpdeskCtx)
	reqHelpPost.SetPathValue("id", "42")
	reqHelpPost.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	recHelpPost := httptest.NewRecorder()
	mbHandler.EditMailbox(recHelpPost, reqHelpPost)
	if recHelpPost.Code != http.StatusSeeOther {
		t.Fatalf("expected helpdesk password reset POST 303 SeeOther, got %d: %s", recHelpPost.Code, recHelpPost.Body.String())
	}

	// Helpdesk attempting to reset a Site Admin's password (#1) -> 403 Forbidden!
	mock.ExpectQuery(regexp.QuoteMeta("FROM mailboxes")).
		WithArgs(1).
		WillReturnRows(sampleMailboxRow(1, 1, "root", true, false))
	mock.ExpectQuery(regexp.QuoteMeta("SELECT id, name, is_active, is_relay_domain, created_at, updated_at FROM domains WHERE id = ? AND deleted_at IS NULL")).
		WithArgs(1).
		WillReturnRows(sqlmock.NewRows([]string{"id", "name", "is_active", "is_relay_domain", "created_at", "updated_at"}).
			AddRow(1, "ops.test", true, false, now, now))

	reqHelpRoot := httptest.NewRequest(http.MethodPost, "/mailboxes/edit/1", strings.NewReader(pwForm.Encode())).WithContext(helpdeskCtx)
	reqHelpRoot.SetPathValue("id", "1")
	reqHelpRoot.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	recHelpRoot := httptest.NewRecorder()
	mbHandler.EditMailbox(recHelpRoot, reqHelpRoot)
	if recHelpRoot.Code != http.StatusForbidden {
		t.Fatalf("expected 403 Forbidden when helpdesk targets Site Admin, got %d", recHelpRoot.Code)
	}

	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatalf("unmet sqlmock expectations: %v", err)
	}
}
