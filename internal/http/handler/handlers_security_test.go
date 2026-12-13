package handler

import (
	"database/sql"
	"database/sql/driver"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/DATA-DOG/go-sqlmock"
	"github.com/dominikschulz/vboxadm-go/internal/auditlog"
	"github.com/dominikschulz/vboxadm-go/internal/config"
	"github.com/dominikschulz/vboxadm-go/internal/session"
	"github.com/dominikschulz/vboxadm-go/internal/store"
)

// mailboxColumns matches store.mailboxSafeColumns (deliberately omitting password).
var mailboxColumns = []string{
	"id", "domain_id", "local_part", "name",
	"is_active", "quota", "max_msg_size", "is_domain_admin", "is_site_admin",
	"pw_ts", "pw_lock", "vacation_is_on", "vacation_subject", "vacation_body",
	"vacation_start_date", "vacation_end_date", "created_at", "updated_at",
}

func sampleMailboxRow(id, domainID int, localPart string, isSiteAdmin, isDomainAdmin bool) *sqlmock.Rows {
	now := time.Date(2026, 11, 10, 12, 0, 0, 0, time.UTC)
	return sqlmock.NewRows(mailboxColumns).AddRow(
		id, domainID, localPart, "Test User",
		true, int64(50*1024*1024), int64(25*1024*1024), isDomainAdmin, isSiteAdmin,
		now, false, false, "", "",
		nil, nil, now, now,
	)
}

func TestMailboxesHandler_DomainAdminIDORAndSiteAdminProtection(t *testing.T) {
	db, mock, err := sqlmock.New()
	if err != nil {
		t.Fatalf("sqlmock.New: %v", err)
	}
	defer db.Close()

	cfg := &config.Config{}
	st := store.New(db)
	h := NewMailboxesHandler(cfg, st, newTestRenderer(t, cfg), auditlog.NewWithStore(st))

	domAdminCtx := session.ContextWithSession(t.Context(), session.SessionData{
		UserID:        20,
		DomainID:      2,
		Email:         "domadmin@domain2.test",
		IsDomainAdmin: true,
	})

	// 1. Cross-domain IDOR attempt: victim mailbox #5 belongs to domain 1, attacker submits domain_id=2
	mock.ExpectQuery(regexp.QuoteMeta("FROM mailboxes")).
		WithArgs(5).
		WillReturnRows(sampleMailboxRow(5, 1, "victim", false, false))

	form := url.Values{
		"domain_id":  {"2"},
		"local_part": {"victim"},
		"name":       {"Owned"},
		"quota":      {"50"},
		"is_active":  {"on"},
	}
	req := httptest.NewRequest(http.MethodPost, "/mailboxes/edit/5", strings.NewReader(form.Encode())).WithContext(domAdminCtx)
	req.SetPathValue("id", "5")
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec := httptest.NewRecorder()
	h.EditMailbox(rec, req)

	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 Forbidden for cross-domain mailbox IDOR, got %d", rec.Code)
	}

	// 2. Vertical escalation attempt: Site Admin mailbox #6 in Domain Admin's OWN domain 2
	mock.ExpectQuery(regexp.QuoteMeta("FROM mailboxes")).
		WithArgs(6).
		WillReturnRows(sampleMailboxRow(6, 2, "boss", true, false))

	req2 := httptest.NewRequest(http.MethodPost, "/mailboxes/edit/6", strings.NewReader(form.Encode())).WithContext(domAdminCtx)
	req2.SetPathValue("id", "6")
	req2.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec2 := httptest.NewRecorder()
	h.EditMailbox(rec2, req2)

	if rec2.Code != http.StatusForbidden {
		t.Fatalf("expected 403 Forbidden when Domain Admin tries to edit Site Admin, got %d", rec2.Code)
	}

	// 3. Domain Admin cannot delete Site Admin in their own domain
	mock.ExpectQuery(regexp.QuoteMeta("FROM mailboxes")).
		WithArgs(6).
		WillReturnRows(sampleMailboxRow(6, 2, "boss", true, false))

	reqDel := httptest.NewRequest(http.MethodPost, "/mailboxes/delete/6", nil).WithContext(domAdminCtx)
	reqDel.SetPathValue("id", "6")
	recDel := httptest.NewRecorder()
	h.DeleteMailbox(recDel, reqDel)

	if recDel.Code != http.StatusForbidden {
		t.Fatalf("expected 403 Forbidden when Domain Admin tries to delete Site Admin, got %d", recDel.Code)
	}

	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatalf("unmet DB expectations: %v", err)
	}
}

func TestMailboxesHandler_DomainAdminFormRendersQuotaAndActive(t *testing.T) {
	db, mock, err := sqlmock.New()
	if err != nil {
		t.Fatalf("sqlmock.New: %v", err)
	}
	defer db.Close()

	cfg := &config.Config{}
	st := store.New(db)
	h := NewMailboxesHandler(cfg, st, newTestRenderer(t, cfg), auditlog.NewWithStore(st))

	domAdminCtx := session.ContextWithSession(t.Context(), session.SessionData{
		UserID:        20,
		DomainID:      2,
		Email:         "domadmin@domain2.test",
		IsDomainAdmin: true,
	})

	now := time.Date(2026, 11, 10, 12, 0, 0, 0, time.UTC)
	mock.ExpectQuery(regexp.QuoteMeta("SELECT")).
		WithArgs(25, 2).
		WillReturnRows(sqlmock.NewRows(mailboxColumns).AddRow(
			25, 2, "alice", "Alice",
			true, int64(100*1024*1024), int64(25*1024*1024), false, false,
			now, false, false, "", "",
			nil, nil, now, now,
		))

	mock.ExpectQuery(regexp.QuoteMeta("SELECT")).
		WithArgs(2).
		WillReturnRows(sqlmock.NewRows([]string{"id", "name"}).AddRow(2, "domain2.test"))

	req := httptest.NewRequest(http.MethodGet, "/mailboxes/edit/25", nil).WithContext(domAdminCtx)
	req.SetPathValue("id", "25")
	rec := httptest.NewRecorder()
	h.EditMailbox(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 OK, got %d", rec.Code)
	}
	body := rec.Body.String()
	if !strings.Contains(body, `name="quota"`) || !strings.Contains(body, `value="100"`) {
		t.Fatalf("expected Domain Admin form to render quota=100 input, got:\n%s", body)
	}
	if !strings.Contains(body, `name="is_active"`) {
		t.Fatalf("expected Domain Admin form to render is_active checkbox")
	}
}

type noSecretStringMatcher struct{}

func (noSecretStringMatcher) Match(v driver.Value) bool {
	s, ok := v.(string)
	if !ok {
		return false
	}
	return !strings.Contains(s, "ARGON2ID") && !strings.Contains(s, "hashhash")
}

func TestMailboxesHandler_RegularUserSelfServiceVacationDatesAndAuditRedaction(t *testing.T) {
	db, mock, err := sqlmock.New()
	if err != nil {
		t.Fatalf("sqlmock.New: %v", err)
	}
	defer db.Close()

	cfg := &config.Config{}
	cfg.Auth.EnableRegularUsers = true
	st := store.New(db)
	h := NewMailboxesHandler(cfg, st, newTestRenderer(t, cfg), auditlog.NewWithStore(st))

	regUserCtx := session.ContextWithSession(t.Context(), session.SessionData{
		UserID:   33,
		DomainID: 4,
		Email:    "bob@domain4.test",
		StepUpAt: time.Now(),
	})

	now := time.Date(2026, 11, 10, 12, 0, 0, 0, time.UTC)
	startDate := time.Date(2026, 12, 24, 0, 0, 0, 0, time.UTC)

	// 1. GET /mailboxes/edit/33 succeeds for regular user, formats date YYYY-MM-DD, and disables local_part/domain_id
	mock.ExpectQuery(regexp.QuoteMeta("SELECT")).
		WithArgs(33, 33).
		WillReturnRows(sqlmock.NewRows(mailboxColumns).AddRow(
			33, 4, "bob", "Bob",
			true, int64(50*1024*1024), int64(25*1024*1024), false, false,
			now, false, true, "OOO", "Away",
			startDate, nil, now, now,
		))

	mock.ExpectQuery(regexp.QuoteMeta("SELECT id, name, is_active, is_relay_domain, created_at, updated_at FROM domains WHERE id = ? AND deleted_at IS NULL")).
		WithArgs(4).
		WillReturnRows(sqlmock.NewRows([]string{"id", "name", "is_active", "is_relay_domain", "created_at", "updated_at"}).
			AddRow(4, "domain4.test", true, false, now, now))

	reqGet := httptest.NewRequest(http.MethodGet, "/mailboxes/edit/33", nil).WithContext(regUserCtx)
	reqGet.SetPathValue("id", "33")
	recGet := httptest.NewRecorder()
	h.EditMailbox(recGet, reqGet)

	if recGet.Code != http.StatusOK {
		t.Fatalf("expected 200 OK for regular user self-edit GET, got %d", recGet.Code)
	}
	html := recGet.Body.String()
	if !strings.Contains(html, `value="2026-12-24"`) {
		t.Fatalf("expected formatted vacation_start_date 2026-12-24, got:\n%s", html)
	}
	if !strings.Contains(html, `name="vacation_end_date" value=""`) {
		t.Fatalf("expected empty vacation_end_date for NULL sql.NullTime, got:\n%s", html)
	}
	if strings.Contains(html, `name="local_part"`) || strings.Contains(html, `name="domain_id"`) {
		t.Fatalf("expected local_part and domain_id to be disabled without submit names for regular user")
	}

	// 2. POST /mailboxes/edit/33 with empty vacation dates stores NULL (sql.NullTime{Valid:false}),
	// ignores spoofed local_part/domain_id, updates password, and redacts password hash from audit log!
	mock.ExpectQuery(regexp.QuoteMeta("FROM mailboxes")).
		WithArgs(33).
		WillReturnRows(sampleMailboxRow(33, 4, "bob", false, false))

	mock.ExpectExec(regexp.QuoteMeta("UPDATE")).
		WithArgs(
			"Bob Updated",
			true,
			"On Holiday",
			"Back soon",
			sql.NullTime{Valid: false},
			sql.NullTime{Valid: false},
			sqlmock.AnyArg(), // hashed password
			33,
		).
		WillReturnResult(sqlmock.NewResult(0, 1))

	mock.ExpectQuery(regexp.QuoteMeta("FROM mailboxes")).
		WithArgs(33).
		WillReturnRows(sampleMailboxRow(33, 4, "bob", false, false))

	mock.ExpectExec(regexp.QuoteMeta("INSERT INTO log")).
		WithArgs(33, "update_mailbox", "mailbox", 33, noSecretStringMatcher{}, noSecretStringMatcher{}).
		WillReturnResult(sqlmock.NewResult(1, 1))

	postForm := url.Values{
		"local_part":          {"spoofed-admin"},
		"domain_id":           {"999"},
		"name":                {"Bob Updated"},
		"password":            {"NewStrongPass!123"},
		"vacation_is_on":      {"on"},
		"vacation_subject":    {"On Holiday"},
		"vacation_body":       {"Back soon"},
		"vacation_start_date": {""},
		"vacation_end_date":   {""},
	}
	reqPost := httptest.NewRequest(http.MethodPost, "/mailboxes/edit/33", strings.NewReader(postForm.Encode())).WithContext(regUserCtx)
	reqPost.SetPathValue("id", "33")
	reqPost.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	recPost := httptest.NewRecorder()
	h.EditMailbox(recPost, reqPost)

	if recPost.Code != http.StatusSeeOther {
		t.Fatalf("expected 303 SeeOther on self-update POST, got %d", recPost.Code)
	}

	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatalf("unmet DB expectations: %v", err)
	}
}

func TestAliasesHandler_IDORBlockedCreateLogsAliasAndDeleteSucceeds(t *testing.T) {
	db, mock, err := sqlmock.New()
	if err != nil {
		t.Fatalf("sqlmock.New: %v", err)
	}
	defer db.Close()

	cfg := &config.Config{}
	st := store.New(db)
	h := NewAliasesHandler(cfg, st, newTestRenderer(t, cfg), auditlog.NewWithStore(st))

	domAdminCtx := session.ContextWithSession(t.Context(), session.SessionData{
		UserID:        20,
		DomainID:      2,
		Email:         "domadmin@domain2.test",
		IsDomainAdmin: true,
	})
	now := time.Now()

	// 1. Cross-domain IDOR attempt on EditAlias POST (alias #9 belongs to domain 1)
	mock.ExpectQuery(regexp.QuoteMeta("SELECT id, domain_id, local_part, goto, is_active, created_at, updated_at FROM aliases WHERE id = ?")).
		WithArgs(9).
		WillReturnRows(sqlmock.NewRows([]string{"id", "domain_id", "local_part", "goto", "is_active", "created_at", "updated_at"}).
			AddRow(9, 1, "info", "ceo@domain1.test", true, now, now))

	editForm := url.Values{
		"domain_id":  {"2"},
		"local_part": {"info"},
		"goto":       {"attacker@evil.test"},
		"is_active":  {"on"},
	}
	reqIDOR := httptest.NewRequest(http.MethodPost, "/aliases/edit/9", strings.NewReader(editForm.Encode())).WithContext(domAdminCtx)
	reqIDOR.SetPathValue("id", "9")
	reqIDOR.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	recIDOR := httptest.NewRecorder()
	h.EditAlias(recIDOR, reqIDOR)
	if recIDOR.Code != http.StatusForbidden {
		t.Fatalf("expected 403 Forbidden for cross-domain alias IDOR, got %d", recIDOR.Code)
	}

	// 2. CreateAlias logs target_type = "alias" (not "domain")
	mock.ExpectExec(regexp.QuoteMeta("INSERT INTO aliases")).
		WithArgs(2, "sales", "team@domain2.test", true).
		WillReturnResult(sqlmock.NewResult(15, 1))
	mock.ExpectQuery(regexp.QuoteMeta("SELECT id, domain_id, local_part, goto, is_active, created_at, updated_at FROM aliases WHERE id = ?")).
		WithArgs(15).
		WillReturnRows(sqlmock.NewRows([]string{"id", "domain_id", "local_part", "goto", "is_active", "created_at", "updated_at"}).
			AddRow(15, 2, "sales", "team@domain2.test", true, now, now))
	mock.ExpectExec(regexp.QuoteMeta("INSERT INTO log")).
		WithArgs(20, "create_alias", "alias", 15, "", sqlmock.AnyArg()).
		WillReturnResult(sqlmock.NewResult(1, 1))

	createForm := url.Values{
		"domain_id":  {"2"},
		"local_part": {"sales"},
		"goto":       {"team@domain2.test"},
		"is_active":  {"on"},
	}
	reqCreate := httptest.NewRequest(http.MethodPost, "/aliases/new", strings.NewReader(createForm.Encode())).WithContext(domAdminCtx)
	reqCreate.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	recCreate := httptest.NewRecorder()
	h.CreateAlias(recCreate, reqCreate)
	if recCreate.Code != http.StatusSeeOther {
		t.Fatalf("expected 303 SeeOther on CreateAlias, got %d", recCreate.Code)
	}

	// 3. DeleteAlias selects all 7 columns, deletes alias, and logs delete_alias
	mock.ExpectQuery(regexp.QuoteMeta("SELECT id, domain_id, local_part, goto, is_active, created_at, updated_at FROM aliases WHERE id = ?")).
		WithArgs(15).
		WillReturnRows(sqlmock.NewRows([]string{"id", "domain_id", "local_part", "goto", "is_active", "created_at", "updated_at"}).
			AddRow(15, 2, "sales", "team@domain2.test", true, now, now))
	mock.ExpectExec(regexp.QuoteMeta("DELETE FROM aliases WHERE id = ?")).
		WithArgs(15).
		WillReturnResult(sqlmock.NewResult(0, 1))
	mock.ExpectExec(regexp.QuoteMeta("INSERT INTO log")).
		WithArgs(20, "delete_alias", "alias", 15, sqlmock.AnyArg(), "").
		WillReturnResult(sqlmock.NewResult(1, 1))

	reqDel := httptest.NewRequest(http.MethodPost, "/aliases/delete/15", nil).WithContext(domAdminCtx)
	reqDel.SetPathValue("id", "15")
	recDel := httptest.NewRecorder()
	h.DeleteAlias(recDel, reqDel)
	if recDel.Code != http.StatusSeeOther {
		t.Fatalf("expected 303 SeeOther on DeleteAlias, got %d", recDel.Code)
	}

	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatalf("unmet DB expectations: %v", err)
	}
}

func TestDomainAliasesAndLogHandlers_PermissionsAndLeftJoin(t *testing.T) {
	db, mock, err := sqlmock.New()
	if err != nil {
		t.Fatalf("sqlmock.New: %v", err)
	}
	defer db.Close()

	cfg := &config.Config{}
	cfg.Auth.EnableRegularUsers = true
	renderer := newTestRenderer(t, cfg)
	st := store.New(db)
	logger := auditlog.NewWithStore(st)
	daHandler := NewDomainAliasesHandler(cfg, st, renderer, logger)
	domainsHandler := NewDomainsHandler(cfg, st, renderer, logger)
	logHandler := NewLogHandler(cfg, st, renderer)

	regUserCtx := session.ContextWithSession(t.Context(), session.SessionData{
		UserID:   33,
		DomainID: 4,
		Email:    "bob@domain4.test",
		StepUpAt: time.Now(),
	})

	// Regular user cannot edit their domain even though user.DomainID == 4
	reqDomEdit := httptest.NewRequest(http.MethodPost, "/domains/edit/4", nil).WithContext(regUserCtx)
	reqDomEdit.SetPathValue("id", "4")
	recDomEdit := httptest.NewRecorder()
	domainsHandler.EditDomain(recDomEdit, reqDomEdit)
	if recDomEdit.Code != http.StatusForbidden {
		t.Fatalf("expected 403 Forbidden for regular user editing domain, got %d", recDomEdit.Code)
	}

	// Regular user cannot delete domain alias even if in same domain
	reqDaDel := httptest.NewRequest(http.MethodPost, "/domain-aliases/delete/1", nil).WithContext(regUserCtx)
	reqDaDel.SetPathValue("id", "1")
	recDaDel := httptest.NewRecorder()
	daHandler.Delete(recDaDel, reqDaDel)
	if recDaDel.Code != http.StatusForbidden {
		t.Fatalf("expected 403 Forbidden for regular user deleting domain alias, got %d", recDaDel.Code)
	}

	// Domain Admin CAN create domain alias for own domain (2), blocked for other domain (1)
	domAdminCtx := session.ContextWithSession(t.Context(), session.SessionData{
		UserID:        20,
		DomainID:      2,
		Email:         "domadmin@domain2.test",
		IsDomainAdmin: true,
	})
	badForm := url.Values{"name": {"alias.test"}, "domain_id": {"1"}, "is_active": {"on"}}
	reqDaBad := httptest.NewRequest(http.MethodPost, "/domain-aliases/new", strings.NewReader(badForm.Encode())).WithContext(domAdminCtx)
	reqDaBad.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	recDaBad := httptest.NewRecorder()
	daHandler.Create(recDaBad, reqDaBad)
	if recDaBad.Code != http.StatusForbidden {
		t.Fatalf("expected 403 Forbidden when Domain Admin creates alias for another domain, got %d", recDaBad.Code)
	}

	// Site Admin viewing /changelog sees rows with LEFT JOIN ("system" actor when actor mailbox was deleted)
	siteAdminCtx := session.ContextWithSession(t.Context(), session.SessionData{
		UserID:      1,
		DomainID:    1,
		Email:       "root@example.com",
		IsSiteAdmin: true,
	})
	mock.ExpectQuery("SELECT COUNT\\(\\*\\)\\s+FROM\\s+log l\\s+LEFT JOIN\\s+mailboxes actor").
		WillReturnRows(sqlmock.NewRows([]string{"count"}).AddRow(1))
	mock.ExpectQuery("LEFT JOIN\\s+mailboxes actor").
		WithArgs(25, 0).
		WillReturnRows(sqlmock.NewRows([]string{
			"id", "actor_email", "action", "target_type", "target_id", "state_before", "state_after", "created_at",
		}).AddRow(101, "system", "recover-password", "mailbox", 0, nil, "user@example.com", "2026-11-10 12:00:00"))
	mock.ExpectQuery("SELECT\\s+id\\s*,\\s*name\\s+FROM\\s+domains").
		WillReturnRows(sqlmock.NewRows([]string{"id", "name"}).AddRow(1, "example.com"))

	reqLog := httptest.NewRequest(http.MethodGet, "/changelog", nil).WithContext(siteAdminCtx)
	recLog := httptest.NewRecorder()
	logHandler.ViewLog(recLog, reqLog)
	if recLog.Code != http.StatusOK || !strings.Contains(recLog.Body.String(), "recover-password") {
		t.Fatalf("expected 200 OK containing orphan-actor log entry, got %d", recLog.Code)
	}

	// DomainsHandler.Domains excludes soft-deleted mailboxes (m.deleted_at IS NULL) from MailboxCount
	mock.ExpectQuery("LEFT JOIN\\s+mailboxes m ON d\\.id = m\\.domain_id AND m\\.deleted_at IS NULL").
		WillReturnRows(sqlmock.NewRows([]string{
			"id", "name", "is_active", "is_relay_domain", "mailbox_count", "alias_count", "domain_alias_count",
		}).AddRow(1, "example.com", true, false, 3, 1, 0))

	reqDoms := httptest.NewRequest(http.MethodGet, "/domains", nil).WithContext(siteAdminCtx)
	recDoms := httptest.NewRecorder()
	domainsHandler.Domains(recDoms, reqDoms)
	if recDoms.Code != http.StatusOK || !strings.Contains(recDoms.Body.String(), "example.com") {
		t.Fatalf("expected 200 OK listing active domains with non-deleted mailbox counts, got %d", recDoms.Code)
	}

	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatalf("unmet DB expectations: %v", err)
	}
}
