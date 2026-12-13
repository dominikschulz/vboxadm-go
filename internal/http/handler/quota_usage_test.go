package handler

import (
	"net/http"
	"net/http/httptest"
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

func TestMailboxesHandler_QuotaUsageListAndFormRendering(t *testing.T) {
	db, mock, err := sqlmock.New()
	if err != nil {
		t.Fatalf("sqlmock.New: %v", err)
	}
	defer db.Close()

	cfg := &config.Config{}
	st := store.New(db)
	h := NewMailboxesHandler(cfg, st, newTestRenderer(t, cfg), auditlog.NewWithStore(st))

	siteAdminCtx := session.ContextWithSession(t.Context(), session.SessionData{
		UserID:      1,
		DomainID:    1,
		Email:       "admin@example.com",
		IsSiteAdmin: true,
	})

	updated := time.Date(2026, 12, 12, 16, 15, 0, 0, time.UTC)

	// 1. Mailboxes list renders normal, warning, over-quota, unlimited-with-usage, and unmeasured rows without inline style=.
	mock.ExpectQuery("SELECT COUNT\\(\\*\\)\\s+FROM mailboxes m").
		WillReturnRows(sqlmock.NewRows([]string{"count"}).AddRow(5))
	mock.ExpectQuery("SELECT\\s+m\\.id,\\s+m\\.domain_id").
		WithArgs(25, 0).
		WillReturnRows(sqlmock.NewRows([]string{
			"id", "domain_id", "local_part", "domain_name", "name",
			"quota", "is_active", "is_site_admin", "is_domain_admin",
			"vacation_is_on", "vacation_start_date", "vacation_end_date", "has_2fa",
			"bytes", "messages", "updated_at",
		}).
			AddRow(1, 1, "okuser", "example.com", "OK User", int64(100*1024*1024), true, false, false, false, nil, nil, false, int64(25*1024*1024), int64(120), updated).
			AddRow(2, 1, "warnuser", "example.com", "Warn User", int64(100*1024*1024), true, false, false, false, nil, nil, false, int64(85*1024*1024), int64(400), updated).
			AddRow(3, 1, "fulluser", "example.com", "Full User", int64(100*1024*1024), true, false, false, false, nil, nil, false, int64(105*1024*1024), int64(999), updated).
			AddRow(4, 1, "unlimuser", "example.com", "Unlimited User", int64(0), true, false, false, false, nil, nil, false, int64(50*1024*1024), int64(300), updated).
			AddRow(5, 1, "newuser", "example.com", "New User", int64(250*1024*1024), true, false, false, false, nil, nil, false, nil, nil, nil))
	mock.ExpectQuery("SELECT\\s+id\\s*,\\s*name\\s+FROM\\s+domains").
		WillReturnRows(sqlmock.NewRows([]string{"id", "name"}).AddRow(1, "example.com"))

	reqList := httptest.NewRequest(http.MethodGet, "/mailboxes", nil).WithContext(siteAdminCtx)
	recList := httptest.NewRecorder()
	h.Mailboxes(recList, reqList)

	if recList.Code != http.StatusOK {
		t.Fatalf("expected 200 OK, got %d", recList.Code)
	}
	listHTML := recList.Body.String()
	for _, want := range []string{
		"25 MB / 100 MB (25%)",
		`class="quota-bar quota-ok" value="25" max="100"`,
		"85 MB / 100 MB (85%)",
		`class="quota-bar quota-warn" value="85" max="100"`,
		"105 MB / 100 MB (105%)",
		`class="quota-bar quota-danger" value="100" max="100"`,
		"50 MB",
		"250 MB",
		"120 messages",
		"2026-12-12 16:15 UTC",
	} {
		if !strings.Contains(listHTML, want) {
			t.Errorf("expected mailboxes list HTML to contain %q, got:\n%s", want, listHTML)
		}
	}
	if strings.Contains(strings.ToLower(listHTML), "style=") {
		t.Fatalf("CSP violation: mailboxes list HTML must not contain inline style= attributes")
	}

	// 2. Mailbox edit form renders Storage Usage summary for regular users (self-service) as well as admins.
	regularUserCtx := session.ContextWithSession(t.Context(), session.SessionData{
		UserID:   42,
		DomainID: 1,
		Email:    "alice@example.com",
	})
	cfg.Auth.EnableRegularUsers = true
	now := time.Date(2026, 12, 12, 12, 0, 0, 0, time.UTC)
	mock.ExpectQuery(regexp.QuoteMeta("SELECT")).
		WithArgs(42, 42).
		WillReturnRows(sqlmock.NewRows(mailboxColumns).AddRow(
			42, 1, "alice", "Alice",
			true, int64(200*1024*1024), int64(25*1024*1024), false, false,
			now, false, false, "", "",
			nil, nil, now, now,
		))
	mock.ExpectQuery(regexp.QuoteMeta("SELECT")).
		WithArgs(1).
		WillReturnRows(sqlmock.NewRows([]string{"id", "name", "is_active", "is_relay_domain", "created_at", "updated_at"}).
			AddRow(1, "example.com", true, false, now, now))
	mock.ExpectQuery(regexp.QuoteMeta("SELECT username, bytes, messages, updated_at FROM mailbox_quota_usage WHERE username = ?")).
		WithArgs("alice@example.com").
		WillReturnRows(sqlmock.NewRows([]string{"username", "bytes", "messages", "updated_at"}).
			AddRow("alice@example.com", int64(160*1024*1024), int64(512), updated))

	reqForm := httptest.NewRequest(http.MethodGet, "/mailboxes/edit/42", nil).WithContext(regularUserCtx)
	reqForm.SetPathValue("id", "42")
	recForm := httptest.NewRecorder()
	h.EditMailbox(recForm, reqForm)

	if recForm.Code != http.StatusOK {
		t.Fatalf("expected 200 OK on edit form, got %d", recForm.Code)
	}
	formHTML := recForm.Body.String()
	for _, want := range []string{
		"Storage Usage",
		"160 MB / 200 MB (80%)",
		"512 messages",
		`class="quota-bar quota-bar-lg quota-warn" value="80" max="100"`,
		"2026-12-12 16:15 UTC",
	} {
		if !strings.Contains(formHTML, want) {
			t.Errorf("expected mailbox form HTML to contain %q, got:\n%s", want, formHTML)
		}
	}
	if strings.Contains(strings.ToLower(formHTML), "style=") {
		t.Fatalf("CSP violation: mailbox form HTML must not contain inline style= attributes")
	}
}
