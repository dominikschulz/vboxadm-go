package handler

import (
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

func TestTrashHandler_RBACListRestoreAndPurgeFlows(t *testing.T) {
	db, mock, err := sqlmock.New()
	if err != nil {
		t.Fatalf("sqlmock.New: %v", err)
	}
	defer db.Close()

	cfg := &config.Config{}
	st := store.New(db)
	th := NewTrashHandler(st, newTestRenderer(t, cfg), auditlog.NewWithStore(st))

	domAdminCtx := session.ContextWithSession(t.Context(), session.SessionData{
		UserID:        20,
		DomainID:      2,
		Email:         "domadmin@domain2.test",
		IsDomainAdmin: true,
	})
	siteAdminCtx := session.ContextWithSession(t.Context(), session.SessionData{
		UserID:      1,
		DomainID:    1,
		Email:       "root@example.com",
		IsSiteAdmin: true,
	})

	// 1. Unauthenticated -> 401; Domain Admin -> 403; GET on restore -> 405
	recUnauth := httptest.NewRecorder()
	th.Trash(recUnauth, httptest.NewRequest(http.MethodGet, "/trash", nil))
	if recUnauth.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 for unauthenticated /trash, got %d", recUnauth.Code)
	}

	recDomAdmin := httptest.NewRecorder()
	th.Trash(recDomAdmin, httptest.NewRequest(http.MethodGet, "/trash", nil).WithContext(domAdminCtx))
	if recDomAdmin.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for Domain Admin /trash, got %d", recDomAdmin.Code)
	}

	recMethod := httptest.NewRecorder()
	reqMethod := httptest.NewRequest(http.MethodGet, "/trash/domains/restore/5", nil).WithContext(siteAdminCtx)
	reqMethod.SetPathValue("id", "5")
	th.RestoreDomain(recMethod, reqMethod)
	if recMethod.Code != http.StatusMethodNotAllowed {
		t.Fatalf("expected 405 for GET /trash/domains/restore/5, got %d", recMethod.Code)
	}

	// 2. Site Admin GET /trash renders soft-deleted domains & mailboxes without inline scripts
	now := time.Date(2026, 11, 10, 14, 0, 0, 0, time.UTC)
	mock.ExpectQuery("SELECT\\s+d\\.id,\\s+d\\.name,\\s+d\\.is_relay_domain").
		WillReturnRows(sqlmock.NewRows([]string{"id", "name", "is_relay_domain", "mailbox_count", "deleted_at"}).
			AddRow(9, "retired.example.com", false, 1, now))
	mock.ExpectQuery("SELECT\\s+m\\.id,\\s+m\\.domain_id,\\s+m\\.local_part").
		WillReturnRows(sqlmock.NewRows([]string{"id", "domain_id", "local_part", "name", "domain_deleted", "display_name", "deleted_at"}).
			AddRow(55, 9, "former", "retired.example.com", true, "Former Employee", now).
			AddRow(56, 1, "temp", "example.com", false, "Temp User", now))

	recTrash := httptest.NewRecorder()
	th.Trash(recTrash, httptest.NewRequest(http.MethodGet, "/trash", nil).WithContext(siteAdminCtx))
	if recTrash.Code != http.StatusOK {
		t.Fatalf("expected 200 OK for Site Admin /trash, got %d", recTrash.Code)
	}
	trashHTML := recTrash.Body.String()
	for _, want := range []string{
		"retired.example.com",
		"former@retired.example.com",
		"Domain Soft-Deleted",
		"/trash/domains/restore/9",
		"/trash/domains/purge/9",
		"/trash/mailboxes/restore/56",
		"/trash/mailboxes/purge/55",
	} {
		if !strings.Contains(trashHTML, want) {
			t.Errorf("expected trash HTML to contain %q", want)
		}
	}
	// Restore button must NOT appear for mailbox 55 whose parent domain is soft-deleted
	if strings.Contains(trashHTML, "/trash/mailboxes/restore/55") {
		t.Fatal("expected Restore button to be hidden when parent domain is soft-deleted")
	}

	// 3. Attempting to restore mailbox 55 while parent domain is soft-deleted sets flash_error
	mock.ExpectQuery("SELECT\\s+m\\.id, m\\.domain_id").
		WithArgs(55).
		WillReturnRows(sqlmock.NewRows(append(append([]string{}, mailboxColumns...), "domain_deleted")).AddRow(
			55, 9, "former", "Former Employee",
			true, int64(50*1024*1024), int64(25*1024*1024), false, false,
			now, false, false, "", "",
			nil, nil, now, now, true,
		))

	reqBlockedRestore := httptest.NewRequest(http.MethodPost, "/trash/mailboxes/restore/55", nil).WithContext(siteAdminCtx)
	reqBlockedRestore.SetPathValue("id", "55")
	recBlockedRestore := httptest.NewRecorder()
	th.RestoreMailbox(recBlockedRestore, reqBlockedRestore)
	if recBlockedRestore.Code != http.StatusSeeOther || !hasFlashCookie(recBlockedRestore, "error") {
		t.Fatalf("expected 303 + flash_error when restoring mailbox under soft-deleted domain, got %d", recBlockedRestore.Code)
	}

	// 4. RestoreDomain succeeds and logs restore_domain
	mock.ExpectQuery(regexp.QuoteMeta("SELECT id, name, is_active, is_relay_domain, created_at, updated_at FROM domains WHERE id = ? AND deleted_at IS NOT NULL")).
		WithArgs(9).
		WillReturnRows(sqlmock.NewRows([]string{"id", "name", "is_active", "is_relay_domain", "created_at", "updated_at"}).
			AddRow(9, "retired.example.com", true, false, now, now))
	mock.ExpectExec(regexp.QuoteMeta("UPDATE domains SET deleted_at = NULL WHERE id = ? AND deleted_at IS NOT NULL")).
		WithArgs(9).
		WillReturnResult(sqlmock.NewResult(0, 1))
	mock.ExpectQuery(regexp.QuoteMeta("SELECT id, name, is_active, is_relay_domain, created_at, updated_at FROM domains WHERE id = ? AND deleted_at IS NULL")).
		WithArgs(9).
		WillReturnRows(sqlmock.NewRows([]string{"id", "name", "is_active", "is_relay_domain", "created_at", "updated_at"}).
			AddRow(9, "retired.example.com", true, false, now, now))
	mock.ExpectExec(regexp.QuoteMeta("INSERT INTO log")).
		WithArgs(1, "restore_domain", "domain", 9, sqlmock.AnyArg(), sqlmock.AnyArg()).
		WillReturnResult(sqlmock.NewResult(1, 1))

	reqRestoreDom := httptest.NewRequest(http.MethodPost, "/trash/domains/restore/9", nil).WithContext(siteAdminCtx)
	reqRestoreDom.SetPathValue("id", "9")
	recRestoreDom := httptest.NewRecorder()
	th.RestoreDomain(recRestoreDom, reqRestoreDom)
	if recRestoreDom.Code != http.StatusSeeOther || !hasFlashCookie(recRestoreDom, "success") {
		t.Fatalf("expected 303 + flash_success on RestoreDomain, got %d", recRestoreDom.Code)
	}

	// 5. PurgeMailbox succeeds and logs purge_mailbox
	mock.ExpectQuery("SELECT\\s+m\\.id, m\\.domain_id").
		WithArgs(56).
		WillReturnRows(sqlmock.NewRows(append(append([]string{}, mailboxColumns...), "domain_deleted")).AddRow(
			56, 1, "temp", "Temp User",
			true, int64(50*1024*1024), int64(25*1024*1024), false, false,
			now, false, false, "", "",
			nil, nil, now, now, false,
		))
	mock.ExpectExec(regexp.QuoteMeta("DELETE FROM mailboxes WHERE id = ? AND deleted_at IS NOT NULL")).
		WithArgs(56).
		WillReturnResult(sqlmock.NewResult(0, 1))
	mock.ExpectExec(regexp.QuoteMeta("INSERT INTO log")).
		WithArgs(1, "purge_mailbox", "mailbox", 56, sqlmock.AnyArg(), "").
		WillReturnResult(sqlmock.NewResult(1, 1))

	reqPurgeMb := httptest.NewRequest(http.MethodPost, "/trash/mailboxes/purge/56", nil).WithContext(siteAdminCtx)
	reqPurgeMb.SetPathValue("id", "56")
	recPurgeMb := httptest.NewRecorder()
	th.PurgeMailbox(recPurgeMb, reqPurgeMb)
	if recPurgeMb.Code != http.StatusSeeOther || !hasFlashCookie(recPurgeMb, "success") {
		t.Fatalf("expected 303 + flash_success on PurgeMailbox, got %d", recPurgeMb.Code)
	}

	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatalf("unmet DB expectations: %v", err)
	}
}

func TestDomainsDomainAliasesAndTLSPolicies_UpdateAndDeleteCRUD(t *testing.T) {
	db, mock, err := sqlmock.New()
	if err != nil {
		t.Fatalf("sqlmock.New: %v", err)
	}
	defer db.Close()

	cfg := &config.Config{}
	renderer := newTestRenderer(t, cfg)
	st := store.New(db)
	logger := auditlog.NewWithStore(st)

	domH := NewDomainsHandler(cfg, st, renderer, logger)
	daH := NewDomainAliasesHandler(cfg, st, renderer, logger)
	tlsH := NewTLSPolicyHandler(st, renderer, logger)

	siteAdminCtx := session.ContextWithSession(t.Context(), session.SessionData{
		UserID:      1,
		DomainID:    1,
		Email:       "root@example.com",
		IsSiteAdmin: true,
	})
	now := time.Now()

	// 1. DomainsHandler EditDomain POST + DeleteDomain POST
	mock.ExpectQuery(regexp.QuoteMeta("SELECT id, name, is_active, is_relay_domain, created_at, updated_at FROM domains WHERE id = ? AND deleted_at IS NULL")).
		WithArgs(3).
		WillReturnRows(sqlmock.NewRows([]string{"id", "name", "is_active", "is_relay_domain", "created_at", "updated_at"}).
			AddRow(3, "before.test", true, false, now, now))
	mock.ExpectExec(regexp.QuoteMeta("UPDATE domains SET name = ?, is_active = ?, is_relay_domain = ? WHERE id = ? AND deleted_at IS NULL")).
		WithArgs("after.test", true, true, 3).
		WillReturnResult(sqlmock.NewResult(0, 1))
	mock.ExpectQuery(regexp.QuoteMeta("SELECT id, name, is_active, is_relay_domain, created_at, updated_at FROM domains WHERE id = ? AND deleted_at IS NULL")).
		WithArgs(3).
		WillReturnRows(sqlmock.NewRows([]string{"id", "name", "is_active", "is_relay_domain", "created_at", "updated_at"}).
			AddRow(3, "after.test", true, true, now, now))
	mock.ExpectExec(regexp.QuoteMeta("INSERT INTO log")).
		WithArgs(1, "update_domain", "domain", 3, sqlmock.AnyArg(), sqlmock.AnyArg()).
		WillReturnResult(sqlmock.NewResult(1, 1))

	domForm := url.Values{"name": {"after.test"}, "is_active": {"on"}, "is_relay_domain": {"on"}}
	reqDomEdit := httptest.NewRequest(http.MethodPost, "/domains/edit/3", strings.NewReader(domForm.Encode())).WithContext(siteAdminCtx)
	reqDomEdit.SetPathValue("id", "3")
	reqDomEdit.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	recDomEdit := httptest.NewRecorder()
	domH.EditDomain(recDomEdit, reqDomEdit)
	if recDomEdit.Code != http.StatusSeeOther {
		t.Fatalf("expected 303 on EditDomain POST, got %d", recDomEdit.Code)
	}

	mock.ExpectQuery(regexp.QuoteMeta("SELECT id, name, is_active, is_relay_domain, created_at, updated_at FROM domains WHERE id = ? AND deleted_at IS NULL")).
		WithArgs(3).
		WillReturnRows(sqlmock.NewRows([]string{"id", "name", "is_active", "is_relay_domain", "created_at", "updated_at"}).
			AddRow(3, "after.test", true, true, now, now))
	mock.ExpectExec(regexp.QuoteMeta("UPDATE domains SET deleted_at = NOW() WHERE id = ? AND deleted_at IS NULL")).
		WithArgs(3).
		WillReturnResult(sqlmock.NewResult(0, 1))
	mock.ExpectExec(regexp.QuoteMeta("INSERT INTO log")).
		WithArgs(1, "delete_domain", "domain", 3, sqlmock.AnyArg(), "").
		WillReturnResult(sqlmock.NewResult(1, 1))

	reqDomDel := httptest.NewRequest(http.MethodPost, "/domains/delete/3", nil).WithContext(siteAdminCtx)
	reqDomDel.SetPathValue("id", "3")
	recDomDel := httptest.NewRecorder()
	domH.DeleteDomain(recDomDel, reqDomDel)
	if recDomDel.Code != http.StatusSeeOther {
		t.Fatalf("expected 303 on DeleteDomain POST, got %d", recDomDel.Code)
	}

	// 2. DomainAliasesHandler Delete POST
	mock.ExpectQuery(regexp.QuoteMeta("SELECT id, name, domain_id, is_active, created_at, updated_at FROM domain_aliases WHERE id = ?")).
		WithArgs(7).
		WillReturnRows(sqlmock.NewRows([]string{"id", "name", "domain_id", "is_active", "created_at", "updated_at"}).
			AddRow(7, "alt.test", 1, true, now, now))
	mock.ExpectExec(regexp.QuoteMeta("DELETE FROM domain_aliases WHERE id = ?")).
		WithArgs(7).
		WillReturnResult(sqlmock.NewResult(0, 1))
	mock.ExpectExec(regexp.QuoteMeta("INSERT INTO log")).
		WithArgs(1, "delete_domain_alias", "domain_alias", 7, sqlmock.AnyArg(), "").
		WillReturnResult(sqlmock.NewResult(1, 1))

	reqDaDel := httptest.NewRequest(http.MethodPost, "/domain-aliases/delete/7", nil).WithContext(siteAdminCtx)
	reqDaDel.SetPathValue("id", "7")
	recDaDel := httptest.NewRecorder()
	daH.Delete(recDaDel, reqDaDel)
	if recDaDel.Code != http.StatusSeeOther {
		t.Fatalf("expected 303 on DomainAliases Delete POST, got %d", recDaDel.Code)
	}

	// 3. TLSPolicyHandler EditPolicy POST & DeletePolicy POST
	mock.ExpectQuery(regexp.QuoteMeta("SELECT domain, policy, params, created_at, updated_at FROM tlspolicies WHERE domain = ?")).
		WithArgs("mx.test").
		WillReturnRows(sqlmock.NewRows([]string{"domain", "policy", "params", "created_at", "updated_at"}).
			AddRow("mx.test", "may", "", now, now))
	mock.ExpectExec(regexp.QuoteMeta("UPDATE tlspolicies SET policy = ?, params = ? WHERE domain = ?")).
		WithArgs("secure", "match=.mx.test", "mx.test").
		WillReturnResult(sqlmock.NewResult(0, 1))
	mock.ExpectQuery(regexp.QuoteMeta("SELECT domain, policy, params, created_at, updated_at FROM tlspolicies WHERE domain = ?")).
		WithArgs("mx.test").
		WillReturnRows(sqlmock.NewRows([]string{"domain", "policy", "params", "created_at", "updated_at"}).
			AddRow("mx.test", "secure", "match=.mx.test", now, now))
	mock.ExpectExec(regexp.QuoteMeta("INSERT INTO log")).
		WithArgs(1, "update_tlspolicy", "tlspolicy", 0, sqlmock.AnyArg(), sqlmock.AnyArg()).
		WillReturnResult(sqlmock.NewResult(1, 1))

	tlsEditForm := url.Values{"policy": {"secure"}, "params": {"match=.mx.test"}}
	reqTLSEdit := httptest.NewRequest(http.MethodPost, "/tlspolicies/edit/mx.test", strings.NewReader(tlsEditForm.Encode())).WithContext(siteAdminCtx)
	reqTLSEdit.SetPathValue("domain", "mx.test")
	reqTLSEdit.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	recTLSEdit := httptest.NewRecorder()
	tlsH.EditPolicy(recTLSEdit, reqTLSEdit)
	if recTLSEdit.Code != http.StatusSeeOther {
		t.Fatalf("expected 303 on EditPolicy POST, got %d", recTLSEdit.Code)
	}

	mock.ExpectQuery(regexp.QuoteMeta("SELECT domain, policy, params, created_at, updated_at FROM tlspolicies WHERE domain = ?")).
		WithArgs("mx.test").
		WillReturnRows(sqlmock.NewRows([]string{"domain", "policy", "params", "created_at", "updated_at"}).
			AddRow("mx.test", "secure", "match=.mx.test", now, now))
	mock.ExpectExec(regexp.QuoteMeta("DELETE FROM tlspolicies WHERE domain = ?")).
		WithArgs("mx.test").
		WillReturnResult(sqlmock.NewResult(0, 1))
	mock.ExpectExec(regexp.QuoteMeta("INSERT INTO log")).
		WithArgs(1, "delete_tlspolicy", "tlspolicy", 0, sqlmock.AnyArg(), "").
		WillReturnResult(sqlmock.NewResult(1, 1))

	reqTLSDel := httptest.NewRequest(http.MethodPost, "/tlspolicies/delete/mx.test", nil).WithContext(siteAdminCtx)
	reqTLSDel.SetPathValue("domain", "mx.test")
	recTLSDel := httptest.NewRecorder()
	tlsH.DeletePolicy(recTLSDel, reqTLSDel)
	if recTLSDel.Code != http.StatusSeeOther {
		t.Fatalf("expected 303 on DeletePolicy POST, got %d", recTLSDel.Code)
	}

	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatalf("unmet DB expectations: %v", err)
	}
}
