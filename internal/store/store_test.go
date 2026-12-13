package store

import (
	"database/sql"
	"errors"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/DATA-DOG/go-sqlmock"
	"github.com/go-sql-driver/mysql"
)

func TestHelpers_EscapeLikeAndIsDuplicateEntryError(t *testing.T) {
	if got := EscapeLike(`100%_test\val`); got != `100\%\_test\\val` {
		t.Fatalf("EscapeLike = %q, want %q", got, `100\%\_test\\val`)
	}

	if IsDuplicateEntryError(nil) {
		t.Fatal("expected false for nil error")
	}
	if !IsDuplicateEntryError(&mysql.MySQLError{Number: 1062, Message: "Duplicate entry"}) {
		t.Fatal("expected true for MySQL 1062 error")
	}
	if !IsDuplicateEntryError(errors.New("wrapped: Error 1062: Duplicate entry 'foo'")) {
		t.Fatal("expected true for error message containing duplicate entry")
	}
	if IsDuplicateEntryError(errors.New("connection refused")) {
		t.Fatal("expected false for unrelated error")
	}
}

func TestSafeColumnListsExcludeSecrets(t *testing.T) {
	if strings.Contains(strings.ToLower(mailboxSafeColumns), "password") {
		t.Fatalf("mailboxSafeColumns must never select password: %s", mailboxSafeColumns)
	}
	if strings.Contains(strings.ToLower(totpMetaColumns), "secret") {
		t.Fatalf("totpMetaColumns must never select TOTP secret: %s", totpMetaColumns)
	}
}

func TestDomainStore_CRUDAndSoftDeleteLifecycle(t *testing.T) {
	db, mock, err := sqlmock.New()
	if err != nil {
		t.Fatalf("sqlmock.New: %v", err)
	}
	defer db.Close()

	st := New(db)
	if st.DB() != db {
		t.Fatal("expected st.DB() to return underlying *sql.DB")
	}
	ctx := t.Context()
	now := time.Date(2026, 11, 10, 12, 0, 0, 0, time.UTC)

	// CreateDomain & GetDomainByID
	mock.ExpectExec(regexp.QuoteMeta("INSERT INTO domains (name, is_active, is_relay_domain) VALUES (?, ?, ?)")).
		WithArgs("example.org", true, false).
		WillReturnResult(sqlmock.NewResult(5, 1))
	id, err := st.CreateDomain(ctx, "example.org", true, false)
	if err != nil || id != 5 {
		t.Fatalf("CreateDomain = (%d, %v), want (5, nil)", id, err)
	}

	mock.ExpectQuery(regexp.QuoteMeta("SELECT id, name, is_active, is_relay_domain, created_at, updated_at FROM domains WHERE id = ? AND deleted_at IS NULL")).
		WithArgs(5).
		WillReturnRows(sqlmock.NewRows([]string{"id", "name", "is_active", "is_relay_domain", "created_at", "updated_at"}).
			AddRow(5, "example.org", true, false, now, now))
	d, err := st.GetDomainByID(ctx, 5)
	if err != nil || d.Name != "example.org" {
		t.Fatalf("GetDomainByID = (%+v, %v)", d, err)
	}

	// ListDomainSummaries with search filter (verifying LIKE escaping)
	domID := 5
	mock.ExpectQuery("SELECT\\s+d\\.id,\\s+d\\.name").
		WithArgs("example.org", 5, `%ex\_mple%`).
		WillReturnRows(sqlmock.NewRows([]string{"id", "name", "is_active", "is_relay_domain", "mailbox_count", "alias_count", "domain_alias_count"}).
			AddRow(5, "example.org", true, false, 2, 1, 0))
	summaries, err := st.ListDomainSummaries(ctx, DomainListFilter{
		DomainName: "example.org",
		DomainID:   &domID,
		Search:     "ex_mple",
	})
	if err != nil || len(summaries) != 1 || summaries[0].MailboxCount != 2 {
		t.Fatalf("ListDomainSummaries = (%+v, %v)", summaries, err)
	}

	// GetOrCreateDomainByName: existing + newly created
	mock.ExpectQuery(regexp.QuoteMeta("SELECT id, deleted_at FROM domains WHERE name = ?")).
		WithArgs("example.org").
		WillReturnRows(sqlmock.NewRows([]string{"id", "deleted_at"}).AddRow(5, nil))
	gotID, created, err := st.GetOrCreateDomainByName(ctx, "example.org")
	if err != nil || created || gotID != 5 {
		t.Fatalf("GetOrCreateDomainByName existing = (%d, %v, %v)", gotID, created, err)
	}

	mock.ExpectQuery(regexp.QuoteMeta("SELECT id, deleted_at FROM domains WHERE name = ?")).
		WithArgs("new.org").
		WillReturnError(sql.ErrNoRows)
	mock.ExpectExec(regexp.QuoteMeta("INSERT INTO domains (name) VALUES (?)")).
		WithArgs("new.org").
		WillReturnResult(sqlmock.NewResult(6, 1))
	gotID, created, err = st.GetOrCreateDomainByName(ctx, "new.org")
	if err != nil || !created || gotID != 6 {
		t.Fatalf("GetOrCreateDomainByName created = (%d, %v, %v)", gotID, created, err)
	}

	// Soft-delete, list soft-deleted, restore, and purge
	mock.ExpectExec(regexp.QuoteMeta("UPDATE domains SET deleted_at = NOW() WHERE id = ? AND deleted_at IS NULL")).
		WithArgs(5).
		WillReturnResult(sqlmock.NewResult(0, 1))
	if err := st.SoftDeleteDomain(ctx, 5); err != nil {
		t.Fatalf("SoftDeleteDomain: %v", err)
	}

	mock.ExpectQuery("SELECT\\s+d\\.id,\\s+d\\.name,\\s+d\\.is_relay_domain").
		WillReturnRows(sqlmock.NewRows([]string{"id", "name", "is_relay_domain", "mailbox_count", "deleted_at"}).
			AddRow(5, "example.org", false, 2, now))
	delDomains, err := st.ListSoftDeletedDomains(ctx)
	if err != nil || len(delDomains) != 1 || delDomains[0].Name != "example.org" {
		t.Fatalf("ListSoftDeletedDomains = (%+v, %v)", delDomains, err)
	}

	mock.ExpectExec(regexp.QuoteMeta("UPDATE domains SET deleted_at = NULL WHERE id = ? AND deleted_at IS NOT NULL")).
		WithArgs(5).
		WillReturnResult(sqlmock.NewResult(0, 1))
	if err := st.RestoreDomain(ctx, 5); err != nil {
		t.Fatalf("RestoreDomain: %v", err)
	}

	mock.ExpectExec(regexp.QuoteMeta("DELETE FROM domains WHERE id = ? AND deleted_at IS NOT NULL")).
		WithArgs(999).
		WillReturnResult(sqlmock.NewResult(0, 0))
	if err := st.PurgeDomain(ctx, 999); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("expected sql.ErrNoRows on PurgeDomain with 0 rows, got %v", err)
	}

	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatalf("unmet expectations: %v", err)
	}
}

func TestMailboxAliasTLSPolicyAuthCleanupAndVacationStore(t *testing.T) {
	db, mock, err := sqlmock.New()
	if err != nil {
		t.Fatalf("sqlmock.New: %v", err)
	}
	defer db.Close()

	st := New(db)
	ctx := t.Context()
	now := time.Date(2026, 11, 10, 12, 0, 0, 0, time.UTC)

	// 1. Mailbox GetSoftDeletedMailboxByID, RestoreMailbox, PurgeMailbox, UpdateMailboxPasswordByEmail
	mock.ExpectQuery("SELECT\\s+m\\.id, m\\.domain_id, m\\.local_part, m\\.name").
		WithArgs(12).
		WillReturnRows(sqlmock.NewRows([]string{
			"id", "domain_id", "local_part", "name",
			"is_active", "quota", "max_msg_size", "is_domain_admin", "is_site_admin",
			"pw_ts", "pw_lock", "vacation_is_on", "vacation_subject", "vacation_body",
			"vacation_start_date", "vacation_end_date", "created_at", "updated_at", "domain_deleted",
		}).AddRow(12, 1, "alice", "Alice", true, int64(1024), int64(1024), false, false, now, false, false, "", "", nil, nil, now, now, true))
	mb, domDeleted, err := st.GetSoftDeletedMailboxByID(ctx, 12)
	if err != nil || mb.LocalPart != "alice" || !domDeleted {
		t.Fatalf("GetSoftDeletedMailboxByID = (%+v, %v, %v)", mb, domDeleted, err)
	}

	mock.ExpectExec(regexp.QuoteMeta("UPDATE mailboxes SET deleted_at = NULL WHERE id = ? AND deleted_at IS NOT NULL")).
		WithArgs(12).
		WillReturnResult(sqlmock.NewResult(0, 1))
	if err := st.RestoreMailbox(ctx, 12); err != nil {
		t.Fatalf("RestoreMailbox: %v", err)
	}

	mock.ExpectExec(regexp.QuoteMeta("DELETE FROM mailboxes WHERE id = ? AND deleted_at IS NOT NULL")).
		WithArgs(12).
		WillReturnResult(sqlmock.NewResult(0, 1))
	if err := st.PurgeMailbox(ctx, 12); err != nil {
		t.Fatalf("PurgeMailbox: %v", err)
	}

	mock.ExpectExec("UPDATE mailboxes\\s+SET password = \\?, pw_ts = NOW\\(\\)").
		WithArgs("hashedpw", "alice", "example.org").
		WillReturnResult(sqlmock.NewResult(0, 1))
	rowsAff, err := st.UpdateMailboxPasswordByEmail(ctx, "alice", "example.org", "hashedpw")
	if err != nil || rowsAff != 1 {
		t.Fatalf("UpdateMailboxPasswordByEmail = (%d, %v)", rowsAff, err)
	}

	// 2. TLSPolicy CRUD
	mock.ExpectExec(regexp.QuoteMeta("INSERT INTO tlspolicies (domain, policy, params) VALUES (?, ?, ?)")).
		WithArgs("partner.example", "verify", "match=.partner.example").
		WillReturnResult(sqlmock.NewResult(0, 1))
	if err := st.CreateTLSPolicy(ctx, "partner.example", "verify", "match=.partner.example"); err != nil {
		t.Fatalf("CreateTLSPolicy: %v", err)
	}

	mock.ExpectQuery(regexp.QuoteMeta("SELECT domain, policy, params, created_at, updated_at FROM tlspolicies WHERE domain = ?")).
		WithArgs("partner.example").
		WillReturnRows(sqlmock.NewRows([]string{"domain", "policy", "params", "created_at", "updated_at"}).
			AddRow("partner.example", "verify", "match=.partner.example", now, now))
	pol, err := st.GetTLSPolicyByDomain(ctx, "partner.example")
	if err != nil || pol.Policy != "verify" {
		t.Fatalf("GetTLSPolicyByDomain = (%+v, %v)", pol, err)
	}

	// 3. AuthStore GetTOTPStatus (sql.ErrNoRows returns false, zero, nil) & UpsertTOTPSecret
	mock.ExpectQuery(regexp.QuoteMeta("SELECT is_active, updated_at FROM totp_secrets WHERE mailbox_id = ?")).
		WithArgs(99).
		WillReturnError(sql.ErrNoRows)
	active, _, err := st.GetTOTPStatus(ctx, 99)
	if err != nil || active {
		t.Fatalf("GetTOTPStatus(ErrNoRows) = (%v, %v), want (false, nil)", active, err)
	}

	mock.ExpectExec("INSERT INTO totp_secrets").
		WithArgs(99, "enc-secret").
		WillReturnResult(sqlmock.NewResult(1, 1))
	if err := st.UpsertTOTPSecret(ctx, 99, "enc-secret"); err != nil {
		t.Fatalf("UpsertTOTPSecret: %v", err)
	}

	// 4. CleanupStore stale vacation_notify and old log purge
	mock.ExpectExec(regexp.QuoteMeta("DELETE FROM vacation_notify WHERE notified_at < NOW() - INTERVAL ? DAY")).
		WithArgs(30).
		WillReturnResult(sqlmock.NewResult(0, 4))
	vnDeleted, err := st.PurgeStaleVacationNotifications(ctx, 30)
	if err != nil || vnDeleted != 4 {
		t.Fatalf("PurgeStaleVacationNotifications = (%d, %v)", vnDeleted, err)
	}

	mock.ExpectExec(regexp.QuoteMeta("DELETE FROM log WHERE created_at < NOW() - INTERVAL ? DAY")).
		WithArgs(365).
		WillReturnResult(sqlmock.NewResult(0, 9))
	logsDeleted, err := st.PurgeOldAuditLogs(ctx, 365)
	if err != nil || logsDeleted != 9 {
		t.Fatalf("PurgeOldAuditLogs = (%d, %v)", logsDeleted, err)
	}

	// 5. VacationStore
	mock.ExpectQuery("SELECT\\s+m\\.id,\\s+m\\.vacation_is_on").
		WithArgs("alice", "example.org").
		WillReturnRows(sqlmock.NewRows([]string{
			"id", "vacation_is_on", "vacation_subject", "vacation_body", "vacation_start_date", "vacation_end_date",
		}).AddRow(12, true, "OOO", "Away", nil, nil))
	vac, err := st.GetVacationSettings(ctx, "alice", "example.org")
	if err != nil || vac.ID != 12 || !vac.VacationIsOn || vac.VacationSubject != "OOO" {
		t.Fatalf("GetVacationSettings = (%+v, %v)", vac, err)
	}

	mock.ExpectExec("INSERT INTO vacation_notify").
		WithArgs("alice@example.org", "bob@sender.test", now).
		WillReturnResult(sqlmock.NewResult(0, 1))
	if err := st.RecordVacationNotification(ctx, "alice@example.org", "bob@sender.test", now); err != nil {
		t.Fatalf("RecordVacationNotification: %v", err)
	}

	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatalf("unmet expectations: %v", err)
	}
}

func TestSQLStore_MailboxQuotaUsage(t *testing.T) {
	db, mock, err := sqlmock.New()
	if err != nil {
		t.Fatalf("sqlmock.New: %v", err)
	}
	defer db.Close()

	st := New(db)
	ctx := t.Context()
	now := time.Date(2026, 12, 12, 16, 0, 0, 0, time.UTC)

	mock.ExpectQuery(regexp.QuoteMeta("SELECT username, bytes, messages, updated_at FROM mailbox_quota_usage WHERE username = ?")).
		WithArgs("alice@example.com").
		WillReturnRows(sqlmock.NewRows([]string{"username", "bytes", "messages", "updated_at"}).
			AddRow("alice@example.com", int64(10485760), int64(42), now))

	u, found, err := st.GetMailboxQuotaUsage(ctx, "Alice@Example.com ")
	if err != nil || !found || u.Bytes != 10485760 || u.Messages != 42 {
		t.Fatalf("GetMailboxQuotaUsage = (%+v, %v, %v)", u, found, err)
	}

	mock.ExpectQuery(regexp.QuoteMeta("SELECT username, bytes, messages, updated_at FROM mailbox_quota_usage WHERE username = ?")).
		WithArgs("new@example.com").
		WillReturnError(sql.ErrNoRows)

	_, found, err = st.GetMailboxQuotaUsage(ctx, "new@example.com")
	if err != nil || found {
		t.Fatalf("expected (false, nil) for missing quota row, got (%v, %v)", found, err)
	}

	mock.ExpectExec(regexp.QuoteMeta("UPDATE IGNORE mailbox_quota_usage SET username = ? WHERE username = ?")).
		WithArgs("bob@example.com", "alice@example.com").
		WillReturnResult(sqlmock.NewResult(0, 1))

	if err := st.RenameMailboxQuotaUsage(ctx, "Alice@Example.com", "Bob@Example.com"); err != nil {
		t.Fatalf("RenameMailboxQuotaUsage: %v", err)
	}

	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatalf("unmet expectations: %v", err)
	}
}
