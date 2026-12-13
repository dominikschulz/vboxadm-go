package auditlog

import (
	"context"
	"regexp"
	"testing"

	"github.com/DATA-DOG/go-sqlmock"
	"github.com/dominikschulz/vboxadm-go/internal/session"
	"github.com/dominikschulz/vboxadm-go/internal/store"
)

type spyLogStore struct {
	called bool
}

func (s *spyLogStore) InsertAuditLog(_ context.Context, _ int, _, _ string, _ int, _, _ string) error {
	s.called = true
	return nil
}

func (s *spyLogStore) CountLogs(_ context.Context, _ store.LogListFilter) (int, error) {
	return 0, nil
}

func (s *spyLogStore) ListLogs(_ context.Context, _ store.LogListFilter) ([]store.LogEntry, error) {
	return nil, nil
}

func TestLog_NoUser_NoInsert(t *testing.T) {
	// Unauthenticated context (no user session present).
	ctx := t.Context()

	db, mock, err := sqlmock.New()
	if err != nil {
		t.Fatalf("failed to create sqlmock: %v", err)
	}
	defer db.Close()

	logger := New(db)

	// No expectations set on mock; Log must skip non-whitelisted actions when unauthenticated.
	logger.Log(ctx, "update_domain", "domain", 1, nil, nil)

	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatalf("unexpected DB operations for unauthenticated non-system action: %v", err)
	}

	// Also verify NewWithStore directly does not invoke InsertAuditLog.
	spy := &spyLogStore{}
	NewWithStore(spy).Log(ctx, "update_domain", "domain", 1, nil, nil)
	if spy.called {
		t.Fatal("expected spyLogStore.InsertAuditLog not to be called without user in context")
	}
}

func TestLog_SystemRecoverPasswordWithoutUser_InsertsNullActor(t *testing.T) {
	ctx := t.Context()

	db, mock, err := sqlmock.New()
	if err != nil {
		t.Fatalf("failed to create sqlmock: %v", err)
	}
	defer db.Close()

	logger := New(db)

	// Whitelisted system action "recover-password" logs with mailboxID=0 (stored as NULL in DB).
	mock.ExpectExec(regexp.QuoteMeta("INSERT INTO log")).
		WithArgs(nil, "recover-password", "mailbox", 0, `""`, `"admin@example.com"`).
		WillReturnResult(sqlmock.NewResult(1, 1))

	logger.Log(ctx, "recover-password", "mailbox", 0, "", "admin@example.com")

	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatalf("unmet expectations: %v", err)
	}
}

func TestLog_InsertsEntry(t *testing.T) {
	ctx := session.ContextWithFakeSession(t.Context(), 1, "john.doe@example.org", false, false)

	db, mock, err := sqlmock.New()
	if err != nil {
		t.Fatalf("failed to create sqlmock: %v", err)
	}
	defer db.Close()

	logger := New(db)

	before := struct{ Name string }{Name: "old"}
	after := struct{ Name string }{Name: "new"}

	expectedBefore := "{\n  \"Name\": \"old\"\n}"
	expectedAfter := "{\n  \"Name\": \"new\"\n}"

	mock.ExpectExec(regexp.QuoteMeta("INSERT INTO log")).
		WithArgs(1, "update", "type", 7, expectedBefore, expectedAfter).
		WillReturnResult(sqlmock.NewResult(1, 1))

	logger.Log(ctx, "update", "type", 7, before, after)

	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatalf("unmet expectations: %v", err)
	}
}
