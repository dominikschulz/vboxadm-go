package cleanup

import (
	"os"
	"path/filepath"
	"regexp"
	"testing"

	"github.com/DATA-DOG/go-sqlmock"
	"github.com/dominikschulz/vboxadm-go/internal/store"
)

func TestRun_DeletesOrphansAndPurgesExpiredDBRecords(t *testing.T) {
	baseDir := t.TempDir()

	for _, rel := range []string{
		filepath.Join("orphan.com", "any"),
		filepath.Join("blacklisted.com", "keepme"),
		filepath.Join("valid.com", "user"),
		filepath.Join("valid.com", "ghost"),
	} {
		if err := os.MkdirAll(filepath.Join(baseDir, rel), 0o755); err != nil {
			t.Fatalf("failed to create %s: %v", rel, err)
		}
	}

	db, mock, err := sqlmock.New()
	if err != nil {
		t.Fatalf("failed to create sqlmock: %v", err)
	}
	defer db.Close()

	c, err := New(
		store.New(db),
		baseDir,
		[]string{"blacklisted.com"},
		true,
		WithRetentionDays(60),
		WithVacationNotifyTTLDays(14),
		WithLogRetentionDays(180),
	)
	if err != nil {
		t.Fatalf("failed to create cleaner: %v", err)
	}

	mock.ExpectQuery(regexp.QuoteMeta("SELECT name FROM domains WHERE deleted_at IS NULL OR deleted_at >= NOW() - INTERVAL ? DAY")).
		WithArgs(60).
		WillReturnRows(sqlmock.NewRows([]string{"name"}).AddRow("valid.com"))

	mock.ExpectQuery("SELECT\\s+d\\.name,\\s+m\\.local_part").
		WithArgs(60, 60).
		WillReturnRows(sqlmock.NewRows([]string{"name", "local_part"}).AddRow("valid.com", "user"))

	mock.ExpectExec(regexp.QuoteMeta("DELETE FROM mailboxes WHERE deleted_at IS NOT NULL AND deleted_at < NOW() - INTERVAL ? DAY")).
		WithArgs(60).
		WillReturnResult(sqlmock.NewResult(0, 1))
	mock.ExpectExec(regexp.QuoteMeta("DELETE FROM domains WHERE deleted_at IS NOT NULL AND deleted_at < NOW() - INTERVAL ? DAY")).
		WithArgs(60).
		WillReturnResult(sqlmock.NewResult(0, 1))
	mock.ExpectExec(regexp.QuoteMeta("DELETE FROM vacation_notify WHERE notified_at < NOW() - INTERVAL ? DAY")).
		WithArgs(14).
		WillReturnResult(sqlmock.NewResult(0, 3))
	mock.ExpectExec(regexp.QuoteMeta("DELETE FROM log WHERE created_at < NOW() - INTERVAL ? DAY")).
		WithArgs(180).
		WillReturnResult(sqlmock.NewResult(0, 5))

	if err := c.Run(); err != nil {
		t.Fatalf("Run returned error: %v", err)
	}

	if _, err := os.Stat(filepath.Join(baseDir, "orphan.com")); !os.IsNotExist(err) {
		t.Fatalf("expected orphan.com to be removed, stat err: %v", err)
	}
	if _, err := os.Stat(filepath.Join(baseDir, "blacklisted.com", "keepme")); err != nil {
		t.Fatalf("expected blacklisted.com/keepme to be preserved, stat err: %v", err)
	}
	if _, err := os.Stat(filepath.Join(baseDir, "valid.com", "user")); err != nil {
		t.Fatalf("expected valid.com/user to exist, stat err: %v", err)
	}
	if _, err := os.Stat(filepath.Join(baseDir, "valid.com", "ghost")); !os.IsNotExist(err) {
		t.Fatalf("expected valid.com/ghost to be removed, stat err: %v", err)
	}

	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatalf("unmet DB expectations: %v", err)
	}
}

func TestRun_DryRun_NoDeletionInFSOrDB(t *testing.T) {
	baseDir := t.TempDir()

	if err := os.MkdirAll(filepath.Join(baseDir, "orphan2.com", "mb"), 0o755); err != nil {
		t.Fatalf("failed to create orphan2 dir: %v", err)
	}

	db, mock, err := sqlmock.New()
	if err != nil {
		t.Fatalf("failed to create sqlmock: %v", err)
	}
	defer db.Close()

	c, err := New(store.New(db), baseDir, nil, false)
	if err != nil {
		t.Fatalf("failed to create cleaner: %v", err)
	}

	mock.ExpectQuery(regexp.QuoteMeta("SELECT name FROM domains WHERE deleted_at IS NULL OR deleted_at >= NOW() - INTERVAL ? DAY")).
		WithArgs(90).
		WillReturnRows(sqlmock.NewRows([]string{"name"}))
	mock.ExpectQuery("SELECT\\s+d\\.name,\\s+m\\.local_part").
		WithArgs(90, 90).
		WillReturnRows(sqlmock.NewRows([]string{"name", "local_part"}))
	// Note: NO DELETE queries (mailboxes, domains, vacation_notify, or log) may run in dry-run mode!

	if err := c.Run(); err != nil {
		t.Fatalf("Run returned error: %v", err)
	}

	if _, err := os.Stat(filepath.Join(baseDir, "orphan2.com")); err != nil {
		t.Fatalf("expected orphan2.com to still exist in dry run, stat err: %v", err)
	}

	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatalf("unmet DB expectations: %v", err)
	}
}

func TestRun_AbortsOnEmptyDBAndRejectsRootBaseDir(t *testing.T) {
	db, mock, err := sqlmock.New()
	if err != nil {
		t.Fatalf("failed to create sqlmock: %v", err)
	}
	defer db.Close()

	if _, err := New(store.New(db), "/", nil, true); err == nil {
		t.Fatal("expected New to reject '/' as baseDir")
	}

	baseDir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(baseDir, "keep.com", "alice"), 0o755); err != nil {
		t.Fatalf("MkdirAll: %v", err)
	}
	c, err := New(store.New(db), baseDir, nil, true)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	mock.ExpectQuery(regexp.QuoteMeta("SELECT name FROM domains WHERE deleted_at IS NULL OR deleted_at >= NOW() - INTERVAL ? DAY")).
		WithArgs(90).
		WillReturnRows(sqlmock.NewRows([]string{"name"}))
	mock.ExpectQuery("SELECT\\s+d\\.name,\\s+m\\.local_part").
		WithArgs(90, 90).
		WillReturnRows(sqlmock.NewRows([]string{"name", "local_part"}))

	if err := c.Run(); err == nil {
		t.Fatal("expected Run to refuse deletion when DB returns 0 domains")
	}
	if _, err := os.Stat(filepath.Join(baseDir, "keep.com", "alice")); err != nil {
		t.Fatalf("expected keep.com/alice to remain untouched, err=%v", err)
	}
}
