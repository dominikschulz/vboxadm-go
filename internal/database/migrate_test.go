package database

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/dominikschulz/vboxadm-go/internal/config"
)

func TestLatestMigrationVersion(t *testing.T) {
	tmp := t.TempDir()

	// create some migration files and other files
	files := []string{
		"1_init.sql",
		"2_add_table.sql",
		"not_a_migration.txt",
		"10_feature.sql",
	}
	for _, fn := range files {
		if err := os.WriteFile(filepath.Join(tmp, fn), []byte(""), 0o600); err != nil {
			t.Fatalf("failed to write file %s: %v", fn, err)
		}
	}

	v, err := latestMigrationVersion(tmp)
	if err != nil {
		t.Fatalf("latestMigrationVersion returned error: %v", err)
	}
	if v != 10 {
		t.Fatalf("latestMigrationVersion = %d, want 10", v)
	}
}

func TestLatestMigrationVersion_NonExistentDir(t *testing.T) {
	non := filepath.Join(t.TempDir(), "no_such_dir_hopefully")
	if _, err := latestMigrationVersion(non); err == nil {
		t.Fatalf("expected error for non-existent migrations dir")
	}
}

func TestMigrationsDir_DefaultAndOverride(t *testing.T) {
	cfg := &config.Config{}
	if md := migrationsDir(cfg); md != "sql/migrations" {
		t.Fatalf("default migrationsDir = %q, want %q", md, "sql/migrations")
	}

	cfg.Database.Migrations = "custom/migrations"
	if md := migrationsDir(cfg); md != "custom/migrations" {
		t.Fatalf("override migrationsDir = %q, want %q", md, "custom/migrations")
	}
}

func TestCheckDatabaseSchema_MigrateNewError(t *testing.T) {
	// Create a temp migrations dir with a migration file so latestMigrationVersion succeeds.
	tmp := t.TempDir()

	if err := os.WriteFile(filepath.Join(tmp, "3_init.sql"), []byte(""), 0o600); err != nil {
		t.Fatalf("failed to write migration file: %v", err)
	}

	// Provide a config with a likely-invalid DB URL (we won't actually connect;
	// migrate.New should fail to create an instance and we assert the wrapped error).
	cfg := &config.Config{}
	cfg.Database.Migrations = tmp
	cfg.Database.User = "u"
	cfg.Database.Password = "p"
	cfg.Database.Host = "h"
	cfg.Database.Port = "3306"
	cfg.Database.DBName = "db"

	err := checkDatabaseSchema(cfg)
	if err == nil {
		t.Fatalf("expected error from checkDatabaseSchema due to migrate.New failure")
	}
	if !strings.Contains(err.Error(), "could not create migrate instance") {
		t.Fatalf("unexpected error: %v", err)
	}
}
