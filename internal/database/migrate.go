package database

import (
	"errors"
	"fmt"
	"log"
	"os"

	_ "github.com/go-sql-driver/mysql" // Register MySQL/MariaDB database/sql driver.
	"github.com/golang-migrate/migrate/v4"
	_ "github.com/golang-migrate/migrate/v4/database/mysql" // Register golang-migrate mysql driver.
	_ "github.com/golang-migrate/migrate/v4/source/file"    // Register golang-migrate file source.
	"github.com/dominikschulz/vboxadm-go/internal/config"
)

// RunMigrations connects to the DB and runs the migration tool
func RunMigrations(cfg *config.Config) error {
	md := migrationsDir(cfg)
	migrationURL := "file://" + md
	dbURL := cfg.Database.DSNMigrate()

	log.Printf("Starting migrations from %s...", migrationURL)

	m, err := migrate.New(migrationURL, dbURL)
	if err != nil {
		return fmt.Errorf("could not create migrate instance: %w", err)
	}

	// m.Up() runs all pending "up" migrations
	if err := m.Up(); err != nil && !errors.Is(err, migrate.ErrNoChange) {
		return fmt.Errorf("migration 'up' failed: %w", err)
	}

	// This is important: get the current state
	version, dirty, err := m.Version()
	if err != nil {
		return fmt.Errorf("could not get migration version: %w", err)
	}

	if dirty {
		return fmt.Errorf("database is in a dirty migration state (version %d). Fix manually", version)
	}

	log.Printf("Database is at migration version %d", version)
	return nil
}

func latestMigrationVersion(migrationsDir string) (uint, error) {
	var maxVersion uint
	// open the migrations dir and read all filenames
	entries, err := os.ReadDir(migrationsDir)
	if err != nil {
		return 0, fmt.Errorf("could not read migrations directory: %w", err)
	}

	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}
		var version uint
		n, err := fmt.Sscanf(entry.Name(), "%d_", &version)
		if err != nil || n != 1 {
			continue // skip files that don't match the pattern
		}
		if version > maxVersion {
			maxVersion = version
		}
	}

	return maxVersion, nil
}

func migrationsDir(cfg *config.Config) string {
	migrationsDir := "sql/migrations"
	if md := cfg.Database.Migrations; md != "" {
		migrationsDir = md
	}
	return migrationsDir
}

// CheckSchema compares the latest migration file version with the current database version
// without applying any migrations.
func CheckSchema(cfg *config.Config) (fileVersion, dbVersion uint, dirty bool, err error) {
	md := migrationsDir(cfg)
	migrationURL := "file://" + md
	dbURL := cfg.Database.DSNMigrate()

	fileVersion, err = latestMigrationVersion(md)
	if err != nil {
		return 0, 0, false, fmt.Errorf("could not get latest migration version: %w", err)
	}

	m, err := migrate.New(migrationURL, dbURL)
	if err != nil {
		return fileVersion, 0, false, fmt.Errorf("could not create migrate instance: %w", err)
	}
	defer func() {
		_, _ = m.Close()
	}()

	dbVersion, dirty, err = m.Version()
	if err != nil {
		if errors.Is(err, migrate.ErrNilVersion) {
			dbVersion = 0
			dirty = false
		} else {
			return fileVersion, 0, false, fmt.Errorf("could not get db migration version: %w", err)
		}
	}

	if dirty {
		return fileVersion, dbVersion, true, fmt.Errorf("database is in a dirty migration state (at version %d). Fix manually", dbVersion)
	}
	if dbVersion < fileVersion {
		return fileVersion, dbVersion, false, fmt.Errorf("database schema is old (v%d). Run 'vboxadm-cli migrate' to update to v%d", dbVersion, fileVersion)
	}
	if dbVersion > fileVersion {
		return fileVersion, dbVersion, false, fmt.Errorf("database schema is NEWER (v%d) than app (v%d). Deploy a newer version of the application", dbVersion, fileVersion)
	}
	return fileVersion, dbVersion, false, nil
}

/**
 * checkDatabaseSchema compares the latest migration file version with the
 * current database version. It does NOT apply any migrations.
 * It will return an error if:
 * 1. The database is in a dirty state.
 * 2. The database version is older than the file version.
 * 3. The database version is newer than the file version.
 */
func checkDatabaseSchema(cfg *config.Config) error {
	fileVersion, dbVersion, dirty, err := CheckSchema(cfg)
	if fileVersion > 0 || dbVersion > 0 || dirty {
		log.Printf("Schema check: App requires v%d, DB is at v%d (Dirty: %v)", fileVersion, dbVersion, dirty)
	}
	return err
}
