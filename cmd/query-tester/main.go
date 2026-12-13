// cmd/query-tester/main.go
package main

import (
	"bufio"
	"context"
	"database/sql"
	"errors"
	"flag"
	"fmt"
	"io/fs"
	"log"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	_ "github.com/go-sql-driver/mysql"
	"github.com/golang-migrate/migrate/v4"
	_ "github.com/golang-migrate/migrate/v4/database/mysql"
	_ "github.com/golang-migrate/migrate/v4/source/file"
	"github.com/testcontainers/testcontainers-go"
	"github.com/testcontainers/testcontainers-go/modules/mariadb"
	"github.com/testcontainers/testcontainers-go/wait"
)

var verbose bool

// These are the dummy values for Postfix/Dovecot placeholders (%s, %u, %n, %d, %w)
var queryReplacer = strings.NewReplacer(
	"%s", "imap",
	"%u", "user@example.com",
	"%n", "user",
	"%d", "example.com",
	"%w", "app_abcd1234_secretvalue",
)

// queryStartRegex matches lines that begin a query (e.g., "query =")
// It's case-insensitive and ignores leading whitespace.
var queryStartRegex = regexp.MustCompile(`(?i)^\s*(\w+_query|query)\s*=\s*`)

// dovecotCommentRegex now ONLY matches the /* ... */ comment.
var dovecotCommentRegex = regexp.MustCompile(`/\*.*?\*/`)

// ExtractQueries walks the rootDir, parses config files, and returns a list of queries.
func ExtractQueries(rootDir string) ([]string, error) {
	var queries []string

	err := filepath.WalkDir(rootDir, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			return nil
		}

		// Only parse .cf and .conf files
		ext := filepath.Ext(path)
		if ext != ".cf" && ext != ".conf" {
			return nil
		}

		fileQueries, err := parseFile(path)
		if err != nil {
			return fmt.Errorf("failed to parse %s: %w", path, err)
		}
		for _, q := range fileQueries {
			if q != "" {
				if verbose {
					log.Printf("Extracted query from %s: %s", path, q)
				}
				queries = append(queries, q)
			}
		}
		return nil
	})

	return queries, err
}

// parseFile reads a single config file and extracts queries using a new state machine.
func parseFile(path string) ([]string, error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer file.Close()

	var queries []string
	var currentQuery strings.Builder
	inQuery := false

	scanner := bufio.NewScanner(file)
	for scanner.Scan() {
		line := scanner.Text()
		trimmedLine := strings.TrimSpace(line)
		isIndented := line != "" && (line[0] == ' ' || line[0] == '\t')

		// Check if this line starts a new query
		matchLoc := queryStartRegex.FindStringIndex(line)

		if matchLoc != nil {
			// A new query starts. First, save the previous query (if any).
			if inQuery && currentQuery.Len() > 0 {
				queries = append(queries, strings.TrimSpace(currentQuery.String()))
			}
			currentQuery.Reset()
			inQuery = true

			// Get the start of the query from this line
			queryPart := line[matchLoc[1]:]
			queryPart = dovecotCommentRegex.ReplaceAllString(queryPart, "")
			queryPart = strings.TrimSpace(queryPart)

			if before, ok := strings.CutSuffix(queryPart, `\`); ok {
				// Dovecot-style multi-line start
				currentQuery.WriteString(before)
				currentQuery.WriteString(" ")
			} else {
				// Postfix-style or single-line
				currentQuery.WriteString(queryPart)
				currentQuery.WriteString(" ")
			}
		} else if inQuery {
			// We are already in a query
			isDovecotContinue := strings.HasSuffix(trimmedLine, `\`)

			switch {
			case isDovecotContinue:
				// This is a Dovecot-style continuation line
				currentQuery.WriteString(strings.TrimSuffix(trimmedLine, `\`))
				currentQuery.WriteString(" ")
			case isIndented:
				// This is a Postfix-style continuation line
				currentQuery.WriteString(trimmedLine)
				currentQuery.WriteString(" ")
			default:
				// Line is not indented and not a Dovecot-continue.
				// This means the previous query has ended.
				if currentQuery.Len() > 0 {
					queries = append(queries, strings.TrimSpace(currentQuery.String()))
				}
				currentQuery.Reset()
				inQuery = false
			}
		}
		// If inQuery is false and it's not a new query line, we do nothing.
	}

	// After the loop, flush the last query if we were in one.
	if inQuery && currentQuery.Len() > 0 {
		queries = append(queries, strings.TrimSpace(currentQuery.String()))
	}

	return queries, scanner.Err()
}

func explainQuery(ctx context.Context, db *sql.DB, finalQuery string) error {
	rows, err := db.QueryContext(ctx, finalQuery)
	if err != nil {
		return err
	}
	defer rows.Close()
	return rows.Err()
}

func main() {
	if err := run(); err != nil {
		log.Fatal(err)
	}
}

func run() error {
	flag.BoolVar(&verbose, "verbose", false, "enable verbose logging")
	flag.Parse()

	ctx := context.Background()
	log.Println("Starting integration query test...")

	// 1. Start MariaDB Container
	log.Println("Starting MariaDB 10.11 container...")
	mariaContainer, err := mariadb.Run(ctx,
		"mariadb:10.11",
		mariadb.WithDatabase("vboxadm_test"),
		mariadb.WithUsername("test"),
		mariadb.WithPassword("test"),
		testcontainers.WithWaitStrategy(
			wait.ForLog("mariadbd: ready for connections.").
				WithStartupTimeout(60*time.Second),
		),
	)
	if err != nil {
		return fmt.Errorf("failed to start MariaDB container: %w", err)
	}
	defer func() {
		if err := testcontainers.TerminateContainer(mariaContainer); err != nil {
			log.Printf("Failed to terminate container: %v", err)
		}
	}()

	// Get the dynamic DSN for the container
	dsn, err := mariaContainer.ConnectionString(ctx, "multiStatements=true&tls=false")
	if err != nil {
		return fmt.Errorf("failed to get DSN: %w", err)
	}
	log.Printf("MariaDB container started. DSN: %s", dsn)
	time.Sleep(10 * time.Second) // Wait a bit for DB to be fully ready
	// DSN from testcontainers includes driver, strip it for 'migrate'
	migrateDSN := strings.TrimPrefix(dsn, "mysql://")

	// 2. Run Migrations
	log.Println("Running database migrations...")
	migrationsPath, _ := filepath.Abs("sql/migrations")
	m, err := migrate.New("file://"+migrationsPath, "mysql://"+migrateDSN)
	if err != nil {
		return fmt.Errorf("could not create migrate instance: %w", err)
	}
	if err := m.Up(); err != nil && !errors.Is(err, migrate.ErrNoChange) {
		return fmt.Errorf("migration failed: %w", err)
	}
	log.Println("Migrations applied successfully.")

	// 3. Parse Queries
	log.Println("Parsing queries from docs/ ...")
	queries, err := ExtractQueries("docs")
	if err != nil {
		return fmt.Errorf("failed to parse queries: %w", err)
	}
	log.Printf("Found %d queries to test.", len(queries))

	// 4. Execute Queries
	log.Println("Connecting to test DB and executing queries...")
	// Connect with standard driver (no multiStatements needed)
	dbDSN, _ := mariaContainer.ConnectionString(ctx, "tls=false")
	db, err := sql.Open("mysql", dbDSN)
	if err != nil {
		return fmt.Errorf("failed to connect to test DB: %w", err)
	}
	defer db.Close()

	var failures int
	for i, q := range queries {
		// Replace Postfix/Dovecot placeholders
		testQuery := queryReplacer.Replace(q)

		if strings.TrimSpace(testQuery) == "" {
			log.Printf("--- SKIP: Query #%d is empty after replacements.", i+1)
			continue
		}

		// CRITICAL: Prepend EXPLAIN to check syntax without executing.
		// This validates syntax, tables, and columns.
		finalQuery := "EXPLAIN " + testQuery

		if err := explainQuery(ctx, db, finalQuery); err != nil {
			log.Printf("--- FAIL: Query #%d", i+1)
			log.Printf("    Error: %v", err)
			log.Printf("    Query: %s", testQuery)
			failures++
		} else if verbose {
			log.Printf("--- PASS: Query #%d", i+1)
			log.Printf("    Query: %s", testQuery)
		}
	}

	// 5. Report Result
	if failures > 0 {
		return fmt.Errorf("TEST FAILED: %d of %d queries failed syntax check", failures, len(queries))
	}

	log.Println("\nTEST SUCCESS: All queries passed syntax check.")
	return nil
}
