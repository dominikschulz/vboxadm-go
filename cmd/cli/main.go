package main

import (
	"bufio"
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/csv"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"math/big"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	_ "github.com/golang-migrate/migrate/v4/database/mysql"
	_ "github.com/golang-migrate/migrate/v4/source/file"
	"golang.org/x/term"

	_ "github.com/go-sql-driver/mysql"
	"github.com/dominikschulz/vboxadm-go/internal/auditlog"
	"github.com/dominikschulz/vboxadm-go/internal/config"
	"github.com/dominikschulz/vboxadm-go/internal/crypto/argon2id"
	"github.com/dominikschulz/vboxadm-go/internal/database"
	"github.com/dominikschulz/vboxadm-go/internal/model"
	"github.com/dominikschulz/vboxadm-go/internal/passwordpolicy"
	"github.com/dominikschulz/vboxadm-go/internal/store"
)

func main() {
	if len(os.Args) < 2 {
		fmt.Println("Usage: vboxadm-cli <command> [options]")
		fmt.Println("Available commands: bootstrap, recover-password, generate-key, ensure-key, migrate, migrate-from-legacy, import, doctor, auth")
		os.Exit(1)
	}

	command := os.Args[1]

	// Commands that handle their own config loading / diagnostics without requiring a healthy DB up front.
	switch command {
	case "generate-key":
		fmt.Println(generateKey())
		os.Exit(0)
	case "doctor":
		os.Exit(doctorCmd(os.Args[2:], os.Stdout))
	case "auth":
		os.Exit(authCmd(os.Args[2:], os.Stdin, os.Stdout))
	}

	// Load the configuration
	cfg, err := config.FindAndLoad()
	if err != nil {
		log.Fatalf("Could not load configuration from any known location: %v", err)
	}

	// Ensure TOTP encryption key exists for commands that need it. Used by the postinst script to make sure
	// the application can start up as part of the package installation.
	if command == "ensure-key" {
		if cfg.Totp.EncryptionKey == "" {
			cfg.Totp.EncryptionKey = generateKey()
			if err := cfg.Save(); err != nil {
				log.Printf("Error saving updated config with encryption key: %v. Run 'vboxadm-cli generate-key' and set totp.encryption_key manually.", err)
			} else {
				fmt.Println("Generated new TOTP encryption key and saved to config.")
			}
		}
		os.Exit(0)
	}

	// Handle the migrate commands separately to run migrations before DB init
	switch command {
	case "migrate":
		// Run database migrations
		if err := database.RunMigrations(cfg); err != nil {
			log.Fatalf("Error running migrations: %v", err)
		}
		fmt.Println("Migrations applied successfully.")
		os.Exit(0)
	case "migrate-from-legacy":
		if err := migrateFromLegacy(cfg); err != nil {
			log.Fatalf("Error migrating from legacy system: %v", err)
		}
		os.Exit(0)
	default:
		// fall through
	}

	// Initialize the database connection
	dbConn, err := database.InitDB(cfg)
	if err != nil {
		log.Fatalf("Error initializing database: %v", err)
	}

	st := store.New(dbConn)
	logger := auditlog.NewWithStore(st)

	exitCode := 0
	switch command {
	case "bootstrap":
		bootstrap(cfg, st)
	case "recover-password":
		recoverPassword(cfg, st, logger)
	case "import":
		importCmd(st)
	case "generate-test-data":
		generateTestData(st)
	default:
		fmt.Printf("Unknown command: %s\n", command)
		exitCode = 1
	}
	_ = dbConn.Close()
	if exitCode != 0 {
		os.Exit(exitCode)
	}
}

// readPasswordPrompt prompts for a password without echoing characters when in is an interactive TTY,
// falling back to line-buffered input when stdin is piped or non-interactive.
func readPasswordPrompt(prompt string, in *os.File, fallbackReader *bufio.Reader, out io.Writer) (string, error) {
	if out != nil {
		_, _ = fmt.Fprint(out, prompt)
	}
	if in != nil && term.IsTerminal(int(in.Fd())) {
		pwBytes, err := term.ReadPassword(int(in.Fd()))
		if out != nil {
			_, _ = fmt.Fprintln(out)
		}
		if err != nil {
			return "", err
		}
		return strings.TrimSpace(string(pwBytes)), nil
	}
	if fallbackReader == nil {
		fallbackReader = bufio.NewReader(in)
	}
	line, err := fallbackReader.ReadString('\n')
	if err != nil && !errors.Is(err, io.EOF) {
		return "", err
	}
	return strings.TrimSpace(line), nil
}

// importCmd handles the logic for the 'import' subcommand.
func importCmd(st store.Store) {
	importFlags := flag.NewFlagSet("import", flag.ExitOnError)
	importType := importFlags.String("type", "", "Type of import: 'mailboxes' or 'aliases' (required)")
	if err := importFlags.Parse(os.Args[2:]); err != nil {
		log.Fatalf("Error parsing import flags: %v", err)
	}

	if *importType == "" {
		log.Fatal("Error: -type flag is required ('mailboxes' or 'aliases')")
	}

	if importFlags.NArg() != 1 {
		log.Fatal("Error: Please specify the path to the CSV file.")
	}
	filePath := importFlags.Arg(0)

	file, err := os.Open(filePath)
	if err != nil {
		log.Fatalf("Error opening file '%s': %v", filePath, err)
	}

	switch *importType {
	case "mailboxes":
		importMailboxes(context.Background(), st, file)
	case "aliases":
		importAliases(context.Background(), st, file)
	default:
		_ = file.Close()
		log.Fatalf("Error: Invalid import type '%s'. Use 'mailboxes' or 'aliases'.", *importType)
	}
	_ = file.Close()
}

// importMailboxes reads a CSV file and creates mailbox users.
func importMailboxes(ctx context.Context, st store.Store, r io.Reader) int {
	reader := csv.NewReader(r)

	domainCache := make(map[string]int)
	count := 0

	// Skip header row
	_, err := reader.Read()
	if err != nil {
		if errors.Is(err, io.EOF) {
			log.Println("CSV file is empty.")
			return 0
		}
		log.Fatalf("Could not read header row: %v", err)
	}

	for {
		record, err := reader.Read()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			log.Printf("Error reading CSV record: %v", err)
			continue
		}

		if len(record) < 4 {
			log.Printf("Skipping invalid CSV record (expected 4 columns, got %d)", len(record))
			continue
		}

		email, rawPassword, isActiveStr, quotaStr := record[0], record[1], record[2], record[3]

		localPart, domainName, err := parseEmail(email)
		if err != nil {
			log.Printf("Skipping invalid email '%s': %v", email, err)
			continue
		}

		domainID, err := getOrCreateDomain(ctx, st, domainCache, domainName)
		if err != nil {
			log.Printf("Skipping user '%s' due to domain error: %v", email, err)
			continue
		}

		hashedPassword, err := processPassword(rawPassword)
		if err != nil {
			log.Printf("Skipping user '%s' due to password processing error: %v", email, err)
			continue
		}

		isActive, _ := strconv.ParseBool(isActiveStr)
		quota, _ := strconv.ParseInt(quotaStr, 10, 64)

		_, err = st.CreateMailbox(ctx, store.MailboxCreateParams{
			DomainID:     domainID,
			LocalPart:    localPart,
			PasswordHash: hashedPassword,
			Name:         "",
			Quota:        quota,
			IsActive:     isActive,
		})
		if err != nil {
			log.Printf("Failed to import mailbox '%s': %v", email, err)
		} else {
			fmt.Printf("Successfully imported mailbox: %s\n", email)
			count++
		}
	}
	fmt.Printf("\nImport complete. %d mailboxes imported.\n", count)
	return count
}

// importAliases reads a CSV file and creates aliases.
func importAliases(ctx context.Context, st store.Store, r io.Reader) int {
	reader := csv.NewReader(r)
	domainCache := make(map[string]int)
	count := 0

	// Skip header row
	_, err := reader.Read()
	if err != nil {
		if errors.Is(err, io.EOF) {
			log.Println("CSV file is empty.")
			return 0
		}
		log.Fatalf("Could not read header row: %v", err)
	}

	for {
		record, err := reader.Read()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			log.Printf("Error reading CSV record: %v", err)
			continue
		}

		if len(record) < 3 {
			log.Printf("Skipping invalid record: %v", record)
			continue
		}
		email, gotoAddr, isActiveStr := record[0], record[1], record[2]

		localPart, domainName, err := parseEmail(email)
		if err != nil {
			log.Printf("Skipping invalid email '%s': %v", email, err)
			continue
		}

		domainID, err := getOrCreateDomain(ctx, st, domainCache, domainName)
		if err != nil {
			log.Printf("Skipping alias '%s' due to domain error: %v", email, err)
			continue
		}

		isActive, _ := strconv.ParseBool(isActiveStr)

		_, err = st.CreateAlias(ctx, domainID, localPart, gotoAddr, isActive)
		if err != nil {
			log.Printf("Failed to import alias '%s': %v", email, err)
		} else {
			fmt.Printf("Successfully imported alias: %s -> %s\n", email, gotoAddr)
			count++
		}
	}
	fmt.Printf("\nImport complete. %d aliases imported.\n", count)
	return count
}

// --- Helper Functions ---

// getOrCreateDomain finds a domain by name or creates it if it doesn't exist.
// It uses a local cache to avoid redundant database queries during a single import.
func getOrCreateDomain(ctx context.Context, st store.DomainStore, cache map[string]int, domainName string) (int, error) {
	if id, ok := cache[domainName]; ok {
		return id, nil
	}

	id, created, err := st.GetOrCreateDomainByName(ctx, domainName)
	if err != nil {
		return 0, err
	}
	if created {
		fmt.Printf("Domain '%s' not found, creating it.\n", domainName)
	}
	cache[domainName] = id
	return id, nil
}

// processPassword hashes a password if it's plaintext or returns an existing hash.
func processPassword(password string) (string, error) {
	prefixes := []string{"{ARGON2ID}", "{SSHA512}", "{SSHA256}", "{SSHA}", "{MD5-CRYPT}"}
	upper := strings.ToUpper(password)
	for _, p := range prefixes {
		if strings.HasPrefix(upper, p) {
			return password, nil // Return existing hash as-is
		}
	}
	// If it has {PLAIN} prefix (case-insensitive) or no prefix, strip {PLAIN} without altering password case.
	plainPassword := password
	const plainPrefix = "{PLAIN}"
	if len(password) >= len(plainPrefix) && strings.EqualFold(password[:len(plainPrefix)], plainPrefix) {
		plainPassword = password[len(plainPrefix):]
	}
	return argon2id.Generate(plainPassword, 0)
}

// parseEmail splits an email into its local and domain parts and validates both.
func parseEmail(email string) (string, string, error) {
	parts := strings.Split(email, "@")
	if len(parts) != 2 || parts[0] == "" || parts[1] == "" {
		return "", "", errors.New("invalid format")
	}
	if err := model.ValidateLocalPart(parts[0]); err != nil {
		return "", "", err
	}
	if err := model.ValidateDomainName(parts[1]); err != nil {
		return "", "", err
	}
	return parts[0], parts[1], nil
}

// generateKey creates and returns a new 32-byte hex-encoded key.
func generateKey() string {
	key := make([]byte, 32) // 32 bytes = 256 bits

	if _, err := rand.Read(key); err != nil {
		log.Fatalf("Error generating random key: %v", err)
	}

	return hex.EncodeToString(key)
}

func bootstrap(cfg *config.Config, st store.Store) {
	ctx := context.Background()

	if err := cfg.IsValid(); err != nil {
		cfg.Totp.EncryptionKey = generateKey()
		if err := cfg.Save(); err != nil {
			log.Printf("Error saving updated config with encryption key: %v. Run 'vboxadm-cli generate-key' and set totp.encryption_key manually.", err)
		} else {
			fmt.Println("Generated new TOTP encryption key and saved to config.")
		}
	}

	// Check if there are any site admins
	count, err := st.CountSiteAdmins(ctx)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		log.Fatalf("Error checking for site admins: %v", err)
	}

	if count > 0 {
		fmt.Println("Site admin already exists.")
		return
	}

	// Get the details for the first site admin
	reader := bufio.NewReader(os.Stdin)

	fmt.Print("Enter email: ")
	email, _ := reader.ReadString('\n')
	email = strings.TrimSpace(email)
	localPart, domain, err := parseEmail(email)
	if err != nil {
		log.Fatalf("Invalid email address %q: %v", email, err)
	}

	password, err := readPasswordPrompt("Enter password: ", os.Stdin, reader, os.Stdout)
	if err != nil {
		log.Fatalf("Error reading password: %v", err)
	}
	if password == "" {
		log.Fatal("Password must not be empty.")
	}

	domainID, _, err := st.GetOrCreateDomainByName(ctx, domain)
	if err != nil {
		log.Fatalf("Error creating domain: %v", err)
	}

	// Hash the password using Argon2id
	hashedPassword, err := argon2id.Generate(password, 0)
	if err != nil {
		log.Fatalf("Error generating password hash: %v", err)
	}

	// Create the site admin
	_, err = st.CreateMailbox(ctx, store.MailboxCreateParams{
		DomainID:     domainID,
		LocalPart:    localPart,
		PasswordHash: hashedPassword,
		Name:         "Site Admin",
		Quota:        25 * 1024 * 1024,
		IsActive:     true,
		IsSiteAdmin:  true,
	})
	if err != nil {
		log.Fatalf("Error creating site admin: %v", err)
	}

	fmt.Println("Site admin created successfully.")
}

func recoverPassword(cfg *config.Config, st store.Store, logger *auditlog.Logger) {
	ctx := context.Background()
	reader := bufio.NewReader(os.Stdin)

	fmt.Print("Enter email: ")
	email, _ := reader.ReadString('\n')
	email = strings.TrimSpace(email)
	localPart, domain, err := parseEmail(email)
	if err != nil {
		log.Fatalf("Invalid email address %q: %v", email, err)
	}

	password, err := readPasswordPrompt("Enter new password: ", os.Stdin, reader, os.Stdout)
	if err != nil {
		log.Fatalf("Error reading password: %v", err)
	}
	if password == "" {
		log.Fatal("Password must not be empty.")
	}
	if cfg != nil {
		if v := passwordpolicy.Validate(cfg.Auth.PasswordPolicy, password, localPart, domain); v != nil {
			log.Fatalf("Password does not meet policy: %s", v.Msg)
		}
	}

	// Hash the new password using Argon2id
	hashedPassword, err := argon2id.Generate(password, 0)
	if err != nil {
		log.Fatalf("Error generating password hash: %v", err)
	}

	rowsAffected, err := st.UpdateMailboxPasswordByEmail(ctx, localPart, domain, hashedPassword)
	if err != nil {
		log.Fatalf("Error updating password: %v", err)
	}

	if rowsAffected == 0 {
		fmt.Println("No such user found.")
		return
	}
	if mb, err := st.GetDovecotAuthMailbox(ctx, localPart, domain); err == nil {
		_ = st.DeleteOAuthTokensByMailbox(ctx, mb.MailboxID)
	}
	logger.Log(ctx, "recover-password", "mailbox", 0, "", email)

	fmt.Println("Password updated successfully.")
}

// --- Test Data Generation ---

const (
	maxDomains   = 25
	maxMailboxes = 150
	maxAliases   = 150
	charset      = "abcdefghijklmnopqrstuvwxyz"
)

func cryptoRandIntn(n int) int {
	if n <= 1 {
		return 0
	}
	v, err := rand.Int(rand.Reader, big.NewInt(int64(n)))
	if err != nil {
		return 0
	}
	return int(v.Int64())
}

// generateTestData orchestrates the creation of random test data.
func generateTestData(st store.Store) {
	ctx := context.Background()
	fmt.Println("Generating test data...")

	domainIDs := generateDomains(ctx, st, cryptoRandIntn(maxDomains-1)+1)
	fmt.Printf("-> Generated %d domains.\n", len(domainIDs))

	if err := generateMailboxes(ctx, st, domainIDs, cryptoRandIntn(maxMailboxes-1)+1); err != nil {
		log.Fatalf("Failed to generate mailboxes: %v", err)
	}

	generateAliases(ctx, st, domainIDs, cryptoRandIntn(maxAliases-1)+1)

	fmt.Println("\nTest data generation complete.")
}

// generateDomains creates a random number of domains.
func generateDomains(ctx context.Context, st store.DomainStore, count int) []int {
	var ids []int
	for range count {
		name := randomString(10) + ".test"
		id, err := st.CreateDomain(ctx, name, true, false)
		if err != nil {
			log.Printf("Warning: could not create domain '%s': %v\n", name, err)
			continue
		}
		ids = append(ids, id)
	}
	return ids
}

// generateMailboxes creates a random number of mailboxes across the given domains.
func generateMailboxes(ctx context.Context, st store.MailboxStore, domainIDs []int, count int) error {
	if len(domainIDs) == 0 {
		fmt.Println("No domains to create mailboxes in, skipping.")
		return nil
	}
	fmt.Printf("-> Generating %d mailboxes...\n", count)
	for range count {
		domainID := domainIDs[cryptoRandIntn(len(domainIDs))]
		localPart := randomString(8)
		first := randomString(5)
		last := randomString(7)
		fullName := strings.ToUpper(first[:1]) + first[1:] + " " + strings.ToUpper(last[:1]) + last[1:]
		password, err := argon2id.Generate(randomString(12), 0)
		if err != nil {
			return err
		}

		_, err = st.CreateMailbox(ctx, store.MailboxCreateParams{
			DomainID:     domainID,
			LocalPart:    localPart,
			PasswordHash: password,
			Name:         fullName,
			Quota:        50 * 1024 * 1024,
			IsActive:     true,
		})
		if err != nil {
			log.Printf("Warning: could not create mailbox '%s': %v\n", localPart, err)
		}
	}
	return nil
}

// generateAliases creates a random number of aliases across the given domains.
func generateAliases(ctx context.Context, st store.AliasStore, domainIDs []int, count int) {
	if len(domainIDs) == 0 {
		fmt.Println("No domains to create aliases in, skipping.")
		return
	}
	fmt.Printf("-> Generating %d aliases...\n", count)
	for range count {
		domainID := domainIDs[cryptoRandIntn(len(domainIDs))]
		localPart := randomString(8)
		gotoAddr := randomString(10) + "@example.net"

		_, err := st.CreateAlias(ctx, domainID, localPart, gotoAddr, true)
		if err != nil {
			log.Printf("Warning: could not create alias '%s': %v\n", localPart, err)
		}
	}
}

// randomString generates a random string of a given length from charset.
func randomString(length int) string {
	b := make([]byte, length)
	for i := range b {
		b[i] = charset[cryptoRandIntn(len(charset))]
	}
	return string(b)
}

// runDatabaseBackup runs mysqldump/mariadb-dump into a newly created 0600 file inside backupDir,
// passing database credentials via a temporary 0600 --defaults-extra-file (removed immediately after).
func runDatabaseBackup(dumpTool string, dbCfg config.DSNConfig, backupDir string) (string, error) {
	if backupDir == "" {
		backupDir = os.TempDir()
	}
	pattern := fmt.Sprintf("vboxadm-backup-%s-*.sql", time.Now().Format("20060102150405"))
	backupFile, err := os.CreateTemp(backupDir, pattern)
	if err != nil {
		return "", fmt.Errorf("could not create backup file: %w", err)
	}
	backupFilename := backupFile.Name()
	if err := backupFile.Chmod(0o600); err != nil {
		backupFile.Close()
		os.Remove(backupFilename)
		return "", fmt.Errorf("could not set 0600 permissions on backup file: %w", err)
	}

	cnfFile, err := os.CreateTemp(backupDir, ".vboxadm-mycnf-*.cnf")
	if err != nil {
		backupFile.Close()
		os.Remove(backupFilename)
		return "", fmt.Errorf("could not create temporary defaults file: %w", err)
	}
	cnfPath := cnfFile.Name()
	defer os.Remove(cnfPath)
	if err := cnfFile.Chmod(0o600); err != nil {
		cnfFile.Close()
		backupFile.Close()
		os.Remove(backupFilename)
		return "", fmt.Errorf("could not set 0600 permissions on defaults file: %w", err)
	}
	esc := func(s string) string {
		s = strings.ReplaceAll(s, `\`, `\\`)
		s = strings.ReplaceAll(s, `"`, `\"`)
		return strings.NewReplacer("\r", "", "\n", "").Replace(s)
	}
	cnfContent := fmt.Sprintf("[client]\nuser=\"%s\"\npassword=\"%s\"\nhost=\"%s\"\nport=%s\n",
		esc(dbCfg.User), esc(dbCfg.Password), esc(dbCfg.Host), esc(dbCfg.Port))
	if _, err := cnfFile.WriteString(cnfContent); err != nil {
		cnfFile.Close()
		backupFile.Close()
		os.Remove(backupFilename)
		return "", fmt.Errorf("could not write defaults file: %w", err)
	}
	if err := cnfFile.Close(); err != nil {
		backupFile.Close()
		os.Remove(backupFilename)
		return "", fmt.Errorf("could not close defaults file: %w", err)
	}

	args := []string{
		"--defaults-extra-file=" + cnfPath,
		"--",
		dbCfg.DBName,
	}
	cmd := exec.CommandContext(context.Background(), dumpTool, args...)
	cmd.Stdout = backupFile
	cmd.Stderr = os.Stderr

	runErr := cmd.Run()
	closeErr := backupFile.Close()
	if runErr != nil {
		os.Remove(backupFilename)
		return "", fmt.Errorf("failed to create database backup: %w", runErr)
	}
	if closeErr != nil {
		return "", fmt.Errorf("failed to close backup file: %w", closeErr)
	}
	return backupFilename, nil
}

// migrateFromLegacy handles migration from a legacy system.
// It will first take a backup of the current database using mysqldump or mariadb-dump.
// If it can't find either tool, it will abort the migration, ask the user to create a backup manually and try again using the --force flag.
// If the --force flag is provided, it will ignore the backup error and proceed with the migration.
// After the backup it will read the from-vboxadm-legacy.sql from the sql directory and execute the statements using
// the provided database connection.
func migrateFromLegacy(cfg *config.Config) error {
	fmt.Println("Starting migration from legacy system...")

	// 1. Parse flags
	migrateFlags := flag.NewFlagSet("migrate-from-legacy", flag.ExitOnError)
	force := migrateFlags.Bool("force", false, "Force migration without creating a database backup.")
	if err := migrateFlags.Parse(os.Args[2:]); err != nil {
		return fmt.Errorf("parsing migrate-from-legacy flags: %w", err)
	}

	// 2. Handle backup
	dumpTool, err := exec.LookPath("mariadb-dump")
	if err != nil {
		dumpTool, err = exec.LookPath("mysqldump")
	}
	if err != nil {
		if !*force {
			return errors.New("`mysqldump` or `mariadb-dump` not found in PATH; please create a manual backup of your database and re-run with --force")
		}
	} else {
		fmt.Printf("Found '%s', creating secure 0600 database backup...\n", dumpTool)
		backupFilename, err := runDatabaseBackup(dumpTool, cfg.Database, os.TempDir())
		if err != nil {
			return fmt.Errorf("creating database backup: %w", err)
		}
		fmt.Printf("Backup created successfully: %s\n", backupFilename)
	}

	// Initialize the database connection
	dbConn, err := sql.Open("mysql", cfg.Database.DSN()+"&multiStatements=true")
	if err != nil {
		return fmt.Errorf("opening database: %w", err)
	}
	defer dbConn.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if err = dbConn.PingContext(ctx); err != nil {
		return fmt.Errorf("pinging database: %w", err)
	}

	// 3. Read and execute migration SQL
	sqlFile := "sql/from-vboxadm-legacy.sql"
	if cfg.Database.Migrations != "" {
		sqlFile = filepath.Join(cfg.Database.Migrations, "..", "from-vboxadm-legacy.sql")
	}
	fmt.Printf("Reading migration script: %s\n", sqlFile)
	sqlBytes, err := os.ReadFile(sqlFile)
	if err != nil {
		return fmt.Errorf("reading migration file '%s': %w", sqlFile, err)
	}

	fmt.Println("Executing migration script...")
	_, err = dbConn.ExecContext(ctx, string(sqlBytes))
	if err != nil {
		return fmt.Errorf("executing migration script: %w", err)
	}

	// Run migrations after legacy migration, to ensure the schema is up to date.
	if err := database.RunMigrations(cfg); err != nil {
		return fmt.Errorf("running migrations: %w", err)
	}
	fmt.Println("Migrations applied successfully.")

	fmt.Println("\nMigration from legacy system completed successfully.")
	return nil
}
