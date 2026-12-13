package main

import (
	"bufio"
	"bytes"
	"database/sql"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/DATA-DOG/go-sqlmock"
	"github.com/dominikschulz/vboxadm-go/internal/config"
	"github.com/dominikschulz/vboxadm-go/internal/crypto/argon2id"
	"github.com/dominikschulz/vboxadm-go/internal/store"
)

func TestProcessPassword_PreservesCase(t *testing.T) {
	cases := []struct {
		name      string
		raw       string
		wantPlain string
	}{
		{
			name:      "bare mixed-case password",
			raw:       "MySecretPass123!abc",
			wantPlain: "MySecretPass123!abc",
		},
		{
			name:      "uppercase {PLAIN} prefix",
			raw:       "{PLAIN}MixedCase_PassWord99",
			wantPlain: "MixedCase_PassWord99",
		},
		{
			name:      "lowercase {plain} prefix",
			raw:       "{plain}LowerPrefixMixedPass",
			wantPlain: "LowerPrefixMixedPass",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			hash, err := processPassword(tc.raw)
			if err != nil {
				t.Fatalf("processPassword(%q) failed: %v", tc.raw, err)
			}
			ok, err := argon2id.Validate(tc.wantPlain, hash)
			if err != nil || !ok {
				t.Fatalf("expected hash to validate exact password %q (ok=%v, err=%v)", tc.wantPlain, ok, err)
			}
			// Must NOT validate uppercased variant
			if okUpper, _ := argon2id.Validate("MYSECRETPASS123!ABC", hash); okUpper {
				t.Fatal("password was erroneously uppercased before hashing")
			}
		})
	}

	// Existing pre-hashed passwords must be returned unchanged
	existing := "{SSHA512}somesaltandhash=="
	got, err := processPassword(existing)
	if err != nil || got != existing {
		t.Fatalf("expected existing hash unchanged, got %q (err=%v)", got, err)
	}
}

func TestRunDatabaseBackup_PermissionsEnvAndNoPasswordArg(t *testing.T) {
	tmpDir := t.TempDir()
	fakeDump := filepath.Join(tmpDir, "fake-mysqldump.sh")
	script := "#!/bin/sh\n" +
		"printf 'ARGS=%s\\n' \"$*\"\n" +
		"for a in \"$@\"; do case \"$a\" in --defaults-extra-file=*) cat \"${a#--defaults-extra-file=}\" ;; esac; done\n"
	if err := os.WriteFile(fakeDump, []byte(script), 0o755); err != nil {
		t.Fatalf("WriteFile fakeDump: %v", err)
	}

	dbCfg := config.DSNConfig{
		User:     "vboxadm",
		Password: "TopSecretDbPassword!",
		Host:     "127.0.0.1",
		Port:     "3306",
		DBName:   "vboxadm",
	}

	backupPath, err := runDatabaseBackup(fakeDump, dbCfg, tmpDir)
	if err != nil {
		t.Fatalf("runDatabaseBackup failed: %v", err)
	}

	info, err := os.Stat(backupPath)
	if err != nil {
		t.Fatalf("Stat backupPath: %v", err)
	}
	if perm := info.Mode().Perm(); perm != 0o600 {
		t.Fatalf("expected 0600 permissions on backup file, got %04o", perm)
	}

	data, err := os.ReadFile(backupPath)
	if err != nil {
		t.Fatalf("ReadFile backupPath: %v", err)
	}
	content := string(data)
	if strings.Contains(content, "-p") {
		t.Fatalf("expected no -p flag on CLI args, got:\n%s", content)
	}
	if !strings.Contains(content, "--defaults-extra-file=") || !strings.Contains(content, "-- vboxadm\n") {
		t.Fatalf("unexpected CLI args in dump output:\n%s", content)
	}
	if !strings.Contains(content, `password="TopSecretDbPassword!"`) {
		t.Fatalf("expected password in defaults-extra-file, got:\n%s", content)
	}

	// Failing dump command removes temporary backup file
	failDump := filepath.Join(tmpDir, "fail-mysqldump.sh")
	if err := os.WriteFile(failDump, []byte("#!/bin/sh\nexit 1\n"), 0o755); err != nil {
		t.Fatalf("WriteFile failDump: %v", err)
	}
	failDir := t.TempDir()
	if _, err := runDatabaseBackup(failDump, dbCfg, failDir); err == nil {
		t.Fatal("expected error when dump command fails")
	}
	entries, err := os.ReadDir(failDir)
	if err != nil {
		t.Fatalf("ReadDir failDir: %v", err)
	}
	if len(entries) != 0 {
		t.Fatalf("expected failed backup file to be cleaned up, found %d entries", len(entries))
	}
}

func TestReadPasswordPrompt_NonTTYFallback(t *testing.T) {
	var out bytes.Buffer
	reader := bufio.NewReader(strings.NewReader("  S3cretCliPass!  \n"))

	pw, err := readPasswordPrompt("Enter password: ", nil, reader, &out)
	if err != nil {
		t.Fatalf("readPasswordPrompt failed: %v", err)
	}
	if pw != "S3cretCliPass!" {
		t.Fatalf("password = %q, want %q", pw, "S3cretCliPass!")
	}
	if out.String() != "Enter password: " {
		t.Fatalf("prompt output = %q, want %q", out.String(), "Enter password: ")
	}

	// Also test non-TTY *os.File fallback (pipe) without explicit bufio.Reader
	rPipe, wPipe, err := os.Pipe()
	if err != nil {
		t.Fatalf("os.Pipe: %v", err)
	}
	defer rPipe.Close()
	if _, err := wPipe.WriteString("PipedPassword99\n"); err != nil {
		t.Fatalf("WriteString: %v", err)
	}
	wPipe.Close()

	pw2, err := readPasswordPrompt("", rPipe, nil, nil)
	if err != nil {
		t.Fatalf("readPasswordPrompt pipe failed: %v", err)
	}
	if pw2 != "PipedPassword99" {
		t.Fatalf("pipe password = %q, want PipedPassword99", pw2)
	}
}

func TestImportMailboxesAndAliases_StoreAndDomainCache(t *testing.T) {
	db, mock, err := sqlmock.New()
	if err != nil {
		t.Fatalf("sqlmock.New: %v", err)
	}
	defer db.Close()
	st := store.New(db)

	// 1. importMailboxes: 2 valid rows in same domain + 1 invalid row -> domain looked up once
	mbxCSV := strings.Join([]string{
		"email,password,is_active,quota",
		"alice@example.com,{SSHA512}hash1,true,10485760",
		"bob@example.com,{SSHA512}hash2,false,20971520",
		"invalid-email,{SSHA512}hash3,true,0",
		"short,row",
	}, "\n")

	mock.ExpectQuery(regexp.QuoteMeta("SELECT id, deleted_at FROM domains WHERE name = ?")).
		WithArgs("example.com").
		WillReturnError(sql.ErrNoRows)
	mock.ExpectExec(regexp.QuoteMeta("INSERT INTO domains (name) VALUES (?)")).
		WithArgs("example.com").
		WillReturnResult(sqlmock.NewResult(7, 1))

	mock.ExpectExec(regexp.QuoteMeta("INSERT INTO mailboxes")).
		WithArgs(7, "alice", "{SSHA512}hash1", "", int64(10485760), true, false, false, false, "", "", sql.NullTime{}, sql.NullTime{}).
		WillReturnResult(sqlmock.NewResult(101, 1))
	mock.ExpectExec(regexp.QuoteMeta("INSERT INTO mailboxes")).
		WithArgs(7, "bob", "{SSHA512}hash2", "", int64(20971520), false, false, false, false, "", "", sql.NullTime{}, sql.NullTime{}).
		WillReturnResult(sqlmock.NewResult(102, 1))

	mbxCount := importMailboxes(t.Context(), st, strings.NewReader(mbxCSV))
	if mbxCount != 2 {
		t.Fatalf("importMailboxes count = %d, want 2", mbxCount)
	}

	// 2. importAliases: 2 valid rows in existing domain
	aliasCSV := strings.Join([]string{
		"email,goto,is_active",
		"info@example.com,alice@example.com,true",
		"sales@example.com,bob@example.com,1",
	}, "\n")

	mock.ExpectQuery(regexp.QuoteMeta("SELECT id, deleted_at FROM domains WHERE name = ?")).
		WithArgs("example.com").
		WillReturnRows(sqlmock.NewRows([]string{"id", "deleted_at"}).AddRow(7, nil))
	mock.ExpectExec(regexp.QuoteMeta("INSERT INTO aliases (domain_id, local_part, goto, is_active) VALUES (?, ?, ?, ?)")).
		WithArgs(7, "info", "alice@example.com", true).
		WillReturnResult(sqlmock.NewResult(201, 1))
	mock.ExpectExec(regexp.QuoteMeta("INSERT INTO aliases (domain_id, local_part, goto, is_active) VALUES (?, ?, ?, ?)")).
		WithArgs(7, "sales", "bob@example.com", true).
		WillReturnResult(sqlmock.NewResult(202, 1))

	aliasCount := importAliases(t.Context(), st, strings.NewReader(aliasCSV))
	if aliasCount != 2 {
		t.Fatalf("importAliases count = %d, want 2", aliasCount)
	}

	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatalf("unmet SQL expectations: %v", err)
	}
}

func TestParseEmailAndGenerateKey(t *testing.T) {
	local, dom, err := parseEmail("admin@example.org")
	if err != nil || local != "admin" || dom != "example.org" {
		t.Fatalf("parseEmail unexpected result: %q %q err=%v", local, dom, err)
	}
	for _, bad := range []string{"", "no-at-sign", "@domain.tld", "local@", "a@b@c"} {
		if _, _, err := parseEmail(bad); err == nil {
			t.Errorf("expected parseEmail(%q) to fail", bad)
		}
	}

	k1 := generateKey()
	k2 := generateKey()
	if len(k1) != 64 || len(k2) != 64 || k1 == k2 {
		t.Fatalf("expected unique 64-hex-char keys, got %q and %q", k1, k2)
	}
}
