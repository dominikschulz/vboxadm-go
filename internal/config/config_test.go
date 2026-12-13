package config

import (
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/go-sql-driver/mysql"
)

func TestDSNFunctions(t *testing.T) {
	c := DSNConfig{
		User:     "user",
		Password: "p@ss/w?rd:1",
		Host:     "db.example",
		Port:     "3306",
		DBName:   "mydb",
	}

	got := c.DSN()
	parsed, err := mysql.ParseDSN(got)
	if err != nil {
		t.Fatalf("ParseDSN(%q) failed: %v", got, err)
	}
	if parsed.User != "user" || parsed.Passwd != "p@ss/w?rd:1" || parsed.Addr != "db.example:3306" || parsed.DBName != "mydb" || !parsed.ParseTime {
		t.Fatalf("unexpected parsed DSN: %+v", parsed)
	}

	gotM := c.DSNMigrate()
	if !strings.HasPrefix(gotM, "mysql://") {
		t.Fatalf("DSNMigrate() = %q, want mysql:// prefix", gotM)
	}
	parsedM, err := mysql.ParseDSN(strings.TrimPrefix(gotM, "mysql://"))
	if err != nil {
		t.Fatalf("ParseDSN(DSNMigrate) failed: %v", err)
	}
	if parsedM.Passwd != "p@ss/w?rd:1" || !parsedM.MultiStatements {
		t.Fatalf("unexpected parsed DSNMigrate: %+v", parsedM)
	}
}

func writeTempFile(t *testing.T, content string) string {
	t.Helper()
	f, err := os.CreateTemp(t.TempDir(), "config_test_*.yaml")
	if err != nil {
		t.Fatalf("failed to create temp file: %v", err)
	}
	path := f.Name()
	f.Close()
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatalf("failed to write temp file: %v", err)
	}
	return path
}

func TestLoad_ErrorsAndValid(t *testing.T) {
	// 1) Missing file
	if _, err := Load(filepath.Join(t.TempDir(), "no_such_file.yaml")); err == nil {
		t.Fatalf("expected error when loading non-existent file")
	}

	// 2) Missing encryption_key
	yamlMissingKey := `
server:
  addr: ":8080"
totp:
  # encryption_key missing
`
	path := writeTempFile(t, yamlMissingKey)
	defer os.Remove(path)

	cfg, err := Load(path)
	if err != nil {
		t.Fatalf("Load returned unexpected error: %v", err)
	}
	if err := cfg.IsValid(); err == nil {
		t.Fatalf("expected error when encryption_key is missing")
	}

	// 3) Invalid length encryption_key
	yamlBadLen := `
totp:
  encryption_key: "abcd"
`
	path2 := writeTempFile(t, yamlBadLen)
	defer os.Remove(path2)
	cfg, err = Load(path2)
	if err != nil {
		t.Fatalf("Load returned unexpected error: %v", err)
	}
	if err := cfg.IsValid(); err == nil {
		t.Fatalf("expected error when encryption_key has wrong length")
	}

	// 4) Non-hex encryption_key with correct length
	nonHex := make([]byte, 32)
	for i := range nonHex {
		nonHex[i] = 'z' // 'z' is not valid hex
	}
	yamlNonHex := `totp:
  encryption_key: "` + string(nonHex) + `"
`
	path3 := writeTempFile(t, yamlNonHex)
	defer os.Remove(path3)
	cfg, err = Load(path3)
	if err != nil {
		t.Fatalf("Load returned unexpected error: %v", err)
	}
	if err := cfg.IsValid(); err == nil {
		t.Fatalf("expected error when encryption_key is not valid hex")
	}

	// 5) Valid configuration
	okKeyBytes := make([]byte, 32)
	for i := range okKeyBytes {
		okKeyBytes[i] = byte(i)
	}
	okKey := hex.EncodeToString(okKeyBytes) // 64 hex chars
	yamlValid := `
server:
  addr: ":8080"
database:
  user: "u"
  password: "p"
  host: "h"
  port: "3306"
  dbname: "db"
totp:
  encryption_key: "` + okKey + `"
`
	path4 := writeTempFile(t, yamlValid)
	defer os.Remove(path4)

	cfg, err = Load(path4)
	if err != nil {
		t.Fatalf("Load returned unexpected error for valid config: %v", err)
	}
	if cfg.Totp.EncryptionKey != okKey {
		t.Fatalf("encryption_key mismatch: got %q want %q", cfg.Totp.EncryptionKey, okKey)
	}
	if cfg.Database.User != "u" || cfg.Database.DBName != "db" {
		t.Fatalf("parsed config fields incorrect: %+v", cfg.Database)
	}
}

func TestPhase4ConfigValidationAndHelpers(t *testing.T) {
	validKey := hex.EncodeToString(make([]byte, 32))
	baseValid := func() Config {
		var c Config
		c.Totp.EncryptionKey = validKey
		return c
	}

	// 1. WebAuthn validation
	c := baseValid()
	c.WebAuthn.Enabled = true
	if err := c.IsValid(); err == nil {
		t.Fatal("expected error when webauthn.enabled is true without rp_id")
	}
	c.WebAuthn.RPID = "mail.example.com"
	if err := c.IsValid(); err == nil {
		t.Fatal("expected error when webauthn.enabled is true without rp_origins")
	}
	c.WebAuthn.RPOrigins = []string{"not-a-valid-origin"}
	if err := c.IsValid(); err == nil {
		t.Fatal("expected error for invalid webauthn rp_origin")
	}
	c.WebAuthn.RPOrigins = []string{"https://mail.example.com"}
	if err := c.IsValid(); err != nil {
		t.Fatalf("expected valid WebAuthn config, got: %v", err)
	}

	// 2. Webmail URL formatting and scheme safety
	c = baseValid()
	c.Webmail.Enabled = true
	c.Webmail.URL = "javascript:alert(1)"
	if err := c.IsValid(); err == nil {
		t.Fatal("expected unsafe javascript: webmail URL to fail IsValid")
	}
	if got := c.WebmailURLFor("alice@example.com"); got != "" {
		t.Fatalf("expected empty WebmailURLFor for unsafe URL, got %q", got)
	}

	c.Webmail.URL = "https://webmail.example.com/?_user={email}&local={local_part}&dom={domain}"
	if err := c.IsValid(); err != nil {
		t.Fatalf("expected valid https webmail URL, got: %v", err)
	}
	wantURL := "https://webmail.example.com/?_user=alice%2Btag%40example.com&local=alice%2Btag&dom=example.com"
	if got := c.WebmailURLFor("alice+tag@example.com"); got != wantURL {
		t.Fatalf("WebmailURLFor = %q, want %q", got, wantURL)
	}
	if !c.WebmailOpenInNewTab() {
		t.Fatal("expected WebmailOpenInNewTab to default to true")
	}
	f := false
	c.Webmail.OpenInNewTab = &f
	if c.WebmailOpenInNewTab() {
		t.Fatal("expected WebmailOpenInNewTab false when explicitly false")
	}

	// 3. i18n default_locale validation
	c = baseValid()
	c.I18n.DefaultLocale = "fr"
	if err := c.IsValid(); err == nil {
		t.Fatal("expected error for unsupported i18n.default_locale 'fr'")
	}
	c.I18n.DefaultLocale = "de"
	if err := c.IsValid(); err != nil || c.DefaultLocale() != "de" {
		t.Fatalf("expected valid 'de' locale, got err=%v locale=%q", err, c.DefaultLocale())
	}

	// 4. AI assistant config validation
	c = baseValid()
	c.AI.Enabled = true
	c.AI.Provider = "openai"
	if err := c.IsValid(); err == nil {
		t.Fatal("expected error when ai.provider=openai without base_url")
	}
	c.AI.BaseURL = "https://api.openai.com/v1"
	if err := c.IsValid(); err != nil {
		t.Fatalf("expected valid openai config, got: %v", err)
	}
	c.AI.Provider = "unknown"
	if err := c.IsValid(); err == nil {
		t.Fatal("expected error for unknown ai.provider")
	}

	// 5. HasCustomAuthzSubject (exact email, *@domain wildcard, multi_domain_admins)
	c = baseValid()
	c.Authz.RoleBindings = map[string][]string{
		"auditor":  {"audit@example.com"},
		"helpdesk": {"*@support.example.com"},
	}
	c.Authz.MultiDomainAdmins = map[string][]string{
		"ops@example.com": {"example.com", "example.org"},
	}
	if !c.HasCustomAuthzSubject("AUDIT@example.com") {
		t.Fatal("expected HasCustomAuthzSubject true for exact role binding")
	}
	if !c.HasCustomAuthzSubject("tier1@support.example.com") {
		t.Fatal("expected HasCustomAuthzSubject true for *@domain wildcard role binding")
	}
	if !c.HasCustomAuthzSubject("ops@example.com") {
		t.Fatal("expected HasCustomAuthzSubject true for multi_domain_admins entry")
	}
	if c.HasCustomAuthzSubject("random@example.com") {
		t.Fatal("expected HasCustomAuthzSubject false for unbound user")
	}
}

func TestAuthAddrValidationAndDefault(t *testing.T) {
	validKey := hex.EncodeToString(make([]byte, 32))
	baseValid := func() Config {
		var c Config
		c.Totp.EncryptionKey = validKey
		return c
	}

	var nilCfg *Config
	if got := nilCfg.AuthListenAddr(); got != DefaultAuthAddr {
		t.Fatalf("nilCfg.AuthListenAddr() = %q, want %q", got, DefaultAuthAddr)
	}

	c := baseValid()
	if got := c.AuthListenAddr(); got != DefaultAuthAddr {
		t.Fatalf("empty AuthListenAddr() = %q, want %q", got, DefaultAuthAddr)
	}
	if err := c.IsValid(); err != nil {
		t.Fatalf("expected valid config with empty auth_addr, got: %v", err)
	}

	validAddrs := []string{
		"127.0.0.1:9091",
		"127.0.0.2:9091",
		"[::1]:9091",
		"localhost:9091",
		"LOCALHOST:9091",
	}
	for _, addr := range validAddrs {
		c := baseValid()
		c.Server.AuthAddr = addr
		if err := c.IsValid(); err != nil {
			t.Errorf("expected auth_addr %q to be valid, got: %v", addr, err)
		}
		if got := c.AuthListenAddr(); got != addr {
			t.Errorf("AuthListenAddr() = %q, want %q", got, addr)
		}
	}

	invalidAddrs := []string{
		":9091",
		"0.0.0.0:9091",
		"[::]:9091",
		"192.168.1.10:9091",
		"10.0.0.5:9091",
		"example.com:9091",
		"127.0.0.1",
		"127.0.0.1:",
	}
	for _, addr := range invalidAddrs {
		c := baseValid()
		c.Server.AuthAddr = addr
		if err := c.IsValid(); err == nil {
			t.Errorf("expected auth_addr %q to be rejected by IsValid()", addr)
		}
	}
}
