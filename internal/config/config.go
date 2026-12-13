package config

import (
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/go-sql-driver/mysql"
	"github.com/hashicorp/go-multierror"
	"gopkg.in/yaml.v3"
)

var configLocations = []string{
	"config.yml",
	"/etc/vboxadm/config.yml",
}

// AuthzRuleConfig defines a single custom CEL authorization rule in config.yml.
type AuthzRuleConfig struct {
	Name       string   `yaml:"name"`
	Effect     string   `yaml:"effect"` // "allow" (default) or "deny"
	Actions    []string `yaml:"actions,omitempty"`
	Resources  []string `yaml:"resources,omitempty"`
	Expression string   `yaml:"expression"`
}

// AuthzConfig defines CEL role-based and attribute-based access control settings.
type AuthzConfig struct {
	InheritDefaults   *bool               `yaml:"inherit_defaults,omitempty"`
	RoleBindings      map[string][]string `yaml:"role_bindings,omitempty"`
	MultiDomainAdmins map[string][]string `yaml:"multi_domain_admins,omitempty"`
	Rules             []AuthzRuleConfig   `yaml:"rules,omitempty"`
}

// InheritDefaultPolicies reports whether built-in RBAC policies remain active alongside custom rules.
// Defaults to true when omitted.
func (c AuthzConfig) InheritDefaultPolicies() bool {
	if c.InheritDefaults == nil {
		return true
	}
	return *c.InheritDefaults
}

// WebAuthnConfig defines FIDO2 / Passkey Relying Party settings.
type WebAuthnConfig struct {
	Enabled            bool     `yaml:"enabled"`
	RPDisplayName      string   `yaml:"rp_display_name"`
	RPID               string   `yaml:"rp_id"`
	RPOrigins          []string `yaml:"rp_origins"`
	EnablePasswordless bool     `yaml:"enable_passwordless"`
}

// I18nConfig defines localization defaults.
type I18nConfig struct {
	DefaultLocale string `yaml:"default_locale"`
}

// WebmailConfig defines optional companion webmail launch link integration (e.g., Roundcube or SnappyMail).
type WebmailConfig struct {
	Enabled      bool   `yaml:"enabled"`
	URL          string `yaml:"url"`
	Label        string `yaml:"label"`
	OpenInNewTab *bool  `yaml:"open_in_new_tab,omitempty"`
}

// AIConfig defines optional vacation / out-of-office message drafting assistant settings.
type AIConfig struct {
	Enabled        bool   `yaml:"enabled"`
	Provider       string `yaml:"provider"` // "builtin" (default) or "openai"
	BaseURL        string `yaml:"base_url"`
	APIKey         string `yaml:"api_key"`
	Model          string `yaml:"model"`
	TimeoutSeconds int    `yaml:"timeout_seconds"`
}

// PasswordPolicyConfig defines password strength rules enforced on mailbox creation and password updates.
type PasswordPolicyConfig struct {
	MinLength              int   `yaml:"min_length,omitempty"`
	RequireMixedClasses    bool  `yaml:"require_mixed_classes,omitempty"`
	DisallowEmailMatchFlag *bool `yaml:"disallow_email_match,omitempty"`
}

// DisallowEmailSubstring reports whether passwords containing the user's local part or domain are rejected.
// Defaults to true when omitted.
func (p PasswordPolicyConfig) DisallowEmailSubstring() bool {
	if p.DisallowEmailMatchFlag == nil {
		return true
	}
	return *p.DisallowEmailMatchFlag
}

// DefaultAuthAddr is the default loopback-only listen address for internal authentication endpoints.
const DefaultAuthAddr = "127.0.0.1:9091"

// DovecotConfig configures internal Dovecot HTTP authentication and auth_policy endpoints
// served on server.auth_addr (strictly localhost-only).
type DovecotConfig struct {
	Enabled        bool   `yaml:"enabled"`
	AuthToken      string `yaml:"auth_token"`
	MailHomeFormat string `yaml:"mail_home_format,omitempty"` // default "/srv/vmail/%d/%n"
	MailUID        int    `yaml:"mail_uid,omitempty"`         // default 150
	MailGID        int    `yaml:"mail_gid,omitempty"`         // default 150
}

// OIDCClientConfig defines a registered OAuth2/OIDC relying party client.
type OIDCClientConfig struct {
	ID                     string   `yaml:"id"`
	Name                   string   `yaml:"name,omitempty"`
	SecretHash             string   `yaml:"secret_hash,omitempty"`
	RedirectURIs           []string `yaml:"redirect_uris"`
	PostLogoutRedirectURIs []string `yaml:"post_logout_redirect_uris,omitempty"`
	SkipConsent            bool     `yaml:"skip_consent"`
	AllowedScopes          []string `yaml:"allowed_scopes,omitempty"`
}

// OIDCConfig configures the built-in lightweight ES256 + PKCE OIDC Identity Provider.
type OIDCConfig struct {
	Enabled        bool               `yaml:"enabled"`
	Issuer         string             `yaml:"issuer"`
	SigningKeyFile string             `yaml:"signing_key_file"`
	Clients        []OIDCClientConfig `yaml:"clients"`
}

// Config represents the application configuration.
type Config struct {
	Path   string `yaml:"-"`
	Server struct {
		Addr              string   `yaml:"addr"`
		ManagementAddr    string   `yaml:"management_addr"`
		AuthAddr          string   `yaml:"auth_addr"`
		AutodiscoveryAddr string   `yaml:"autodiscovery_addr"`
		TrustedProxies    []string `yaml:"trusted_proxies"`
		TrustedOrigins    []string `yaml:"trusted_origins"`
	} `yaml:"server"`
	Database      DSNConfig           `yaml:"database"`
	Autodiscovery AutodiscoveryConfig `yaml:"autodiscovery"`
	Web           struct {
		TemplatesPrefix string `yaml:"templates_prefix"`
		StaticPrefix    string `yaml:"static_prefix"`
	} `yaml:"web"`
	Totp struct {
		EncryptionKey string `yaml:"encryption_key"` // Key for encrypting TOTP secrets
	} `yaml:"totp"`
	Cleanup struct {
		BaseDir               string   `yaml:"basedir"`
		Blacklist             []string `yaml:"blacklist"`
		Delete                bool     `yaml:"delete"`
		VacationNotifyTTLDays int      `yaml:"vacation_notify_ttl_days"`
		LogRetentionDays      int      `yaml:"log_retention_days"`
	} `yaml:"cleanup"`
	Auth struct {
		EnableRegularUsers bool                 `yaml:"enable_regular_users"`
		EnableTOTP         bool                 `yaml:"enable_totp"`
		CookieSecure       *bool                `yaml:"cookie_secure"`
		PasswordPolicy     PasswordPolicyConfig `yaml:"password_policy,omitempty"`
		Require2FA         string               `yaml:"require_2fa,omitempty"`     // "off" (default), "site_admins", "admins", "all"
		Require2FACEL      string               `yaml:"require_2fa_cel,omitempty"` // Optional CEL bool expression
	} `yaml:"auth"`
	Authz    AuthzConfig    `yaml:"authz"`
	WebAuthn WebAuthnConfig `yaml:"webauthn"`
	I18n     I18nConfig     `yaml:"i18n"`
	Webmail  WebmailConfig  `yaml:"webmail"`
	AI       AIConfig       `yaml:"ai"`
	Dovecot  DovecotConfig  `yaml:"dovecot"`
	OIDC     OIDCConfig     `yaml:"oidc"`
	TLS      struct {
		Enabled  bool   `yaml:"enabled"`
		Domain   string `yaml:"domain"`
		CacheDir string `yaml:"cache_dir"`
		Email    string `yaml:"email"`
	} `yaml:"tls"`
}

// AutodiscoveryConfig holds settings for the autodiscovery service.
type AutodiscoveryConfig struct {
	CompanyName      string       `yaml:"company_name"`
	DocumentationURL string       `yaml:"documentation_url"`
	IMAP             ServerConfig `yaml:"imap"`
	SMTP             ServerConfig `yaml:"smtp"`
	POP3             ServerConfig `yaml:"pop3"`
}

// ServerConfig defines settings for a mail server (IMAP, SMTP, etc.).
type ServerConfig struct {
	Hostname   string `yaml:"hostname"`
	Port       int    `yaml:"port"`
	SocketType string `yaml:"socket_type"` // "SSL/TLS" or "STARTTLS"
}

// DSNConfig holds settings for DSN generation and connection pooling.
type DSNConfig struct {
	User                   string `yaml:"user"`
	Password               string `yaml:"password"`
	Host                   string `yaml:"host"`
	Port                   string `yaml:"port"`
	DBName                 string `yaml:"dbname"`
	Migrations             string `yaml:"migrations"`
	AutoMigrate            bool   `yaml:"auto_migrate"`
	TLS                    string `yaml:"tls,omitempty"`
	MaxOpenConns           int    `yaml:"max_open_conns,omitempty"`
	MaxIdleConns           int    `yaml:"max_idle_conns,omitempty"`
	ConnMaxLifetimeMinutes int    `yaml:"conn_max_lifetime_minutes,omitempty"`
}

// DSN returns a full DSN string for the 'mysql' driver, safely escaping credentials and parameters.
func (c DSNConfig) DSN() string {
	mc := mysql.NewConfig()
	mc.User = c.User
	mc.Passwd = c.Password
	mc.Net = "tcp"
	mc.Addr = net.JoinHostPort(c.Host, c.Port)
	mc.DBName = c.DBName
	mc.ParseTime = true
	mc.Loc = time.UTC
	mc.Params = map[string]string{
		"time_zone": "'+00:00'",
	}
	if tlsParam := strings.TrimSpace(c.TLS); tlsParam != "" {
		mc.TLSConfig = tlsParam
	}
	return mc.FormatDSN()
}

// DSNMigrate returns a DSN string for 'golang-migrate'
// Note: 'multiStatements=true' is required for the migration driver
func (c DSNConfig) DSNMigrate() string {
	mc := mysql.NewConfig()
	mc.User = c.User
	mc.Passwd = c.Password
	mc.Net = "tcp"
	mc.Addr = net.JoinHostPort(c.Host, c.Port)
	mc.DBName = c.DBName
	mc.MultiStatements = true
	if tlsParam := strings.TrimSpace(c.TLS); tlsParam != "" {
		mc.TLSConfig = tlsParam
	}
	return "mysql://" + mc.FormatDSN()
}

// FindAndLoad searches for a configuration file in the provided locations
// and the default locations, and loads the first one found.
func FindAndLoad(locs ...string) (*Config, error) {
	mErr := &multierror.Error{}
	locs = append(locs, configLocations...)
	for _, loc := range locs {
		cfg, err := Load(loc)
		if err == nil {
			return cfg, nil
		}
		mErr = multierror.Append(mErr, fmt.Errorf("tried %q: %w", loc, err))
	}
	return nil, fmt.Errorf("could not find a valid configuration file in %v: %w", locs, mErr)
}

// Load loads the configuration from a file.
func Load(filePath string) (*Config, error) {
	f, err := os.Open(filePath)
	if err != nil {
		return nil, fmt.Errorf("could not open config file: %w", err)
	}
	defer f.Close()

	var cfg Config
	if err := yaml.NewDecoder(f).Decode(&cfg); err != nil {
		return nil, fmt.Errorf("could not decode config file: %w", err)
	}
	cfg.Path = filePath

	return &cfg, nil
}

// AuthListenAddr returns the configured loopback-only listen address for internal
// authentication endpoints, defaulting to DefaultAuthAddr ("127.0.0.1:9091") when unset.
func (cfg *Config) AuthListenAddr() string {
	if cfg == nil {
		return DefaultAuthAddr
	}
	addr := strings.TrimSpace(cfg.Server.AuthAddr)
	if addr == "" {
		return DefaultAuthAddr
	}
	return addr
}

// ValidateLoopbackAddr verifies that addr is a valid host:port bound strictly to localhost
// (127.0.0.0/8, ::1, or "localhost"). Wildcard, LAN, and public addresses are rejected.
func ValidateLoopbackAddr(addr string) error {
	addr = strings.TrimSpace(addr)
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return fmt.Errorf("invalid loopback address %q: %w", addr, err)
	}
	if strings.TrimSpace(port) == "" {
		return fmt.Errorf("invalid loopback address %q: missing port", addr)
	}
	if strings.EqualFold(host, "localhost") {
		return nil
	}
	ip := net.ParseIP(host)
	if ip != nil && ip.IsLoopback() {
		return nil
	}
	return fmt.Errorf("address %q must bind strictly to localhost (e.g. 127.0.0.1:9091, [::1]:9091, or localhost:9091)", addr)
}

// CookieSecure returns whether session cookies should carry the Secure attribute.
// Defaults to true when unset in configuration.
func (cfg *Config) CookieSecure() bool {
	if cfg == nil || cfg.Auth.CookieSecure == nil {
		return true
	}
	return *cfg.Auth.CookieSecure
}

// DefaultLocale returns the configured default UI language ("en" or "de"), defaulting to "en".
func (cfg *Config) DefaultLocale() string {
	if cfg == nil {
		return "en"
	}
	switch strings.ToLower(strings.TrimSpace(cfg.I18n.DefaultLocale)) {
	case "de":
		return "de"
	default:
		return "en"
	}
}

// HasCustomAuthzSubject reports whether email is explicitly assigned a custom CEL role or
// multi-domain admin scope in config.yml, allowing login even when enable_regular_users is false.
func (cfg *Config) HasCustomAuthzSubject(email string) bool {
	if cfg == nil || email == "" {
		return false
	}
	norm := strings.ToLower(strings.TrimSpace(email))
	for _, members := range cfg.Authz.RoleBindings {
		for _, m := range members {
			pat := strings.ToLower(strings.TrimSpace(m))
			if pat == norm {
				return true
			}
			if strings.HasPrefix(pat, "*@") && len(pat) > 2 && strings.HasSuffix(norm, pat[1:]) {
				return true
			}
		}
	}
	for subject, domains := range cfg.Authz.MultiDomainAdmins {
		if strings.EqualFold(strings.TrimSpace(subject), norm) && len(domains) > 0 {
			return true
		}
	}
	return false
}

// IsSafeWebmailBaseURL checks whether rawURL is a safe HTTP(S) or root-relative URL.
func IsSafeWebmailBaseURL(rawURL string) bool {
	u := strings.TrimSpace(rawURL)
	if u == "" {
		return false
	}
	if strings.HasPrefix(u, "/") && !strings.HasPrefix(u, "//") {
		return true
	}
	parsed, err := url.Parse(u)
	if err != nil || parsed.Host == "" {
		return false
	}
	scheme := strings.ToLower(parsed.Scheme)
	return scheme == "https" || scheme == "http"
}

// WebmailURLFor builds a safe launch URL for the configured webmailer, substituting
// optional {email}, {local_part}, and {domain} placeholders with URL-escaped values.
func (cfg *Config) WebmailURLFor(email string) string {
	if cfg == nil || !cfg.Webmail.Enabled {
		return ""
	}
	raw := strings.TrimSpace(cfg.Webmail.URL)
	if !IsSafeWebmailBaseURL(raw) {
		return ""
	}
	localPart, domain := "", ""
	if parts := strings.SplitN(email, "@", 2); len(parts) == 2 {
		localPart = parts[0]
		domain = parts[1]
	}
	replacer := strings.NewReplacer(
		"{email}", url.QueryEscape(email),
		"{local_part}", url.QueryEscape(localPart),
		"{domain}", url.QueryEscape(domain),
	)
	return replacer.Replace(raw)
}

// WebmailLabel returns the configured Webmail link label, or an empty string to use localized default.
func (cfg *Config) WebmailLabel() string {
	if cfg == nil {
		return ""
	}
	return strings.TrimSpace(cfg.Webmail.Label)
}

// WebmailOpenInNewTab reports whether Webmail links should open in a new browser tab (default true).
func (cfg *Config) WebmailOpenInNewTab() bool {
	if cfg == nil || cfg.Webmail.OpenInNewTab == nil {
		return true
	}
	return *cfg.Webmail.OpenInNewTab
}

// IsValid validates the loaded configuration and returns an error on invalid fields.
func (cfg *Config) IsValid() error {
	if err := cfg.validateTotpKey(); err != nil {
		return err
	}
	if err := cfg.validateWebAuthn(); err != nil {
		return err
	}
	if err := cfg.validateWebmailAndAI(); err != nil {
		return err
	}
	if err := cfg.validateI18nAndAuth(); err != nil {
		return err
	}
	if err := cfg.validateServerAndDovecot(); err != nil {
		return err
	}
	return cfg.validateOIDC()
}

func (cfg *Config) validateTotpKey() error {
	if cfg.Totp.EncryptionKey == "" {
		return errors.New("encryption_key is missing from the configuration")
	}
	if len(cfg.Totp.EncryptionKey) != 64 {
		return fmt.Errorf("encryption_key must be a 64-character hex-encoded string (representing 32 bytes), but got length %d", len(cfg.Totp.EncryptionKey))
	}
	if _, err := hex.DecodeString(cfg.Totp.EncryptionKey); err != nil {
		return fmt.Errorf("encryption_key is not a valid hex-encoded string: %w", err)
	}
	return nil
}

func (cfg *Config) validateWebAuthn() error {
	if !cfg.WebAuthn.Enabled {
		return nil
	}
	if strings.TrimSpace(cfg.WebAuthn.RPID) == "" {
		return errors.New("webauthn.rp_id is required when webauthn.enabled is true")
	}
	if len(cfg.WebAuthn.RPOrigins) == 0 {
		return errors.New("webauthn.rp_origins must contain at least one origin when webauthn.enabled is true")
	}
	for _, rawOrigin := range cfg.WebAuthn.RPOrigins {
		u, err := url.Parse(strings.TrimSpace(rawOrigin))
		if err != nil || u.Host == "" || (u.Scheme != "https" && u.Scheme != "http") {
			return fmt.Errorf("invalid webauthn.rp_origins entry %q: expected http(s)://host", rawOrigin)
		}
	}
	return nil
}

func (cfg *Config) validateWebmailAndAI() error {
	if cfg.Webmail.Enabled && !IsSafeWebmailBaseURL(cfg.Webmail.URL) {
		return errors.New("webmail.url must be a valid http(s) or root-relative URL when webmail.enabled is true")
	}
	if cfg.AI.Enabled {
		provider := strings.ToLower(strings.TrimSpace(cfg.AI.Provider))
		if provider != "" && provider != "builtin" && provider != "openai" {
			return fmt.Errorf("ai.provider must be \"builtin\" or \"openai\", got %q", cfg.AI.Provider)
		}
		if provider == "openai" && strings.TrimSpace(cfg.AI.BaseURL) == "" {
			return errors.New("ai.base_url is required when ai.provider is \"openai\"")
		}
	}
	return nil
}

func (cfg *Config) validateI18nAndAuth() error {
	if cfg.I18n.DefaultLocale != "" {
		loc := strings.ToLower(strings.TrimSpace(cfg.I18n.DefaultLocale))
		if loc != "en" && loc != "de" {
			return fmt.Errorf("i18n.default_locale must be \"en\" or \"de\", got %q", cfg.I18n.DefaultLocale)
		}
	}
	if req2FA := strings.ToLower(strings.TrimSpace(cfg.Auth.Require2FA)); req2FA != "" {
		switch req2FA {
		case "off", "site_admins", "admins", "all":
		default:
			return fmt.Errorf("auth.require_2fa must be \"off\", \"site_admins\", \"admins\", or \"all\", got %q", cfg.Auth.Require2FA)
		}
	}
	return nil
}

func (cfg *Config) validateServerAndDovecot() error {
	if strings.TrimSpace(cfg.Server.AuthAddr) != "" {
		if err := ValidateLoopbackAddr(cfg.Server.AuthAddr); err != nil {
			return fmt.Errorf("server.auth_addr: %w", err)
		}
	}
	if cfg.Dovecot.Enabled && strings.TrimSpace(cfg.Dovecot.AuthToken) == "" {
		return errors.New("dovecot.auth_token is required when dovecot.enabled is true")
	}
	return nil
}

func (cfg *Config) validateOIDC() error {
	if !cfg.OIDC.Enabled {
		return nil
	}
	issuer := strings.TrimSpace(cfg.OIDC.Issuer)
	u, err := url.Parse(issuer)
	if err != nil || u.Host == "" || (u.Scheme != "https" && u.Scheme != "http") {
		return errors.New("oidc.issuer must be a valid http(s) URL when oidc.enabled is true")
	}
	if strings.TrimSpace(cfg.OIDC.SigningKeyFile) == "" {
		return errors.New("oidc.signing_key_file is required when oidc.enabled is true")
	}
	seenClients := make(map[string]bool)
	for _, c := range cfg.OIDC.Clients {
		cid := strings.TrimSpace(c.ID)
		if cid == "" {
			return errors.New("oidc.clients[].id must not be empty")
		}
		if seenClients[cid] {
			return fmt.Errorf("duplicate oidc client id %q", cid)
		}
		seenClients[cid] = true
		if len(c.RedirectURIs) == 0 {
			return fmt.Errorf("oidc client %q must define at least one redirect_uri", cid)
		}
		for _, ru := range c.RedirectURIs {
			parsed, err := url.Parse(strings.TrimSpace(ru))
			if err != nil || parsed.Host == "" || (parsed.Scheme != "https" && parsed.Scheme != "http") {
				return fmt.Errorf("oidc client %q has invalid redirect_uri %q", cid, ru)
			}
		}
	}
	return nil
}

func (cfg *Config) Save() error {
	return cfg.SaveTo(cfg.Path)
}

// SaveTo writes the provided configuration as YAML to filename atomically.
// It creates parent directories if necessary.
func (cfg *Config) SaveTo(filename string) error {
	// Ensure target directory exists
	dir := filepath.Dir(filename)
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return fmt.Errorf("could not create config directory %q: %w", dir, err)
	}

	// Create a temp file in the same directory to allow atomic rename
	tmp, err := os.CreateTemp(dir, filepath.Base(filename)+".tmp-*")
	if err != nil {
		return fmt.Errorf("could not create temp file for config: %w", err)
	}
	tmpName := tmp.Name()

	enc := yaml.NewEncoder(tmp)
	enc.SetIndent(2)
	if err := enc.Encode(cfg); err != nil {
		tmp.Close()
		os.Remove(tmpName)
		return fmt.Errorf("could not encode config to YAML: %w", err)
	}
	if err := enc.Close(); err != nil {
		tmp.Close()
		os.Remove(tmpName)
		return fmt.Errorf("could not finalize YAML encoding: %w", err)
	}

	if err := tmp.Close(); err != nil {
		os.Remove(tmpName)
		return fmt.Errorf("could not close temp config file: %w", err)
	}

	// Copy ownership from existing file if it exists
	if err := copyOwnership(filename, tmpName); err != nil {
		os.Remove(tmpName)
		return fmt.Errorf("could not copy ownership to temp config file: %w", err)
	}

	// Atomically replace the destination file
	if err := os.Rename(tmpName, filename); err != nil {
		os.Remove(tmpName)
		return fmt.Errorf("could not rename temp config file to %q: %w", filename, err)
	}

	return nil
}

func copyOwnership(src, dst string) error {
	info, err := os.Stat(src)
	if err != nil {
		return fmt.Errorf("could not stat source file %q: %w", src, err)
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return fmt.Errorf("could not get raw stat for source file %q", src)
	}
	if err := os.Chown(dst, int(stat.Uid), int(stat.Gid)); err != nil {
		return fmt.Errorf("could not chown destination file %q: %w", dst, err)
	}
	return nil
}
