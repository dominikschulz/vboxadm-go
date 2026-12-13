package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/subtle"
	"crypto/x509"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strings"
	"time"

	"github.com/dominikschulz/vboxadm-go/internal/authz"
	"github.com/dominikschulz/vboxadm-go/internal/config"
	"github.com/dominikschulz/vboxadm-go/internal/database"
	"github.com/dominikschulz/vboxadm-go/internal/http/middleware"
	"github.com/dominikschulz/vboxadm-go/internal/iputil"
	"github.com/dominikschulz/vboxadm-go/internal/oidc"
)

type doctorStatus string

const (
	statusPass doctorStatus = "PASS"
	statusWarn doctorStatus = "WARN"
	statusFail doctorStatus = "FAIL"
	statusSkip doctorStatus = "SKIP"
)

type doctorCheck struct {
	Category string       `json:"category"`
	Name     string       `json:"name"`
	Status   doctorStatus `json:"status"`
	Message  string       `json:"message"`
	Hint     string       `json:"hint,omitempty"`
}

type doctorReport struct {
	Checks   []doctorCheck `json:"checks"`
	Passed   int           `json:"passed"`
	Warnings int           `json:"warnings"`
	Failed   int           `json:"failed"`
	Skipped  int           `json:"skipped"`
}

func (r *doctorReport) add(category, name string, st doctorStatus, msg, hint string) {
	r.Checks = append(r.Checks, doctorCheck{
		Category: category,
		Name:     name,
		Status:   st,
		Message:  msg,
		Hint:     hint,
	})
	switch st {
	case statusPass:
		r.Passed++
	case statusWarn:
		r.Warnings++
	case statusFail:
		r.Failed++
	case statusSkip:
		r.Skipped++
	}
}

// authBaseURL converts server.auth_addr (e.g. "127.0.0.1:9091" or "[::1]:9091")
// into an http:// base URL suitable for local CLI requests.
func authBaseURL(addr string) string {
	addr = strings.TrimSpace(addr)
	if addr == "" {
		addr = config.DefaultAuthAddr
	}
	if strings.HasPrefix(addr, "http://") || strings.HasPrefix(addr, "https://") {
		return strings.TrimRight(addr, "/")
	}
	host, port, err := net.SplitHostPort(addr)
	if err == nil {
		switch host {
		case "", "0.0.0.0":
			host = "127.0.0.1"
		case "::":
			host = "::1"
		}
		return "http://" + net.JoinHostPort(host, port)
	}
	return "http://" + addr
}

func postManagementJSON(ctx context.Context, client *http.Client, baseURL, path, token string, payload any) (int, []byte, error) {
	if client == nil {
		client = &http.Client{Timeout: 5 * time.Second}
	}
	bodyBytes, err := json.Marshal(payload)
	if err != nil {
		return 0, nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimRight(baseURL, "/")+path, bytes.NewReader(bodyBytes))
	if err != nil {
		return 0, nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := client.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer resp.Body.Close()
	respBody, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return resp.StatusCode, nil, err
	}
	return resp.StatusCode, respBody, nil
}

func doctorCmd(args []string, stdout io.Writer) int {
	fs := flag.NewFlagSet("doctor", flag.ContinueOnError)
	fs.SetOutput(stdout)
	configPath := fs.String("config", "", "Path to configuration file")
	dovecotLuaPath := fs.String("dovecot-lua", "/etc/dovecot/auth-vboxadm.lua", "Path to Dovecot Lua passdb script to inspect")
	asJSON := fs.Bool("json", false, "Output results as JSON")
	if err := fs.Parse(args); err != nil {
		return 2
	}

	report := runDoctor(*configPath, *dovecotLuaPath, &http.Client{Timeout: 5 * time.Second})
	if *asJSON {
		if err := writeJSONOutput(stdout, report); err != nil {
			fmt.Fprintf(stdout, "Error encoding JSON: %v\n", err)
			return 1
		}
	} else {
		printDoctorReport(stdout, report)
	}
	if report.Failed > 0 {
		return 1
	}
	return 0
}

func printDoctorReport(w io.Writer, r doctorReport) {
	lastCat := ""
	for _, c := range r.Checks {
		if c.Category != lastCat {
			if lastCat != "" {
				fmt.Fprintln(w)
			}
			fmt.Fprintf(w, "== %s ==\n", c.Category)
			lastCat = c.Category
		}
		fmt.Fprintf(w, "  [%-4s] %s: %s\n", c.Status, c.Name, c.Message)
		if c.Hint != "" {
			fmt.Fprintf(w, "         Hint: %s\n", c.Hint)
		}
	}
	fmt.Fprintf(w, "\nSummary: %d passed, %d warnings, %d failed, %d skipped\n", r.Passed, r.Warnings, r.Failed, r.Skipped)
}

func runDoctor(configPath, dovecotLuaPath string, httpClient *http.Client) doctorReport {
	var r doctorReport

	// 1. Config load & validation
	cfg, err := config.FindAndLoad(configPath)
	if err != nil {
		r.add("Config", "Load configuration", statusFail, err.Error(), "Pass --config /path/to/config.yml or place config.yml in /etc/vboxadm/config.yml")
		return r
	}
	r.add("Config", "Load configuration", statusPass, "loaded "+cfg.Path, "")

	if err := cfg.IsValid(); err != nil {
		r.add("Config", "Validate configuration", statusFail, err.Error(), "Fix the reported fields in config.yml")
	} else {
		r.add("Config", "Validate configuration", statusPass, "all required fields are valid", "")
	}

	if cfg.Path != "" {
		if info, statErr := os.Stat(cfg.Path); statErr == nil {
			mode := info.Mode().Perm()
			if mode&0o004 != 0 {
				r.add("Config", "Config file permissions", statusWarn, fmt.Sprintf("%s has mode %04o (world-readable)", cfg.Path, mode), "Restrict permissions (e.g. chmod 0640 root:vboxadm) because config.yml contains secrets")
			} else {
				r.add("Config", "Config file permissions", statusPass, fmt.Sprintf("%s mode %04o", cfg.Path, mode), "")
			}
		}
	}

	// 2. Security & Crypto
	checkDoctorSecurity(cfg, &r)

	// 3. Database & Schema
	checkDoctorDatabase(cfg, &r)

	// 4. Dovecot HTTP Auth & Lua script
	checkDoctorDovecot(cfg, dovecotLuaPath, httpClient, &r)

	// 5. OIDC Identity Provider
	checkDoctorOIDC(cfg, httpClient, &r)

	// 6. WebAuthn
	if cfg.WebAuthn.Enabled {
		if strings.TrimSpace(cfg.WebAuthn.RPID) == "" || len(cfg.WebAuthn.RPOrigins) == 0 {
			r.add("WebAuthn", "Relying Party config", statusFail, "rp_id and rp_origins are required when webauthn.enabled is true", "")
		} else {
			nonHTTPS := false
			for _, orig := range cfg.WebAuthn.RPOrigins {
				if strings.HasPrefix(orig, "http://") && !strings.Contains(orig, "localhost") && !strings.Contains(orig, "127.0.0.1") {
					nonHTTPS = true
				}
			}
			if nonHTTPS {
				r.add("WebAuthn", "Relying Party origins", statusWarn, "non-HTTPS origin configured in webauthn.rp_origins", "WebAuthn requires HTTPS in production")
			} else {
				r.add("WebAuthn", "Relying Party config", statusPass, fmt.Sprintf("rp_id=%s (%d origin(s))", cfg.WebAuthn.RPID, len(cfg.WebAuthn.RPOrigins)), "")
			}
		}
	}

	return r
}

func checkDoctorSecurity(cfg *config.Config, r *doctorReport) {
	encKey := strings.TrimSpace(cfg.Totp.EncryptionKey)
	if encKey == "" {
		r.add("Security", "TOTP encryption key", statusFail, "totp.encryption_key is empty", "Run 'vboxadm-cli generate-key' and set totp.encryption_key")
	} else if b, hexErr := hex.DecodeString(encKey); hexErr != nil || len(b) != 32 {
		r.add("Security", "TOTP encryption key", statusFail, "totp.encryption_key must be 64 hex characters (32 bytes)", "Run 'vboxadm-cli generate-key' to generate a valid AES-256 key")
	} else {
		r.add("Security", "TOTP encryption key", statusPass, "valid 256-bit hex key configured", "")
	}

	if !cfg.CookieSecure() {
		r.add("Security", "Session cookie Secure flag", statusWarn, "auth.cookie_secure is false and TLS is disabled", "Set auth.cookie_secure: true when running behind an HTTPS reverse proxy")
	} else {
		r.add("Security", "Session cookie Secure flag", statusPass, "Secure flag enabled", "")
	}

	if cfg.Server.TrustedProxies != nil {
		if err := iputil.SetTrustedProxies(cfg.Server.TrustedProxies); err != nil {
			r.add("Security", "Trusted proxies", statusFail, err.Error(), "Use valid IPs or CIDRs in server.trusted_proxies")
		} else {
			r.add("Security", "Trusted proxies", statusPass, fmt.Sprintf("%d entry/entries configured", len(cfg.Server.TrustedProxies)), "")
		}
	}

	if _, err := middleware.NewCSRFProtection(cfg.Server.TrustedOrigins); err != nil {
		r.add("Security", "Trusted origins (CSRF)", statusFail, err.Error(), "Fix server.trusted_origins in config.yml")
	} else {
		r.add("Security", "Trusted origins (CSRF)", statusPass, "CSRF protection configuration valid", "")
	}

	if _, err := authz.New(cfg); err != nil {
		r.add("Security", "CEL authorization policy", statusFail, err.Error(), "Check authz.rules and auth.require_2fa_cel expressions")
	} else {
		r.add("Security", "CEL authorization policy", statusPass, "CEL policies compiled cleanly", "")
	}
}

func checkDoctorDatabase(cfg *config.Config, r *doctorReport) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	db, err := sql.Open("mysql", cfg.Database.DSN())
	if err != nil {
		r.add("Database", "Connection", statusFail, err.Error(), "Verify database.* settings in config.yml")
		return
	}
	defer db.Close()

	if err := db.PingContext(ctx); err != nil {
		r.add("Database", "Connection", statusFail, fmt.Sprintf("ping failed: %v", err), "Ensure MariaDB is running and credentials/grants are valid")
		return
	}
	r.add("Database", "Connection", statusPass, fmt.Sprintf("connected to %s/%s", cfg.Database.Host, cfg.Database.DBName), "")

	fileVer, dbVer, dirty, schemaErr := database.CheckSchema(cfg)
	if schemaErr != nil {
		r.add("Database", "Schema version", statusFail, schemaErr.Error(), "Run 'vboxadm-cli migrate' to bring the database schema up to date")
	} else {
		r.add("Database", "Schema version", statusPass, fmt.Sprintf("v%d (matches latest migration v%d, dirty=%v)", dbVer, fileVer, dirty), "")
	}

	var siteAdmins int
	err = db.QueryRowContext(ctx, `
		SELECT COUNT(*)
		FROM mailboxes m
		JOIN domains d ON m.domain_id = d.id
		WHERE m.is_site_admin = 1 AND m.is_active = 1 AND d.is_active = 1
		  AND m.deleted_at IS NULL AND d.deleted_at IS NULL
	`).Scan(&siteAdmins)
	switch {
	case err != nil:
		r.add("Database", "Site admin check", statusWarn, fmt.Sprintf("could not query site admins: %v", err), "")
	case siteAdmins == 0:
		r.add("Database", "Site admin check", statusWarn, "no active site admin mailbox found", "Run 'vboxadm-cli bootstrap' to create the initial site admin")
	default:
		r.add("Database", "Site admin check", statusPass, fmt.Sprintf("%d active site admin(s)", siteAdmins), "")
	}
}

func checkDoctorDovecot(cfg *config.Config, luaPath string, httpClient *http.Client, r *doctorReport) {
	if !cfg.Dovecot.Enabled {
		r.add("Dovecot", "Internal HTTP auth", statusSkip, "dovecot.enabled is false", "")
		return
	}

	if strings.TrimSpace(cfg.Dovecot.AuthToken) == "" {
		r.add("Dovecot", "Auth token", statusFail, "dovecot.auth_token is empty", "Set a high-entropy Bearer token in config.yml")
	} else {
		r.add("Dovecot", "Auth token", statusPass, "configured", "")
	}

	authURL := authBaseURL(cfg.Server.AuthAddr)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	status, body, err := postManagementJSON(ctx, httpClient, authURL, "/internal/dovecot/auth-policy?command=allow", cfg.Dovecot.AuthToken, map[string]any{
		"login":   "doctor-probe@invalid.example",
		"remote":  "",
		"service": "imap",
	})
	switch {
	case err != nil:
		r.add("Dovecot", "Internal auth endpoint", statusFail, fmt.Sprintf("cannot reach %s: %v", authURL, err), "Ensure the vboxadm service is running and server.auth_addr matches")
	case status == http.StatusUnauthorized:
		r.add("Dovecot", "Internal auth endpoint", statusFail, "401 Unauthorized from /internal/dovecot/auth-policy", "Restart vboxadm if dovecot.auth_token was recently changed in config.yml")
	case status != http.StatusOK:
		r.add("Dovecot", "Internal auth endpoint", statusFail, fmt.Sprintf("unexpected HTTP %d from /internal/dovecot/auth-policy: %s", status, strings.TrimSpace(string(body))), "")
	default:
		r.add("Dovecot", "Internal auth endpoint", statusPass, authURL+" reachable and Bearer token accepted", "")
	}

	if luaPath != "" {
		for _, c := range inspectDovecotLua(luaPath, cfg.Dovecot.AuthToken, authURL) {
			r.add(c.Category, c.Name, c.Status, c.Message, c.Hint)
		}
	}
}

var (
	reLuaAuthToken = regexp.MustCompile(`(?m)^\s*local\s+VBOXADM_AUTH_TOKEN\s*=\s*"([^"]*)"`)
	reLuaBaseURL   = regexp.MustCompile(`(?m)^\s*local\s+VBOXADM_BASE_URL\s*=\s*"([^"]*)"`)
)

func inspectDovecotLua(path, expectedToken, expectedBaseURL string) []doctorCheck {
	var checks []doctorCheck

	info, err := os.Stat(path)
	if err != nil {
		if os.IsNotExist(err) {
			checks = append(checks, doctorCheck{
				Category: "Dovecot",
				Name:     "Lua script",
				Status:   statusSkip,
				Message:  path + " not found",
				Hint:     "Pass --dovecot-lua <path> if installed elsewhere",
			})
			return checks
		}
		if errors.Is(err, os.ErrPermission) {
			checks = append(checks, doctorCheck{
				Category: "Dovecot",
				Name:     "Lua script",
				Status:   statusSkip,
				Message:  fmt.Sprintf("cannot stat %s (permission denied)", path),
				Hint:     "Run 'sudo vboxadm-cli doctor' to inspect Dovecot's 0600 Lua script",
			})
			return checks
		}
		checks = append(checks, doctorCheck{
			Category: "Dovecot",
			Name:     "Lua script",
			Status:   statusWarn,
			Message:  fmt.Sprintf("cannot stat %s: %v", path, err),
		})
		return checks
	}

	raw, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrPermission) {
			checks = append(checks, doctorCheck{
				Category: "Dovecot",
				Name:     "Lua script",
				Status:   statusSkip,
				Message:  fmt.Sprintf("cannot read %s (permission denied)", path),
				Hint:     "Run 'sudo vboxadm-cli doctor' to inspect Dovecot's 0600 Lua script",
			})
			return checks
		}
		checks = append(checks, doctorCheck{
			Category: "Dovecot",
			Name:     "Lua script",
			Status:   statusWarn,
			Message:  fmt.Sprintf("cannot read %s: %v", path, err),
		})
		return checks
	}

	mode := info.Mode().Perm()
	if mode&0o004 != 0 {
		checks = append(checks, doctorCheck{
			Category: "Dovecot",
			Name:     "Lua script permissions",
			Status:   statusWarn,
			Message:  fmt.Sprintf("%s has mode %04o (world-readable)", path, mode),
			Hint:     "Restrict permissions: chmod 0600 && chown dovecot:dovecot",
		})
	} else {
		checks = append(checks, doctorCheck{
			Category: "Dovecot",
			Name:     "Lua script permissions",
			Status:   statusPass,
			Message:  fmt.Sprintf("%s mode %04o", path, mode),
		})
	}

	content := string(raw)

	if m := reLuaAuthToken.FindStringSubmatch(content); len(m) == 2 {
		luaToken := m[1]
		switch {
		case luaToken == "" || luaToken == "REPLACE_WITH_DOVECOT_AUTH_TOKEN":
			checks = append(checks, doctorCheck{
				Category: "Dovecot",
				Name:     "Lua VBOXADM_AUTH_TOKEN",
				Status:   statusFail,
				Message:  "placeholder or empty VBOXADM_AUTH_TOKEN in Lua script",
				Hint:     "Set VBOXADM_AUTH_TOKEN in " + path + " to match dovecot.auth_token in config.yml",
			})
		case expectedToken != "" && subtle.ConstantTimeCompare([]byte(luaToken), []byte(expectedToken)) != 1:
			checks = append(checks, doctorCheck{
				Category: "Dovecot",
				Name:     "Lua VBOXADM_AUTH_TOKEN",
				Status:   statusFail,
				Message:  "VBOXADM_AUTH_TOKEN does not match dovecot.auth_token in config.yml",
				Hint:     "Synchronize the token between config.yml and " + path + ", then reload Dovecot",
			})
		default:
			checks = append(checks, doctorCheck{
				Category: "Dovecot",
				Name:     "Lua VBOXADM_AUTH_TOKEN",
				Status:   statusPass,
				Message:  "matches dovecot.auth_token in config.yml",
			})
		}
	} else {
		checks = append(checks, doctorCheck{
			Category: "Dovecot",
			Name:     "Lua VBOXADM_AUTH_TOKEN",
			Status:   statusWarn,
			Message:  "could not find VBOXADM_AUTH_TOKEN assignment in Lua script",
		})
	}

	if m := reLuaBaseURL.FindStringSubmatch(content); len(m) == 2 {
		luaURL := strings.TrimRight(strings.TrimSpace(m[1]), "/")
		if expectedBaseURL != "" && luaURL != strings.TrimRight(expectedBaseURL, "/") {
			checks = append(checks, doctorCheck{
				Category: "Dovecot",
				Name:     "Lua VBOXADM_BASE_URL",
				Status:   statusWarn,
				Message:  fmt.Sprintf("Lua uses %s, config auth_addr resolves to %s", luaURL, expectedBaseURL),
				Hint:     "Verify VBOXADM_BASE_URL points to the running vboxadm internal auth listener",
			})
		} else {
			checks = append(checks, doctorCheck{
				Category: "Dovecot",
				Name:     "Lua VBOXADM_BASE_URL",
				Status:   statusPass,
				Message:  "matches " + luaURL,
			})
		}
	}

	if !strings.Contains(content, "skip_password_check") {
		checks = append(checks, doctorCheck{
			Category: "Dovecot",
			Name:     "Lua Master User support",
			Status:   statusWarn,
			Message:  "auth_password_verify does not check request.skip_password_check",
			Hint:     "Update from docs/dovecot/auth-vboxadm.lua so Master User logins delegate to auth_passdb_lookup",
		})
	} else {
		checks = append(checks, doctorCheck{
			Category: "Dovecot",
			Name:     "Lua Master User support",
			Status:   statusPass,
			Message:  "handles request.skip_password_check for Master User logins",
		})
	}

	return checks
}

func checkDoctorOIDC(cfg *config.Config, httpClient *http.Client, r *doctorReport) {
	if !cfg.OIDC.Enabled {
		r.add("OIDC", "Identity Provider", statusSkip, "oidc.enabled is false", "")
		return
	}

	issuer := strings.TrimRight(strings.TrimSpace(cfg.OIDC.Issuer), "/")
	if u, err := url.Parse(issuer); err != nil || u.Host == "" {
		r.add("OIDC", "Issuer URL", statusFail, fmt.Sprintf("invalid oidc.issuer %q", cfg.OIDC.Issuer), "")
	} else if u.Scheme != "https" {
		r.add("OIDC", "Issuer URL", statusWarn, fmt.Sprintf("oidc.issuer %s is not HTTPS", issuer), "Use https:// for oidc.issuer in production")
	} else {
		r.add("OIDC", "Issuer URL", statusPass, issuer, "")
	}

	keyPath := strings.TrimSpace(cfg.OIDC.SigningKeyFile)
	if keyPath == "" {
		r.add("OIDC", "ES256 signing key", statusFail, "oidc.signing_key_file is empty", "")
	} else if info, err := os.Stat(keyPath); err != nil {
		if os.IsNotExist(err) {
			r.add("OIDC", "ES256 signing key", statusWarn, keyPath+" does not exist yet (will be generated on first vboxadm start)", "Ensure the parent directory is writable by the vboxadm service user")
		} else {
			r.add("OIDC", "ES256 signing key", statusFail, fmt.Sprintf("cannot access %s: %v", keyPath, err), "")
		}
	} else {
		if info.Mode().Perm()&0o004 != 0 {
			r.add("OIDC", "ES256 signing key permissions", statusWarn, fmt.Sprintf("%s has mode %04o (world-readable)", keyPath, info.Mode().Perm()), "Restrict to 0600 owned by the vboxadm service user")
		}
		if raw, readErr := os.ReadFile(keyPath); readErr != nil {
			r.add("OIDC", "ES256 signing key", statusFail, fmt.Sprintf("cannot read %s: %v", keyPath, readErr), "")
		} else if signer, parseErr := parseECDSASignerPEM(raw); parseErr != nil {
			r.add("OIDC", "ES256 signing key", statusFail, fmt.Sprintf("invalid ES256 key in %s: %v", keyPath, parseErr), "")
		} else {
			r.add("OIDC", "ES256 signing key", statusPass, fmt.Sprintf("valid ECDSA P-256 key (kid=%s)", signer.KeyID()), "")
		}
	}

	if issuer != "" && httpClient != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, issuer+"/.well-known/openid-configuration", nil)
		if err == nil {
			resp, doErr := httpClient.Do(req)
			if doErr != nil {
				r.add("OIDC", "Discovery endpoint", statusWarn, fmt.Sprintf("could not reach %s/.well-known/openid-configuration: %v", issuer, doErr), "Verify reverse proxy / TLS routing for oidc.issuer")
			} else {
				resp.Body.Close()
				if resp.StatusCode == http.StatusOK {
					r.add("OIDC", "Discovery endpoint", statusPass, fmt.Sprintf("HTTP 200 from %s/.well-known/openid-configuration", issuer), "")
				} else {
					r.add("OIDC", "Discovery endpoint", statusWarn, fmt.Sprintf("HTTP %d from %s/.well-known/openid-configuration", resp.StatusCode, issuer), "")
				}
			}
		}
	}
}

func parseECDSASignerPEM(raw []byte) (*oidc.Signer, error) {
	block, _ := pem.Decode(raw)
	if block == nil {
		return nil, errors.New("no PEM block found")
	}
	if priv, err := x509.ParseECPrivateKey(block.Bytes); err == nil {
		return oidc.NewSignerFromKey(priv)
	}
	anyKey, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, err
	}
	ecKey, ok := anyKey.(*ecdsa.PrivateKey)
	if !ok {
		return nil, errors.New("key is not ECDSA")
	}
	return oidc.NewSignerFromKey(ecKey)
}
