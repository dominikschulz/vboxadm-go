package main

import (
	"bufio"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"time"

	"golang.org/x/term"

	"github.com/dominikschulz/vboxadm-go/internal/config"
	"github.com/dominikschulz/vboxadm-go/internal/ratelimit"
	"github.com/dominikschulz/vboxadm-go/internal/store"
)

func authCmd(args []string, stdin io.Reader, stdout io.Writer) int {
	if len(args) == 0 {
		printAuthUsage(stdout)
		return 2
	}
	sub := args[0]
	subArgs := args[1:]
	switch sub {
	case "inspect":
		return authInspectCmd(subArgs, stdout)
	case "test":
		return authTestCmd(subArgs, stdin, stdout)
	case "reset-ratelimit":
		return authResetRateLimitCmd(subArgs, stdout)
	case "-h", "--help", "help":
		printAuthUsage(stdout)
		return 0
	default:
		fmt.Fprintf(stdout, "Unknown auth subcommand: %s\n\n", sub)
		printAuthUsage(stdout)
		return 2
	}
}

func printAuthUsage(w io.Writer) {
	fmt.Fprintln(w, "Usage: vboxadm-cli auth <subcommand> [options]")
	fmt.Fprintln(w, "")
	fmt.Fprintln(w, "Subcommands:")
	fmt.Fprintln(w, "  inspect <email>        Inspect DB mailbox/2FA/App Password state, live user-check, and rate-limit status")
	fmt.Fprintln(w, "  test <email>           Test live POST /internal/dovecot/auth against server.auth_addr")
	fmt.Fprintln(w, "  reset-ratelimit        Clear rate-limit lockouts via POST /internal/dovecot/ratelimit-reset")
}

// parseFlagsFlexible allows flags to appear before or after positional arguments.
func parseFlagsFlexible(fs *flag.FlagSet, args []string) ([]string, error) {
	var flagsOnly, positionals []string
	for i := 0; i < len(args); i++ {
		arg := args[i]
		if arg == "--" {
			positionals = append(positionals, args[i+1:]...)
			break
		}
		if strings.HasPrefix(arg, "-") && len(arg) > 1 {
			flagsOnly = append(flagsOnly, arg)
			name := strings.TrimLeft(arg, "-")
			if !strings.Contains(name, "=") {
				if f := fs.Lookup(name); f != nil {
					// Check if boolean flag by inspecting Value.
					type boolFlagger interface{ IsBoolFlag() bool }
					isBool := false
					if bf, ok := f.Value.(boolFlagger); ok && bf.IsBoolFlag() {
						isBool = true
					}
					if !isBool && i+1 < len(args) {
						i++
						flagsOnly = append(flagsOnly, args[i])
					}
				}
			}
		} else {
			positionals = append(positionals, arg)
		}
	}
	if err := fs.Parse(flagsOnly); err != nil {
		return nil, err
	}
	positionals = append(positionals, fs.Args()...)
	return positionals, nil
}

func passwordHashScheme(hash string) string {
	hash = strings.TrimSpace(hash)
	if strings.HasPrefix(hash, "{") {
		if idx := strings.Index(hash, "}"); idx > 1 && idx < 32 {
			return hash[1:idx]
		}
	}
	if strings.HasPrefix(hash, "$argon2id$") {
		return "ARGON2ID"
	}
	if hash == "" {
		return "(empty)"
	}
	return "LEGACY/UNKNOWN"
}

type authInspectAppPassword struct {
	ID           int    `json:"id"`
	Name         string `json:"name"`
	Prefix       string `json:"prefix"`
	Scopes       string `json:"scopes"`
	AllowedCIDRs string `json:"allowed_cidrs,omitempty"`
	ExpiresAt    string `json:"expires_at,omitempty"`
	LastUsedAt   string `json:"last_used_at,omitempty"`
	LastUsedIP   string `json:"last_used_ip,omitempty"`
}

type authInspectResult struct {
	Email           string                      `json:"email"`
	Service         string                      `json:"service"`
	RemoteIP        string                      `json:"remote_ip,omitempty"`
	Database        *authInspectDBResult        `json:"database,omitempty"`
	UserCheck       *authInspectHTTPResult      `json:"user_check,omitempty"`
	RateLimit       *authInspectRateLimit       `json:"rate_limit,omitempty"`
	RateLimitDetail *authInspectRateLimitDetail `json:"rate_limit_detail,omitempty"`
	ErrorMessage    string                      `json:"error,omitempty"`
}

type authInspectRateLimitDetail struct {
	HTTPStatus int                       `json:"http_status"`
	Snapshot   *ratelimit.StatusSnapshot `json:"snapshot,omitempty"`
	Error      string                    `json:"error,omitempty"`
}

type authInspectDBResult struct {
	Found               bool                     `json:"found"`
	MailboxID           int                      `json:"mailbox_id,omitempty"`
	MailboxActive       bool                     `json:"mailbox_active"`
	DomainActive        bool                     `json:"domain_active"`
	PasswordScheme      string                   `json:"password_scheme,omitempty"`
	HasActiveTOTP       bool                     `json:"has_active_totp"`
	WebAuthnCount       int                      `json:"webauthn_count"`
	RequiresAppPassword bool                     `json:"requires_app_password"`
	AppPasswords        []authInspectAppPassword `json:"app_passwords,omitempty"`
	Error               string                   `json:"error,omitempty"`
}

type authInspectHTTPResult struct {
	HTTPStatus int            `json:"http_status"`
	Body       map[string]any `json:"body,omitempty"`
	Error      string         `json:"error,omitempty"`
}

type authInspectRateLimit struct {
	HTTPStatus int    `json:"http_status"`
	State      string `json:"state"` // "allowed", "tarpit", "blocked", "error"
	TarpitSec  int    `json:"tarpit_sec,omitempty"`
	Message    string `json:"message,omitempty"`
	Error      string `json:"error,omitempty"`
}

func authInspectCmd(args []string, stdout io.Writer) int {
	fs := flag.NewFlagSet("auth inspect", flag.ContinueOnError)
	fs.SetOutput(stdout)
	configPath := fs.String("config", "", "Path to configuration file")
	rip := fs.String("rip", "", "Remote IP address to test rate-limit / CIDR state against")
	service := fs.String("service", "imap", "Dovecot service/protocol (imap, pop3, smtp)")
	asJSON := fs.Bool("json", false, "Output result as JSON")
	pos, err := parseFlagsFlexible(fs, args)
	if err != nil {
		return 2
	}
	if len(pos) < 1 {
		fmt.Fprintln(stdout, "Usage: vboxadm-cli auth inspect <email> [--config <path>] [--rip <ip>] [--service imap] [--json]")
		return 2
	}

	email := strings.ToLower(strings.TrimSpace(pos[0]))
	cfg, err := config.FindAndLoad(*configPath)
	if err != nil {
		fmt.Fprintf(stdout, "Error loading configuration: %v\n", err)
		return 1
	}

	res := runAuthInspect(cfg, email, *rip, *service, &http.Client{Timeout: 5 * time.Second})
	if *asJSON {
		if err := writeJSONOutput(stdout, res); err != nil {
			fmt.Fprintf(stdout, "Error encoding JSON: %v\n", err)
			return 1
		}
	} else {
		printAuthInspect(stdout, res)
	}
	if res.ErrorMessage != "" || (res.Database != nil && res.Database.Error != "") {
		return 1
	}
	return 0
}

func writeJSONOutput(w io.Writer, v any) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(v)
}

func runAuthInspect(cfg *config.Config, email, rip, service string, httpClient *http.Client) authInspectResult {
	res := authInspectResult{
		Email:    email,
		Service:  service,
		RemoteIP: rip,
	}

	parts := strings.SplitN(email, "@", 2)
	if len(parts) != 2 || parts[0] == "" || parts[1] == "" {
		res.ErrorMessage = "invalid email address format"
		return res
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	res.Database = inspectAuthDB(ctx, cfg, parts[0], parts[1])
	if cfg.Dovecot.Enabled {
		res.UserCheck, res.RateLimit, res.RateLimitDetail = inspectAuthHTTP(ctx, cfg, email, rip, service, httpClient)
	}
	return res
}

func inspectAuthDB(ctx context.Context, cfg *config.Config, localPart, domain string) *authInspectDBResult {
	dbRes := &authInspectDBResult{}
	db, err := sql.Open("mysql", cfg.Database.DSN())
	if err != nil {
		dbRes.Error = err.Error()
		return dbRes
	}
	defer db.Close()

	st := store.New(db)
	mb, err := st.GetDovecotAuthMailbox(ctx, localPart, domain)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			dbRes.Found = false
		} else {
			dbRes.Error = err.Error()
		}
		return dbRes
	}

	dbRes.Found = true
	dbRes.MailboxID = mb.MailboxID
	dbRes.MailboxActive = mb.IsActive
	dbRes.DomainActive = mb.DomainIsActive
	dbRes.PasswordScheme = passwordHashScheme(mb.PasswordHash)
	dbRes.HasActiveTOTP = mb.HasActiveTOTP
	dbRes.WebAuthnCount = mb.WebAuthnCount
	dbRes.RequiresAppPassword = mb.HasActiveTOTP || mb.WebAuthnCount > 0

	if aps, apErr := st.ListAppPasswordsByMailbox(ctx, mb.MailboxID); apErr == nil {
		for _, ap := range aps {
			item := authInspectAppPassword{
				ID:           ap.ID,
				Name:         ap.Name,
				Prefix:       ap.Prefix,
				Scopes:       ap.Scopes,
				AllowedCIDRs: ap.AllowedCIDRs,
			}
			if ap.ExpiresAt.Valid {
				item.ExpiresAt = ap.ExpiresAt.Time.UTC().Format(time.RFC3339)
			}
			if ap.LastUsedAt.Valid {
				item.LastUsedAt = ap.LastUsedAt.Time.UTC().Format(time.RFC3339)
			}
			if ap.LastUsedIP.Valid {
				item.LastUsedIP = ap.LastUsedIP.String
			}
			dbRes.AppPasswords = append(dbRes.AppPasswords, item)
		}
	}
	return dbRes
}

func inspectAuthHTTP(ctx context.Context, cfg *config.Config, email, rip, service string, httpClient *http.Client) (*authInspectHTTPResult, *authInspectRateLimit, *authInspectRateLimitDetail) {
	authURL := authBaseURL(cfg.Server.AuthAddr)

	ucStatus, ucBody, ucErr := postManagementJSON(ctx, httpClient, authURL, "/internal/dovecot/user-check", cfg.Dovecot.AuthToken, map[string]any{
		"user":    email,
		"rip":     rip,
		"service": service,
	})
	ucRes := &authInspectHTTPResult{HTTPStatus: ucStatus}
	if ucErr != nil {
		ucRes.Error = ucErr.Error()
	} else {
		var parsed map[string]any
		if json.Unmarshal(ucBody, &parsed) == nil {
			ucRes.Body = parsed
		}
	}

	rlRes := inspectAuthPolicyHTTP(ctx, httpClient, authURL, cfg.Dovecot.AuthToken, email, rip, service)
	rlDetail := inspectRateLimitStatusHTTP(ctx, httpClient, authURL, cfg.Dovecot.AuthToken, email, rip)
	return ucRes, rlRes, rlDetail
}

func inspectAuthPolicyHTTP(ctx context.Context, httpClient *http.Client, authURL, token, email, rip, service string) *authInspectRateLimit {
	rlStatus, rlBody, rlErr := postManagementJSON(ctx, httpClient, authURL, "/internal/dovecot/auth-policy?command=allow", token, map[string]any{
		"login":   email,
		"remote":  rip,
		"service": service,
	})
	rlRes := &authInspectRateLimit{HTTPStatus: rlStatus}
	if rlErr != nil {
		rlRes.State = "error"
		rlRes.Error = rlErr.Error()
		return rlRes
	}

	var parsed struct {
		Status int    `json:"status"`
		Msg    string `json:"msg"`
	}
	if json.Unmarshal(rlBody, &parsed) != nil {
		rlRes.State = "error"
		rlRes.Error = fmt.Sprintf("invalid JSON response (HTTP %d)", rlStatus)
		return rlRes
	}

	rlRes.Message = parsed.Msg
	switch {
	case rlStatus != http.StatusOK:
		rlRes.State = "error"
		rlRes.Error = fmt.Sprintf("HTTP %d: %s", rlStatus, strings.TrimSpace(string(rlBody)))
	case parsed.Status < 0:
		rlRes.State = "blocked"
	case parsed.Status > 0:
		rlRes.State = "tarpit"
		rlRes.TarpitSec = parsed.Status
	default:
		rlRes.State = "allowed"
	}
	return rlRes
}

func inspectRateLimitStatusHTTP(ctx context.Context, httpClient *http.Client, authURL, token, email, rip string) *authInspectRateLimitDetail {
	status, body, err := postManagementJSON(ctx, httpClient, authURL, "/internal/dovecot/ratelimit-status", token, map[string]any{
		"account": email,
		"ip":      rip,
	})
	detail := &authInspectRateLimitDetail{HTTPStatus: status}
	if err != nil {
		detail.Error = err.Error()
		return detail
	}
	if status == http.StatusNotFound {
		detail.Error = "endpoint not available (upgrade/restart vboxadm to enable per-axis rate-limit inspection)"
		return detail
	}
	if status != http.StatusOK {
		detail.Error = fmt.Sprintf("HTTP %d: %s", status, strings.TrimSpace(string(body)))
		return detail
	}
	var snap ratelimit.StatusSnapshot
	if err := json.Unmarshal(body, &snap); err != nil {
		detail.Error = fmt.Sprintf("invalid JSON response (HTTP %d)", status)
		return detail
	}
	detail.Snapshot = &snap
	return detail
}

func printAxisStatus(w io.Writer, label string, axis *ratelimit.AxisStatus) {
	if axis == nil {
		fmt.Fprintf(w, "  %-14s not checked (pass --rip <ip> to inspect IP axis & known-good status)\n", label+":")
		return
	}
	state := "ok"
	switch {
	case axis.Locked:
		state = fmt.Sprintf("LOCKED (%ds remaining, until %s)", axis.RetryAfterSec, axis.LockedUntil)
	case axis.TokenDepleted:
		state = fmt.Sprintf("RATE_LIMITED (token bucket depleted, retry in %ds)", axis.RetryAfterSec)
	case axis.TarpitSec > 0:
		state = fmt.Sprintf("tarpit (%ds delay)", axis.TarpitSec)
	case !axis.Tracked:
		state = "clean (untracked)"
	}
	fmt.Fprintf(w, "  %-14s key=%s state=%s\n", label+":", axis.Key, state)
	if axis.Tracked {
		fmt.Fprintf(w, "                 failures=%d tokens=%.2f/%d (refill 1/%ds) last_seen=%s\n",
			axis.Failures, axis.Tokens, axis.Burst, axis.RateEverySec, axis.LastSeen)
	}
}

func printAuthInspect(w io.Writer, res authInspectResult) {
	if res.ErrorMessage != "" {
		fmt.Fprintf(w, "Error: %s\n", res.ErrorMessage)
		return
	}
	fmt.Fprintf(w, "== Auth Inspect: %s (service=%s", res.Email, res.Service)
	if res.RemoteIP != "" {
		fmt.Fprintf(w, ", rip=%s", res.RemoteIP)
	}
	fmt.Fprintln(w, ") ==")

	if res.Database != nil {
		printAuthInspectDB(w, res.Database)
	}

	if res.UserCheck != nil {
		fmt.Fprintln(w, "\n[Live /internal/dovecot/user-check]")
		if res.UserCheck.Error != "" {
			fmt.Fprintf(w, "  Error: %s\n", res.UserCheck.Error)
		} else {
			fmt.Fprintf(w, "  HTTP %d: %v\n", res.UserCheck.HTTPStatus, res.UserCheck.Body)
		}
	}

	if res.RateLimit != nil {
		fmt.Fprintln(w, "\n[Live /internal/dovecot/auth-policy?command=allow]")
		if res.RateLimit.Error != "" {
			fmt.Fprintf(w, "  Error: %s\n", res.RateLimit.Error)
		} else {
			fmt.Fprintf(w, "  State: %s", res.RateLimit.State)
			if res.RateLimit.TarpitSec > 0 {
				fmt.Fprintf(w, " (%ds delay)", res.RateLimit.TarpitSec)
			}
			if res.RateLimit.Message != "" {
				fmt.Fprintf(w, " (%s)", res.RateLimit.Message)
			}
			fmt.Fprintln(w)
		}
	}

	if res.RateLimitDetail != nil {
		fmt.Fprintln(w, "\n[Live Rate Limit Axes (/internal/dovecot/ratelimit-status)]")
		if res.RateLimitDetail.Error != "" {
			fmt.Fprintf(w, "  Error: %s\n", res.RateLimitDetail.Error)
		} else if snap := res.RateLimitDetail.Snapshot; snap != nil {
			if snap.EffectiveAllowed {
				switch {
				case snap.KnownGood:
					fmt.Fprintf(w, "  Effective:     allowed (known-good IP bypasses account-axis lockouts; last_ok=%s)\n", snap.KnownGoodLastSuccess)
				case snap.EffectiveTarpitSec > 0:
					fmt.Fprintf(w, "  Effective:     allowed with %ds tarpit\n", snap.EffectiveTarpitSec)
				default:
					fmt.Fprintln(w, "  Effective:     allowed")
				}
			} else {
				fmt.Fprintf(w, "  Effective:     BLOCKED by %s (%s, retry_after=%ds)\n",
					snap.EffectiveBlockedBy, snap.EffectiveLimitType, snap.EffectiveRetryAfterSec)
			}
			printAxisStatus(w, "Account axis", snap.Account)
			printAxisStatus(w, "IP axis", snap.IP)
			if len(snap.KnownGoodIPs) > 0 {
				var parts []string
				for _, kg := range snap.KnownGoodIPs {
					parts = append(parts, fmt.Sprintf("%s (ok %s)", kg.IP, kg.LastSuccess))
				}
				fmt.Fprintf(w, "  Known-Good IPs: %s\n", strings.Join(parts, ", "))
			} else {
				fmt.Fprintln(w, "  Known-Good IPs: none")
			}
			fmt.Fprintf(w, "  Tracker totals: ips=%d accounts=%d known_good=%d\n",
				snap.TotalTrackedIPs, snap.TotalTrackedAccounts, snap.TotalKnownGood)
		}
	}
}

func printAuthInspectDB(w io.Writer, db *authInspectDBResult) {
	fmt.Fprintln(w, "\n[Database]")
	switch {
	case db.Error != "":
		fmt.Fprintf(w, "  Error: %s\n", db.Error)
		return
	case !db.Found:
		fmt.Fprintln(w, "  Mailbox: NOT FOUND (or soft-deleted)")
		return
	}

	fmt.Fprintf(w, "  Mailbox ID:     %d (active=%v, domain_active=%v)\n", db.MailboxID, db.MailboxActive, db.DomainActive)
	fmt.Fprintf(w, "  Password Hash:  %s\n", db.PasswordScheme)
	fmt.Fprintf(w, "  2FA Status:     TOTP=%v, WebAuthn=%d\n", db.HasActiveTOTP, db.WebAuthnCount)
	if db.RequiresAppPassword {
		fmt.Fprintln(w, "  Mail Policy:    2FA active -> main password BLOCKED for IMAP/POP3/SMTP; Application Password required")
	} else {
		fmt.Fprintln(w, "  Mail Policy:    2FA inactive -> main password or Application Password allowed")
	}
	if len(db.AppPasswords) == 0 {
		fmt.Fprintln(w, "  App Passwords:  none")
		return
	}
	fmt.Fprintf(w, "  App Passwords:  %d active\n", len(db.AppPasswords))
	for _, ap := range db.AppPasswords {
		cidr := ap.AllowedCIDRs
		if cidr == "" {
			cidr = "any"
		}
		exp := ap.ExpiresAt
		if exp == "" {
			exp = "never"
		}
		fmt.Fprintf(w, "    - %s (%s) scopes=[%s] cidrs=[%s] expires=%s\n", ap.Prefix, ap.Name, ap.Scopes, cidr, exp)
	}
}

func authTestCmd(args []string, stdin io.Reader, stdout io.Writer) int {
	fs := flag.NewFlagSet("auth test", flag.ContinueOnError)
	fs.SetOutput(stdout)
	configPath := fs.String("config", "", "Path to configuration file")
	rip := fs.String("rip", "127.0.0.1", "Remote IP address to send to /internal/dovecot/auth")
	service := fs.String("service", "imap", "Dovecot service/protocol (imap, pop3, smtp)")
	passwordStdin := fs.Bool("password-stdin", false, "Read password from stdin instead of interactive prompt")
	asJSON := fs.Bool("json", false, "Output result as JSON")
	pos, err := parseFlagsFlexible(fs, args)
	if err != nil {
		return 2
	}
	if len(pos) < 1 {
		fmt.Fprintln(stdout, "Usage: vboxadm-cli auth test <email> [--config <path>] [--rip 127.0.0.1] [--service imap] [--password-stdin] [--json]")
		return 2
	}

	email := strings.ToLower(strings.TrimSpace(pos[0]))
	cfg, err := config.FindAndLoad(*configPath)
	if err != nil {
		fmt.Fprintf(stdout, "Error loading configuration: %v\n", err)
		return 1
	}
	if !cfg.Dovecot.Enabled {
		fmt.Fprintln(stdout, "Error: dovecot.enabled is false in configuration")
		return 1
	}

	var password string
	if *passwordStdin {
		line, readErr := bufio.NewReader(stdin).ReadString('\n')
		if readErr != nil && readErr != io.EOF {
			fmt.Fprintf(stdout, "Error reading password from stdin: %v\n", readErr)
			return 1
		}
		password = strings.TrimRight(line, "\r\n")
	} else {
		fmt.Fprintf(stdout, "Password for %s: ", email)
		pwBytes, readErr := term.ReadPassword(int(os.Stdin.Fd()))
		fmt.Fprintln(stdout)
		if readErr != nil {
			fmt.Fprintf(stdout, "Error reading password: %v\n", readErr)
			return 1
		}
		password = string(pwBytes)
	}

	return runAuthTest(cfg, authBaseURL(cfg.Server.AuthAddr), email, password, *rip, *service, *asJSON, &http.Client{Timeout: 5 * time.Second}, stdout)
}

func runAuthTest(cfg *config.Config, baseURL, email, password, rip, service string, asJSON bool, httpClient *http.Client, stdout io.Writer) int {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	status, body, err := postManagementJSON(ctx, httpClient, baseURL, "/internal/dovecot/auth", cfg.Dovecot.AuthToken, map[string]any{
		"user":     email,
		"password": password,
		"rip":      rip,
		"service":  service,
	})
	if err != nil {
		fmt.Fprintf(stdout, "Error calling %s/internal/dovecot/auth: %v\n", baseURL, err)
		return 1
	}

	var parsed map[string]any
	_ = json.Unmarshal(body, &parsed)

	if asJSON {
		if err := writeJSONOutput(stdout, map[string]any{
			"http_status": status,
			"response":    parsed,
		}); err != nil {
			fmt.Fprintf(stdout, "Error encoding JSON: %v\n", err)
			return 1
		}
	} else {
		if status == http.StatusOK {
			fmt.Fprintf(stdout, "PASS (HTTP 200): authenticated=%v method=%v user=%v\n",
				parsed["authenticated"], parsed["auth_method"], parsed["user"])
			if h, ok := parsed["userdb_home"]; ok {
				fmt.Fprintf(stdout, "  userdb: home=%v uid=%v gid=%v quota=%v\n",
					h, parsed["userdb_uid"], parsed["userdb_gid"], parsed["userdb_quota_rule"])
			}
		} else {
			fmt.Fprintf(stdout, "FAIL (HTTP %d): reason=%v\n", status, parsed["reason"])
			switch parsed["reason"] {
			case "2fa_requires_app_password":
				fmt.Fprintln(stdout, "  Hint: 2FA is active for this mailbox; use a scoped Application Password (app_...) instead of the main password.")
			case "scope_denied":
				fmt.Fprintf(stdout, "  Hint: The Application Password does not include scope %q.\n", service)
			case "ip_not_allowed":
				fmt.Fprintf(stdout, "  Hint: Remote IP %q is not in the Application Password's Allowed CIDRs.\n", rip)
			case "rate_limited":
				if axis, ok := parsed["blocked_by"]; ok && axis != "" {
					fmt.Fprintf(stdout, "  Details: axis=%v type=%v failures=%v retry_after=%vs\n",
						axis, parsed["limit_type"], parsed["failures"], parsed["retry_after_sec"])
				}
				fmt.Fprintln(stdout, "  Hint: Account or IP is currently rate-limited. Run 'vboxadm-cli auth inspect "+email+" --rip "+rip+"' or 'vboxadm-cli auth reset-ratelimit --email "+email+"'.")
			}
		}
	}

	if status == http.StatusOK {
		return 0
	}
	return 1
}

func authResetRateLimitCmd(args []string, stdout io.Writer) int {
	fs := flag.NewFlagSet("auth reset-ratelimit", flag.ContinueOnError)
	fs.SetOutput(stdout)
	configPath := fs.String("config", "", "Path to configuration file")
	email := fs.String("email", "", "Account email to clear from the rate limiter")
	rip := fs.String("rip", "", "Remote IP address to clear from the rate limiter")
	all := fs.Bool("all", false, "Clear ALL IP and account entries from the rate limiter")
	asJSON := fs.Bool("json", false, "Output result as JSON")
	if _, err := parseFlagsFlexible(fs, args); err != nil {
		return 2
	}

	if !*all && strings.TrimSpace(*email) == "" && strings.TrimSpace(*rip) == "" {
		fmt.Fprintln(stdout, "Usage: vboxadm-cli auth reset-ratelimit [--config <path>] (--email <email> | --rip <ip> | --all) [--json]")
		return 2
	}

	cfg, err := config.FindAndLoad(*configPath)
	if err != nil {
		fmt.Fprintf(stdout, "Error loading configuration: %v\n", err)
		return 1
	}
	if !cfg.Dovecot.Enabled {
		fmt.Fprintln(stdout, "Error: dovecot.enabled is false in configuration")
		return 1
	}

	return runAuthResetRateLimit(cfg, authBaseURL(cfg.Server.AuthAddr), *email, *rip, *all, *asJSON, &http.Client{Timeout: 5 * time.Second}, stdout)
}

func runAuthResetRateLimit(cfg *config.Config, baseURL, email, rip string, all, asJSON bool, httpClient *http.Client, stdout io.Writer) int {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	status, body, err := postManagementJSON(ctx, httpClient, baseURL, "/internal/dovecot/ratelimit-reset", cfg.Dovecot.AuthToken, map[string]any{
		"account": strings.TrimSpace(email),
		"ip":      strings.TrimSpace(rip),
		"all":     all,
	})
	if err != nil {
		fmt.Fprintf(stdout, "Error calling %s/internal/dovecot/ratelimit-reset: %v\n", baseURL, err)
		return 1
	}

	var parsed map[string]any
	_ = json.Unmarshal(body, &parsed)

	switch {
	case asJSON:
		if err := writeJSONOutput(stdout, map[string]any{
			"http_status": status,
			"response":    parsed,
		}); err != nil {
			fmt.Fprintf(stdout, "Error encoding JSON: %v\n", err)
			return 1
		}
	case status == http.StatusOK:
		if all {
			fmt.Fprintln(stdout, "Rate limit tracker cleared (all IP and account entries).")
		} else {
			fmt.Fprintf(stdout, "Rate limit reset complete (cleared_account=%v, cleared_ip=%v).\n",
				parsed["cleared_account"], parsed["cleared_ip"])
		}
	default:
		fmt.Fprintf(stdout, "Error (HTTP %d): %s\n", status, strings.TrimSpace(string(body)))
	}

	if status == http.StatusOK {
		return 0
	}
	return 1
}
