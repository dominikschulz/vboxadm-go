package store

import (
	"context"
	"crypto/rand"
	"database/sql"
	"errors"
	"fmt"
	"net"
	"strings"

	"github.com/dominikschulz/vboxadm-go/internal/crypto/argon2id"
	"github.com/dominikschulz/vboxadm-go/internal/model"
)

const appPwAlphabet = "abcdefghijklmnopqrstuvwxyz234567" // lowercase RFC 4648 base32 (5 bits/char)

// DovecotAuthMailbox holds mailbox + domain + 2FA status for Dovecot HTTP authentication and Master User lookups.
type DovecotAuthMailbox struct {
	MailboxID      int
	DomainID       int
	LocalPart      string
	DomainName     string
	PasswordHash   string
	Quota          int64
	IsActive       bool
	DomainIsActive bool
	HasActiveTOTP  bool
	WebAuthnCount  int
}

// AppPasswordStore defines persistence operations for scoped mail-client application passwords
// and Dovecot authentication lookups.
type AppPasswordStore interface {
	CreateAppPassword(ctx context.Context, ap model.AppPassword) (int, error)
	ListAppPasswordsByMailbox(ctx context.Context, mailboxID int) ([]model.AppPassword, error)
	GetAppPasswordByPrefix(ctx context.Context, mailboxID int, prefix string) (model.AppPassword, error)
	TouchAppPasswordUsage(ctx context.Context, id int, remoteIP string) error
	RevokeAppPassword(ctx context.Context, id, mailboxID int) error
	RevokeAllAppPasswordsForMailbox(ctx context.Context, mailboxID int) (int64, error)
	CountActiveAppPasswordsByMailboxes(ctx context.Context, mailboxIDs []int) (map[int]int, error)
	GetDovecotAuthMailbox(ctx context.Context, localPart, domainName string) (DovecotAuthMailbox, error)
}

func randomBase32Lower(n int) (string, error) {
	buf := make([]byte, n)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	var sb strings.Builder
	sb.Grow(n)
	for _, b := range buf {
		sb.WriteByte(appPwAlphabet[int(b)%len(appPwAlphabet)])
	}
	return sb.String(), nil
}

// GenerateAppPasswordToken creates a new Application Password with format:
//
//	app_<8-char-selector>_<32-char-random>
//
// Returns prefix ("app_<8-char-selector>", 12 chars), plaintext fullToken (shown once), and Argon2id hash.
func GenerateAppPasswordToken() (prefix, fullToken, argonHash string, err error) {
	selector, err := randomBase32Lower(8)
	if err != nil {
		return "", "", "", err
	}
	secret, err := randomBase32Lower(32)
	if err != nil {
		return "", "", "", err
	}
	prefix = "app_" + selector
	fullToken = prefix + "_" + secret
	argonHash, err = argon2id.Generate(fullToken, 0)
	if err != nil {
		return "", "", "", err
	}
	return prefix, fullToken, argonHash, nil
}

// ExtractAppPasswordPrefix extracts the 12-char O(1) lookup prefix ("app_<8-char>") from a candidate password.
func ExtractAppPasswordPrefix(raw string) (string, bool) {
	if !strings.HasPrefix(raw, "app_") || len(raw) < 14 || raw[12] != '_' {
		return "", false
	}
	return raw[:12], true
}

// NormalizeDovecotService maps Dovecot protocol/service names into canonical app-password scopes.
func NormalizeDovecotService(service string) string {
	switch strings.ToLower(strings.TrimSpace(service)) {
	case "imap", "imaps", "imap-login", "managesieve", "sieve":
		return "imap"
	case "pop3", "pop3s", "pop3-login":
		return "pop3"
	case "smtp", "smtps", "submission", "submission-login":
		return "smtp"
	default:
		return strings.ToLower(strings.TrimSpace(service))
	}
}

// ValidateAppPasswordScopes validates and normalizes a list of scopes into a canonical CSV string.
func ValidateAppPasswordScopes(scopes []string) (string, error) {
	allowedOrder := []string{"imap", "pop3", "smtp"}
	selected := make(map[string]bool)
	for _, s := range scopes {
		s = strings.ToLower(strings.TrimSpace(s))
		if s == "" {
			continue
		}
		switch s {
		case "imap", "pop3", "smtp":
			selected[s] = true
		default:
			return "", fmt.Errorf("invalid scope %q", s)
		}
	}
	var out []string
	for _, s := range allowedOrder {
		if selected[s] {
			out = append(out, s)
		}
	}
	if len(out) == 0 {
		return "", errors.New("at least one scope (imap, pop3, smtp) must be selected")
	}
	return strings.Join(out, ","), nil
}

// AppPasswordAllowsScope reports whether scopesCSV grants access for service.
func AppPasswordAllowsScope(scopesCSV, service string) bool {
	normSvc := NormalizeDovecotService(service)
	if normSvc == "" {
		return false
	}
	for part := range strings.SplitSeq(scopesCSV, ",") {
		if strings.EqualFold(strings.TrimSpace(part), normSvc) {
			return true
		}
	}
	return false
}

// ValidateAllowedCIDRs validates an optional comma-separated list of IP addresses or CIDR ranges.
func ValidateAllowedCIDRs(raw string) (string, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", nil
	}
	parts := strings.Split(raw, ",")
	normalized := make([]string, 0, len(parts))
	for _, p := range parts {
		p = strings.TrimSpace(p)
		if p == "" {
			continue
		}
		if strings.Contains(p, "/") {
			_, network, err := net.ParseCIDR(p)
			if err != nil {
				return "", fmt.Errorf("invalid CIDR %q", p)
			}
			normalized = append(normalized, network.String())
		} else {
			ip := net.ParseIP(p)
			if ip == nil {
				return "", fmt.Errorf("invalid IP address %q", p)
			}
			normalized = append(normalized, ip.String())
		}
	}
	return strings.Join(normalized, ","), nil
}

// AppPasswordAllowsIP reports whether remoteIP is permitted by allowedCIDRs (empty allows all IPs).
func AppPasswordAllowsIP(allowedCIDRs, remoteIP string) bool {
	allowedCIDRs = strings.TrimSpace(allowedCIDRs)
	if allowedCIDRs == "" {
		return true
	}
	rawIP := strings.TrimSpace(remoteIP)
	if host, _, err := net.SplitHostPort(rawIP); err == nil {
		rawIP = host
	}
	ip := net.ParseIP(rawIP)
	if ip == nil {
		return false
	}
	for entry := range strings.SplitSeq(allowedCIDRs, ",") {
		entry = strings.TrimSpace(entry)
		if entry == "" {
			continue
		}
		if strings.Contains(entry, "/") {
			if _, network, err := net.ParseCIDR(entry); err == nil && network.Contains(ip) {
				return true
			}
		} else if allowedIP := net.ParseIP(entry); allowedIP != nil && allowedIP.Equal(ip) {
			return true
		}
	}
	return false
}

func (s *SQLStore) CreateAppPassword(ctx context.Context, ap model.AppPassword) (int, error) {
	var cidrs sql.NullString
	if strings.TrimSpace(ap.AllowedCIDRs) != "" {
		cidrs = sql.NullString{String: strings.TrimSpace(ap.AllowedCIDRs), Valid: true}
	}
	res, err := s.db.ExecContext(ctx, `
		INSERT INTO app_passwords (mailbox_id, name, prefix, password_hash, scopes, allowed_cidrs, expires_at)
		VALUES (?, ?, ?, ?, ?, ?, ?)
	`, ap.MailboxID, ap.Name, ap.Prefix, ap.PasswordHash, ap.Scopes, cidrs, ap.ExpiresAt)
	if err != nil {
		return 0, err
	}
	id, err := res.LastInsertId()
	return int(id), err
}

func (s *SQLStore) ListAppPasswordsByMailbox(ctx context.Context, mailboxID int) ([]model.AppPassword, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT id, mailbox_id, name, prefix, scopes, COALESCE(allowed_cidrs, ''),
		       expires_at, last_used_at, last_used_ip, created_at, revoked_at
		FROM app_passwords
		WHERE mailbox_id = ? AND revoked_at IS NULL
		ORDER BY created_at DESC, id DESC
	`, mailboxID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []model.AppPassword
	for rows.Next() {
		var ap model.AppPassword
		if err := rows.Scan(
			&ap.ID, &ap.MailboxID, &ap.Name, &ap.Prefix, &ap.Scopes, &ap.AllowedCIDRs,
			&ap.ExpiresAt, &ap.LastUsedAt, &ap.LastUsedIP, &ap.CreatedAt, &ap.RevokedAt,
		); err != nil {
			return nil, err
		}
		out = append(out, ap)
	}
	return out, rows.Err()
}

func (s *SQLStore) GetAppPasswordByPrefix(ctx context.Context, mailboxID int, prefix string) (model.AppPassword, error) {
	var ap model.AppPassword
	err := s.db.QueryRowContext(ctx, `
		SELECT id, mailbox_id, name, prefix, password_hash, scopes, COALESCE(allowed_cidrs, ''),
		       expires_at, last_used_at, last_used_ip, created_at, revoked_at
		FROM app_passwords
		WHERE mailbox_id = ? AND prefix = ? AND revoked_at IS NULL
		  AND (expires_at IS NULL OR expires_at > UTC_TIMESTAMP())
	`, mailboxID, prefix).Scan(
		&ap.ID, &ap.MailboxID, &ap.Name, &ap.Prefix, &ap.PasswordHash, &ap.Scopes, &ap.AllowedCIDRs,
		&ap.ExpiresAt, &ap.LastUsedAt, &ap.LastUsedIP, &ap.CreatedAt, &ap.RevokedAt,
	)
	return ap, err
}

func (s *SQLStore) TouchAppPasswordUsage(ctx context.Context, id int, remoteIP string) error {
	_, err := s.db.ExecContext(ctx, `
		UPDATE app_passwords SET last_used_at = NOW(), last_used_ip = ? WHERE id = ?
	`, strings.TrimSpace(remoteIP), id)
	return err
}

func (s *SQLStore) RevokeAppPassword(ctx context.Context, id, mailboxID int) error {
	res, err := s.db.ExecContext(ctx, `
		UPDATE app_passwords SET revoked_at = NOW() WHERE id = ? AND mailbox_id = ? AND revoked_at IS NULL
	`, id, mailboxID)
	if err != nil {
		return err
	}
	if n, err := res.RowsAffected(); err == nil && n == 0 {
		return sql.ErrNoRows
	}
	return nil
}

func (s *SQLStore) RevokeAllAppPasswordsForMailbox(ctx context.Context, mailboxID int) (int64, error) {
	res, err := s.db.ExecContext(ctx, `
		UPDATE app_passwords SET revoked_at = NOW() WHERE mailbox_id = ? AND revoked_at IS NULL
	`, mailboxID)
	if err != nil {
		return 0, err
	}
	n, _ := res.RowsAffected()
	return n, nil
}

func (s *SQLStore) CountActiveAppPasswordsByMailboxes(ctx context.Context, mailboxIDs []int) (map[int]int, error) {
	result := make(map[int]int)
	if len(mailboxIDs) == 0 {
		return result, nil
	}
	var qb strings.Builder
	qb.WriteString(`
		SELECT mailbox_id, COUNT(*)
		FROM app_passwords
		WHERE revoked_at IS NULL AND (expires_at IS NULL OR expires_at > UTC_TIMESTAMP()) AND mailbox_id IN (`)
	args := make([]any, 0, len(mailboxIDs))
	for i, id := range mailboxIDs {
		if i > 0 {
			qb.WriteString(", ")
		}
		qb.WriteString("?")
		args = append(args, id)
	}
	qb.WriteString(") GROUP BY mailbox_id")

	rows, err := s.db.QueryContext(ctx, qb.String(), args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	for rows.Next() {
		var mbID, cnt int
		if err := rows.Scan(&mbID, &cnt); err != nil {
			return nil, err
		}
		result[mbID] = cnt
	}
	return result, rows.Err()
}

func (s *SQLStore) GetDovecotAuthMailbox(ctx context.Context, localPart, domainName string) (DovecotAuthMailbox, error) {
	query := `
		SELECT
			m.id,
			m.domain_id,
			m.local_part,
			d.name,
			m.password,
			m.quota,
			m.is_active,
			d.is_active,
			EXISTS(SELECT 1 FROM totp_secrets ts WHERE ts.mailbox_id = m.id AND ts.is_active = 1) AS has_totp,
			(SELECT COUNT(*) FROM webauthn_credentials wc WHERE wc.mailbox_id = m.id) AS webauthn_count
		FROM mailboxes m
		JOIN domains d ON m.domain_id = d.id
		WHERE m.local_part = ?
		  AND d.name = ?
		  AND m.deleted_at IS NULL
		  AND d.deleted_at IS NULL
	`
	var res DovecotAuthMailbox
	err := s.db.QueryRowContext(ctx, query, localPart, domainName).Scan(
		&res.MailboxID, &res.DomainID, &res.LocalPart, &res.DomainName,
		&res.PasswordHash, &res.Quota, &res.IsActive, &res.DomainIsActive,
		&res.HasActiveTOTP, &res.WebAuthnCount,
	)
	return res, err
}
