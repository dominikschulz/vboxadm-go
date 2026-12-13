package store

import (
	"context"
	"database/sql"
	"time"

	"github.com/dominikschulz/vboxadm-go/internal/model"
)

// LoginCredentials holds the minimum fields required to authenticate a login attempt.
type LoginCredentials struct {
	UserID       int
	PasswordHash string
	TOTPSecret   sql.NullString
}

// SessionUserInfo holds user identity and role flags for establishing an authenticated session.
type SessionUserInfo struct {
	LocalPart     string
	DomainName    string
	DomainID      int
	IsSiteAdmin   bool
	IsDomainAdmin bool
}

// SessionAuthState holds live mailbox & domain status for real-time session freshness checks.
type SessionAuthState struct {
	UserID         int
	DomainID       int
	LocalPart      string
	DomainName     string
	IsActive       bool
	DomainIsActive bool
	IsSiteAdmin    bool
	IsDomainAdmin  bool
}

// BasicAuthCredentials holds user identity, role flags, and password hash for HTTP Basic Auth.
type BasicAuthCredentials struct {
	UserID        int
	DomainID      int
	IsSiteAdmin   bool
	IsDomainAdmin bool
	PasswordHash  string
}

func (s *SQLStore) GetLoginCredentials(ctx context.Context, localPart, domainName string, allowRegularUsers bool) (LoginCredentials, error) {
	query := `
		SELECT
			m.id,
			m.password,
			s.secret
		FROM
			mailboxes m
		JOIN
			domains d ON m.domain_id = d.id
		LEFT JOIN
			totp_secrets s ON m.id = s.mailbox_id AND s.is_active = 1
		WHERE
			m.local_part = ?
		AND
			d.name = ?
		AND
			m.is_active = 1
		AND
			(d.is_active = 1 OR m.is_site_admin = 1)
		AND
			m.deleted_at IS NULL
		AND
			d.deleted_at IS NULL
	`
	if !allowRegularUsers {
		query += ` AND (m.is_site_admin = 1 OR m.is_domain_admin = 1)`
	}

	var creds LoginCredentials
	err := s.db.QueryRowContext(ctx, query, localPart, domainName).Scan(
		&creds.UserID, &creds.PasswordHash, &creds.TOTPSecret,
	)
	return creds, err
}

func (s *SQLStore) GetSessionUserInfo(ctx context.Context, userID int, allowRegularUsers bool) (SessionUserInfo, error) {
	query := `
		SELECT
			m.local_part,
			d.name,
			m.domain_id,
			m.is_site_admin,
			m.is_domain_admin
		FROM
			mailboxes m
		JOIN
			domains d ON m.domain_id = d.id
		WHERE
			m.id = ?
		AND
			m.is_active = 1
		AND
			(d.is_active = 1 OR m.is_site_admin = 1)
		AND
			m.deleted_at IS NULL
		AND
			d.deleted_at IS NULL
	`
	if !allowRegularUsers {
		query += ` AND (m.is_site_admin = 1 OR m.is_domain_admin = 1)`
	}

	var info SessionUserInfo
	err := s.db.QueryRowContext(ctx, query, userID).Scan(
		&info.LocalPart, &info.DomainName, &info.DomainID, &info.IsSiteAdmin, &info.IsDomainAdmin,
	)
	return info, err
}

func (s *SQLStore) GetSessionAuthState(ctx context.Context, userID int) (SessionAuthState, error) {
	query := `
		SELECT
			m.id,
			m.domain_id,
			m.local_part,
			d.name,
			m.is_active,
			d.is_active,
			m.is_site_admin,
			m.is_domain_admin
		FROM
			mailboxes m
		JOIN
			domains d ON m.domain_id = d.id
		WHERE
			m.id = ?
		AND
			m.deleted_at IS NULL
		AND
			d.deleted_at IS NULL
	`
	var st SessionAuthState
	err := s.db.QueryRowContext(ctx, query, userID).Scan(
		&st.UserID, &st.DomainID, &st.LocalPart, &st.DomainName,
		&st.IsActive, &st.DomainIsActive, &st.IsSiteAdmin, &st.IsDomainAdmin,
	)
	return st, err
}

func (s *SQLStore) GetBasicAuthCredentials(ctx context.Context, localPart, domainName string, allowRegularUsers bool) (BasicAuthCredentials, error) {
	query := `
		SELECT
			m.id,
			m.domain_id,
			m.is_site_admin,
			m.is_domain_admin,
			m.password
		FROM
			mailboxes m
		JOIN
			domains d ON m.domain_id = d.id
		WHERE
			m.local_part = ?
		AND
			d.name = ?
		AND
			m.is_active = 1
		AND
			(d.is_active = 1 OR m.is_site_admin = 1)
		AND
			m.deleted_at IS NULL
		AND
			d.deleted_at IS NULL
	`
	if !allowRegularUsers {
		query += ` AND (m.is_site_admin = 1 OR m.is_domain_admin = 1)`
	}

	var creds BasicAuthCredentials
	err := s.db.QueryRowContext(ctx, query, localPart, domainName).Scan(
		&creds.UserID, &creds.DomainID, &creds.IsSiteAdmin, &creds.IsDomainAdmin, &creds.PasswordHash,
	)
	return creds, err
}

func (s *SQLStore) GetMailboxPasswordHash(ctx context.Context, userID int) (string, error) {
	var hash string
	err := s.db.QueryRowContext(
		ctx,
		"SELECT password FROM mailboxes WHERE id = ? AND deleted_at IS NULL",
		userID,
	).Scan(&hash)
	return hash, err
}

func (s *SQLStore) UpdateMailboxPasswordHash(ctx context.Context, userID int, passwordHash string) error {
	_, err := s.db.ExecContext(
		ctx,
		"UPDATE mailboxes SET password = ?, pw_ts = NOW() WHERE id = ? AND deleted_at IS NULL",
		passwordHash, userID,
	)
	return err
}

func (s *SQLStore) GetActiveTOTPSecret(ctx context.Context, userID int) (string, error) {
	var encryptedSecret string
	err := s.db.QueryRowContext(
		ctx,
		"SELECT secret FROM totp_secrets WHERE mailbox_id = ? AND is_active = 1",
		userID,
	).Scan(&encryptedSecret)
	return encryptedSecret, err
}

func (s *SQLStore) GetActiveTOTPForVerify(ctx context.Context, userID int) (string, sql.NullInt64, error) {
	var encryptedSecret string
	var lastUsedStep sql.NullInt64
	err := s.db.QueryRowContext(
		ctx,
		"SELECT secret, last_used_step FROM totp_secrets WHERE mailbox_id = ? AND is_active = 1",
		userID,
	).Scan(&encryptedSecret, &lastUsedStep)
	return encryptedSecret, lastUsedStep, err
}

func (s *SQLStore) ConsumeTOTPStep(ctx context.Context, userID int, step int64) (bool, error) {
	res, err := s.db.ExecContext(ctx, `
		UPDATE totp_secrets
		SET last_used_step = ?
		WHERE mailbox_id = ? AND is_active = 1 AND (last_used_step IS NULL OR last_used_step < ?)
	`, step, userID, step)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return false, err
	}
	return n > 0, nil
}

func (s *SQLStore) GetTOTPStatus(ctx context.Context, userID int) (bool, time.Time, error) {
	var isActive bool
	var updatedAt time.Time
	err := s.db.QueryRowContext(
		ctx,
		"SELECT is_active, updated_at FROM totp_secrets WHERE mailbox_id = ?",
		userID,
	).Scan(&isActive, &updatedAt)
	if err == sql.ErrNoRows {
		return false, time.Time{}, nil
	}
	return isActive, updatedAt, err
}

func (s *SQLStore) GetTOTPMeta(ctx context.Context, userID int) (model.TOTPSecret, error) {
	query := "SELECT " + totpMetaColumns + " FROM totp_secrets WHERE mailbox_id = ?"
	return scanTOTPMeta(s.db.QueryRowContext(ctx, query, userID))
}

func (s *SQLStore) UpsertTOTPSecret(ctx context.Context, userID int, encryptedSecret string) error {
	query := `
		INSERT INTO totp_secrets (mailbox_id, secret, is_active, last_used_step)
		VALUES (?, ?, 1, NULL)
		ON DUPLICATE KEY UPDATE
			secret = VALUES(secret),
			is_active = 1,
			last_used_step = NULL
	`
	_, err := s.db.ExecContext(ctx, query, userID, encryptedSecret)
	return err
}

func (s *SQLStore) DisableTOTP(ctx context.Context, userID int) error {
	_, err := s.db.ExecContext(
		ctx,
		"UPDATE totp_secrets SET is_active = 0, secret = '', last_used_step = NULL WHERE mailbox_id = ?",
		userID,
	)
	return err
}
