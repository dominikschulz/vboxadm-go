package session

import (
	"context"
	"database/sql"
	"errors"
	"log"
	"time"
)

// SQLStore persists sessions in a MariaDB/MySQL table, keyed by SHA-256(token).
type SQLStore struct {
	db *sql.DB
}

// NewSQLStore constructs a SQL-backed store.
func NewSQLStore(db *sql.DB) (*SQLStore, func()) {
	s := &SQLStore{db: db}

	ticker := time.NewTicker(1 * time.Hour)
	done := make(chan struct{})
	go func() {
		defer ticker.Stop()
		for {
			select {
			case <-ticker.C:
				if err := s.cleanup(); err != nil {
					log.Printf("ERROR: Session cleanup failed: %v", err)
				}
			case <-done:
				return
			}
		}
	}()
	stop := func() {
		close(done)
	}

	return s, stop
}

func (s *SQLStore) cleanup() error {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	res, err := s.db.ExecContext(ctx, "DELETE FROM sessions WHERE expires_at < UTC_TIMESTAMP()")
	if err != nil {
		return err
	}
	n, _ := res.RowsAffected()
	if n > 0 {
		log.Printf("INFO: Cleaned up %d expired sessions", n)
	}
	return nil
}

func (s *SQLStore) Create(sess SessionData) (string, error) {
	now := time.Now().UTC()
	if sess.CreatedAt.IsZero() {
		sess.CreatedAt = now
	}
	if sess.LastSeenAt.IsZero() {
		sess.LastSeenAt = now
	}
	if sess.ExpiresAt.IsZero() {
		sess.ExpiresAt = now.Add(DefaultSessionTTL)
	}
	rawToken, err := generateRawToken()
	if err != nil {
		return "", err
	}
	idHash := HashToken(rawToken)

	var encSecret sql.NullString
	if sess.TOTPEnrollSecret != "" {
		enc, err := encryptEnrollSecret(sess.TOTPEnrollSecret)
		if err != nil {
			return "", err
		}
		encSecret = sql.NullString{String: enc, Valid: true}
	}
	var totpExp sql.NullTime
	if !sess.TOTPEnrollSecretExpiresAt.IsZero() {
		totpExp = sql.NullTime{Time: sess.TOTPEnrollSecretExpiresAt, Valid: true}
	}
	var stepUpAt sql.NullTime
	if !sess.StepUpAt.IsZero() {
		stepUpAt = sql.NullTime{Time: sess.StepUpAt, Valid: true}
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	_, err = s.db.ExecContext(ctx, `
		INSERT INTO sessions (
			session_id, user_id, email, expires_at,
			domain_id, is_domain_admin, is_site_admin,
			totp_enroll_secret, totp_enroll_secret_expires_at,
			is_pre_2fa, pre_2fa_attempts,
			created_at, last_seen_at, ip_address, user_agent,
			auth_methods, step_up_at, requires_2fa_setup
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
	`, idHash, sess.UserID, sess.Email, sess.ExpiresAt,
		sess.DomainID, sess.IsDomainAdmin, sess.IsSiteAdmin,
		encSecret, totpExp,
		sess.IsPre2FA, sess.Pre2FAAttempts,
		sess.CreatedAt, sess.LastSeenAt, sess.IPAddress, TruncateUserAgent(sess.UserAgent),
		FormatAuthMethods(sess.AuthMethods), stepUpAt, sess.Requires2FASetup)
	if err != nil {
		return "", err
	}
	return rawToken, nil
}

func (s *SQLStore) Get(sessionID string) (SessionData, bool) {
	idHash := HashToken(sessionID)
	var sess SessionData
	var domainID sql.NullInt64
	var totpSecret sql.NullString
	var totpExpires sql.NullTime
	var authMethods sql.NullString
	var stepUpAt sql.NullTime

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	row := s.db.QueryRowContext(ctx, `
		SELECT user_id, email, expires_at, domain_id, is_domain_admin, is_site_admin,
		       totp_enroll_secret, totp_enroll_secret_expires_at,
		       is_pre_2fa, pre_2fa_attempts,
		       created_at, last_seen_at, ip_address, user_agent,
		       auth_methods, step_up_at, requires_2fa_setup
		FROM sessions
		WHERE session_id = ?
	`, idHash)

	if err := row.Scan(
		&sess.UserID, &sess.Email, &sess.ExpiresAt, &domainID,
		&sess.IsDomainAdmin, &sess.IsSiteAdmin,
		&totpSecret, &totpExpires,
		&sess.IsPre2FA, &sess.Pre2FAAttempts,
		&sess.CreatedAt, &sess.LastSeenAt, &sess.IPAddress, &sess.UserAgent,
		&authMethods, &stepUpAt, &sess.Requires2FASetup,
	); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return SessionData{}, false
		}
		log.Printf("ERROR: Failed to get session from DB: %v", err)
		return SessionData{}, false
	}

	sess.IDHash = idHash
	if domainID.Valid {
		sess.DomainID = int(domainID.Int64)
	}
	if totpSecret.Valid && totpSecret.String != "" {
		if plain, err := decryptEnrollSecret(totpSecret.String); err == nil {
			sess.TOTPEnrollSecret = plain
			if totpExpires.Valid {
				sess.TOTPEnrollSecretExpiresAt = totpExpires.Time
			}
		} else {
			log.Printf("WARNING: Discarding unreadable TOTP enrollment secret for user %d: %v", sess.UserID, err)
		}
	}
	if authMethods.Valid {
		sess.AuthMethods = ParseAuthMethods(authMethods.String)
	}
	if stepUpAt.Valid {
		sess.StepUpAt = stepUpAt.Time
	}
	sess.IsAdmin = sess.IsSiteAdmin || sess.IsDomainAdmin
	return sess, true
}

func (s *SQLStore) Delete(sessionID string) error {
	idHash := HashToken(sessionID)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_, err := s.db.ExecContext(ctx, "DELETE FROM sessions WHERE session_id = ?", idHash)
	return err
}

func (s *SQLStore) DeleteByUserID(userID int) error {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_, err := s.db.ExecContext(ctx, "DELETE FROM sessions WHERE user_id = ?", userID)
	return err
}

func (s *SQLStore) DeleteByUserIDExcept(userID int, keepSessionIDHash string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if keepSessionIDHash == "" {
		_, err := s.db.ExecContext(ctx, "DELETE FROM sessions WHERE user_id = ?", userID)
		return err
	}
	_, err := s.db.ExecContext(ctx, "DELETE FROM sessions WHERE user_id = ? AND session_id <> ?", userID, keepSessionIDHash)
	return err
}

func (s *SQLStore) DeleteByHash(userID int, sessionIDHash string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_, err := s.db.ExecContext(ctx, "DELETE FROM sessions WHERE user_id = ? AND session_id = ?", userID, sessionIDHash)
	return err
}

func (s *SQLStore) ListByUserID(userID int) ([]SessionData, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	rows, err := s.db.QueryContext(ctx, `
		SELECT session_id, user_id, email, expires_at, domain_id, is_domain_admin, is_site_admin,
		       created_at, last_seen_at, ip_address, user_agent, auth_methods, step_up_at, requires_2fa_setup
		FROM sessions
		WHERE user_id = ? AND is_pre_2fa = 0 AND expires_at > UTC_TIMESTAMP()
		ORDER BY last_seen_at DESC, created_at DESC
	`, userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []SessionData
	for rows.Next() {
		var sess SessionData
		var domainID sql.NullInt64
		var authMethods sql.NullString
		var stepUpAt sql.NullTime
		if err := rows.Scan(
			&sess.IDHash, &sess.UserID, &sess.Email, &sess.ExpiresAt, &domainID,
			&sess.IsDomainAdmin, &sess.IsSiteAdmin,
			&sess.CreatedAt, &sess.LastSeenAt, &sess.IPAddress, &sess.UserAgent,
			&authMethods, &stepUpAt, &sess.Requires2FASetup,
		); err != nil {
			return nil, err
		}
		if domainID.Valid {
			sess.DomainID = int(domainID.Int64)
		}
		if authMethods.Valid {
			sess.AuthMethods = ParseAuthMethods(authMethods.String)
		}
		if stepUpAt.Valid {
			sess.StepUpAt = stepUpAt.Time
		}
		sess.IsAdmin = sess.IsSiteAdmin || sess.IsDomainAdmin
		out = append(out, sess)
	}
	return out, rows.Err()
}

func (s *SQLStore) UpdateLastSeen(sessionID string, lastSeen time.Time) error {
	idHash := HashToken(sessionID)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_, err := s.db.ExecContext(ctx, "UPDATE sessions SET last_seen_at = ? WHERE session_id = ?", lastSeen, idHash)
	return err
}

func (s *SQLStore) UpdateStepUp(sessionID string, stepUpAt time.Time, authMethods []string) error {
	idHash := HashToken(sessionID)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if len(authMethods) > 0 {
		var existing sql.NullString
		_ = s.db.QueryRowContext(ctx, "SELECT auth_methods FROM sessions WHERE session_id = ?", idHash).Scan(&existing)
		merged := FormatAuthMethods(MergeAuthMethods(ParseAuthMethods(existing.String), authMethods))
		_, err := s.db.ExecContext(ctx, "UPDATE sessions SET step_up_at = ?, auth_methods = ? WHERE session_id = ?", stepUpAt, merged, idHash)
		return err
	}
	_, err := s.db.ExecContext(ctx, "UPDATE sessions SET step_up_at = ? WHERE session_id = ?", stepUpAt, idHash)
	return err
}

func (s *SQLStore) UpdateSessionPrivileges(sessionID string, domainID int, email string, siteAdmin, domainAdmin bool) error {
	idHash := HashToken(sessionID)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_, err := s.db.ExecContext(ctx, `
		UPDATE sessions
		SET domain_id = ?, email = ?, is_site_admin = ?, is_domain_admin = ?
		WHERE session_id = ?
	`, domainID, email, siteAdmin, domainAdmin, idHash)
	return err
}

func (s *SQLStore) ClearRequires2FASetup(sessionID string) error {
	idHash := HashToken(sessionID)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_, err := s.db.ExecContext(ctx, "UPDATE sessions SET requires_2fa_setup = 0 WHERE session_id = ?", idHash)
	return err
}

func (s *SQLStore) IncrementPre2FAAttempts(sessionID string) (int, error) {
	idHash := HashToken(sessionID)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	res, err := s.db.ExecContext(ctx, `
		UPDATE sessions
		SET pre_2fa_attempts = pre_2fa_attempts + 1
		WHERE session_id = ? AND is_pre_2fa = 1
	`, idHash)
	if err != nil {
		return 0, err
	}
	affected, err := res.RowsAffected()
	if err != nil {
		return 0, err
	}
	if affected == 0 {
		return 0, ErrSessionNotFound
	}

	var attempts int
	err = s.db.QueryRowContext(ctx, `
		SELECT pre_2fa_attempts FROM sessions WHERE session_id = ? AND is_pre_2fa = 1
	`, idHash).Scan(&attempts)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return 0, ErrSessionNotFound
		}
		return 0, err
	}
	return attempts, nil
}

func (s *SQLStore) UpdateTOTPSecret(sessionID, secret string, expiresAt time.Time) error {
	idHash := HashToken(sessionID)
	enc, err := encryptEnrollSecret(secret)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_, err = s.db.ExecContext(ctx, `
		UPDATE sessions SET totp_enroll_secret = ?, totp_enroll_secret_expires_at = ? WHERE session_id = ?
	`, enc, expiresAt, idHash)
	return err
}

func (s *SQLStore) ClearTOTPSecret(sessionID string) error {
	idHash := HashToken(sessionID)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_, err := s.db.ExecContext(ctx, `
		UPDATE sessions SET totp_enroll_secret = NULL, totp_enroll_secret_expires_at = NULL WHERE session_id = ?
	`, idHash)
	return err
}
