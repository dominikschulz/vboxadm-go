package store

import (
	"context"
	"database/sql"
	"errors"
	"strings"

	"github.com/dominikschulz/vboxadm-go/internal/model"
)

// OIDCUserClaims holds live mailbox identity claims for OIDC id_token and /oauth/userinfo.
type OIDCUserClaims struct {
	MailboxID      int
	Email          string // canonical lowercase <local>@<domain>
	Name           string
	IsActive       bool
	DomainIsActive bool
}

// OIDCStore defines persistence operations for single-use OIDC auth codes and short-lived access tokens.
type OIDCStore interface {
	CreateOAuthAuthorizationCode(ctx context.Context, code model.OAuthAuthorizationCode) error
	ConsumeOAuthAuthorizationCode(ctx context.Context, codeHash string) (model.OAuthAuthorizationCode, bool, error)
	CreateOAuthAccessToken(ctx context.Context, tok model.OAuthAccessToken) error
	GetOAuthAccessToken(ctx context.Context, tokenHash string) (model.OAuthAccessToken, error)
	DeleteOAuthTokensByMailbox(ctx context.Context, mailboxID int) error
	PurgeExpiredOAuthRecords(ctx context.Context) (int64, error)
	GetOIDCUserClaims(ctx context.Context, mailboxID int) (OIDCUserClaims, error)
}

func (s *SQLStore) CreateOAuthAuthorizationCode(ctx context.Context, code model.OAuthAuthorizationCode) error {
	_, err := s.db.ExecContext(ctx, `
		INSERT INTO oauth_authorization_codes (
			code_hash, client_id, mailbox_id, redirect_uri, scope, code_challenge, nonce, amr, expires_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
	`, code.CodeHash, code.ClientID, code.MailboxID, code.RedirectURI,
		code.Scope, code.CodeChallenge, code.Nonce, code.AMR, code.ExpiresAt)
	return err
}

func (s *SQLStore) ConsumeOAuthAuthorizationCode(ctx context.Context, codeHash string) (model.OAuthAuthorizationCode, bool, error) {
	if codeHash == "" {
		return model.OAuthAuthorizationCode{}, false, nil
	}

	// Atomically claim the single-use code only if unused and unexpired.
	res, err := s.db.ExecContext(ctx, `
		UPDATE oauth_authorization_codes
		SET used_at = UTC_TIMESTAMP()
		WHERE code_hash = ? AND used_at IS NULL AND expires_at > UTC_TIMESTAMP()
	`, codeHash)
	if err != nil {
		return model.OAuthAuthorizationCode{}, false, err
	}
	n, err := res.RowsAffected()
	if err != nil || n == 0 {
		return model.OAuthAuthorizationCode{}, false, err
	}

	var code model.OAuthAuthorizationCode
	err = s.db.QueryRowContext(ctx, `
		SELECT code_hash, client_id, mailbox_id, redirect_uri, scope, code_challenge, nonce, amr, expires_at, used_at, created_at
		FROM oauth_authorization_codes
		WHERE code_hash = ?
	`, codeHash).Scan(
		&code.CodeHash, &code.ClientID, &code.MailboxID, &code.RedirectURI,
		&code.Scope, &code.CodeChallenge, &code.Nonce, &code.AMR,
		&code.ExpiresAt, &code.UsedAt, &code.CreatedAt,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return model.OAuthAuthorizationCode{}, false, nil
	}
	if err != nil {
		return model.OAuthAuthorizationCode{}, false, err
	}
	return code, true, nil
}

func (s *SQLStore) CreateOAuthAccessToken(ctx context.Context, tok model.OAuthAccessToken) error {
	_, err := s.db.ExecContext(ctx, `
		INSERT INTO oauth_access_tokens (token_hash, client_id, mailbox_id, scope, expires_at)
		VALUES (?, ?, ?, ?, ?)
	`, tok.TokenHash, tok.ClientID, tok.MailboxID, tok.Scope, tok.ExpiresAt)
	return err
}

func (s *SQLStore) GetOAuthAccessToken(ctx context.Context, tokenHash string) (model.OAuthAccessToken, error) {
	var tok model.OAuthAccessToken
	err := s.db.QueryRowContext(ctx, `
		SELECT token_hash, client_id, mailbox_id, scope, expires_at, created_at
		FROM oauth_access_tokens
		WHERE token_hash = ? AND expires_at > UTC_TIMESTAMP()
	`, tokenHash).Scan(&tok.TokenHash, &tok.ClientID, &tok.MailboxID, &tok.Scope, &tok.ExpiresAt, &tok.CreatedAt)
	return tok, err
}

func (s *SQLStore) DeleteOAuthTokensByMailbox(ctx context.Context, mailboxID int) error {
	_, err1 := s.db.ExecContext(ctx, "DELETE FROM oauth_authorization_codes WHERE mailbox_id = ?", mailboxID)
	_, err2 := s.db.ExecContext(ctx, "DELETE FROM oauth_access_tokens WHERE mailbox_id = ?", mailboxID)
	return errors.Join(err1, err2)
}

func (s *SQLStore) PurgeExpiredOAuthRecords(ctx context.Context) (int64, error) {
	res1, err := s.db.ExecContext(ctx, "DELETE FROM oauth_authorization_codes WHERE expires_at < UTC_TIMESTAMP() OR used_at IS NOT NULL")
	if err != nil {
		return 0, err
	}
	res2, err := s.db.ExecContext(ctx, "DELETE FROM oauth_access_tokens WHERE expires_at < UTC_TIMESTAMP()")
	if err != nil {
		return 0, err
	}
	n1, _ := res1.RowsAffected()
	n2, _ := res2.RowsAffected()
	return n1 + n2, nil
}

func (s *SQLStore) GetOIDCUserClaims(ctx context.Context, mailboxID int) (OIDCUserClaims, error) {
	var localPart, domainName string
	var c OIDCUserClaims
	err := s.db.QueryRowContext(ctx, `
		SELECT m.id, m.local_part, d.name, m.name, m.is_active, d.is_active
		FROM mailboxes m
		JOIN domains d ON m.domain_id = d.id
		WHERE m.id = ? AND m.deleted_at IS NULL AND d.deleted_at IS NULL
	`, mailboxID).Scan(&c.MailboxID, &localPart, &domainName, &c.Name, &c.IsActive, &c.DomainIsActive)
	if err != nil {
		return OIDCUserClaims{}, err
	}
	c.Email = strings.ToLower(strings.TrimSpace(localPart) + "@" + strings.TrimSpace(domainName))
	return c, nil
}
