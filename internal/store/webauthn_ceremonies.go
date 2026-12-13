package store

import (
	"context"
	"database/sql"
	"errors"
	"time"

	"github.com/dominikschulz/vboxadm-go/internal/model"
)

// WebAuthnCeremonyStore defines multi-instance SQL persistence for WebAuthn ceremonies.
type WebAuthnCeremonyStore interface {
	SaveWebAuthnCeremony(ctx context.Context, c model.WebAuthnCeremony) error
	ConsumeWebAuthnCeremony(ctx context.Context, tokenHash, expectedKind string, expectedUserID int) (model.WebAuthnCeremony, bool, error)
	PurgeExpiredWebAuthnCeremonies(ctx context.Context) (int64, error)
}

func (s *SQLStore) SaveWebAuthnCeremony(ctx context.Context, c model.WebAuthnCeremony) error {
	_, err := s.db.ExecContext(ctx, `
		INSERT INTO webauthn_ceremonies (token_hash, kind, user_id, key_name, session_json, expires_at)
		VALUES (?, ?, ?, ?, ?, ?)
	`, c.TokenHash, c.Kind, c.UserID, c.KeyName, c.SessionJSON, c.ExpiresAt)
	return err
}

func (s *SQLStore) ConsumeWebAuthnCeremony(ctx context.Context, tokenHash, expectedKind string, expectedUserID int) (model.WebAuthnCeremony, bool, error) {
	if tokenHash == "" {
		return model.WebAuthnCeremony{}, false, nil
	}

	var c model.WebAuthnCeremony
	err := s.db.QueryRowContext(ctx, `
		SELECT token_hash, kind, user_id, key_name, session_json, expires_at, created_at
		FROM webauthn_ceremonies
		WHERE token_hash = ?
	`, tokenHash).Scan(&c.TokenHash, &c.Kind, &c.UserID, &c.KeyName, &c.SessionJSON, &c.ExpiresAt, &c.CreatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return model.WebAuthnCeremony{}, false, nil
	}
	if err != nil {
		return model.WebAuthnCeremony{}, false, err
	}

	// Atomically delete so no concurrent or replay request can consume the same ceremony token.
	res, err := s.db.ExecContext(ctx, "DELETE FROM webauthn_ceremonies WHERE token_hash = ?", tokenHash)
	if err != nil {
		return model.WebAuthnCeremony{}, false, err
	}
	affected, err := res.RowsAffected()
	if err != nil || affected == 0 {
		return model.WebAuthnCeremony{}, false, err
	}

	if time.Now().After(c.ExpiresAt) {
		return model.WebAuthnCeremony{}, false, nil
	}
	if expectedKind != "" && c.Kind != expectedKind {
		return model.WebAuthnCeremony{}, false, nil
	}
	if expectedUserID > 0 && c.UserID != expectedUserID {
		return model.WebAuthnCeremony{}, false, nil
	}
	return c, true, nil
}

func (s *SQLStore) PurgeExpiredWebAuthnCeremonies(ctx context.Context) (int64, error) {
	res, err := s.db.ExecContext(ctx, "DELETE FROM webauthn_ceremonies WHERE expires_at < UTC_TIMESTAMP()")
	if err != nil {
		return 0, err
	}
	n, _ := res.RowsAffected()
	return n, nil
}
