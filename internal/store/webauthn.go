package store

import (
	"context"
	"database/sql"
	"strings"

	"github.com/dominikschulz/vboxadm-go/internal/model"
)

// WebAuthnStore defines persistence operations for FIDO2 / Passkey credentials.
type WebAuthnStore interface {
	ListWebAuthnCredentialsByMailbox(ctx context.Context, mailboxID int, rpID string) ([]model.WebAuthnCredential, error)
	CountWebAuthnCredentialsByMailbox(ctx context.Context, mailboxID int, rpID string) (int, error)
	GetWebAuthnCredentialByID(ctx context.Context, id, mailboxID int) (model.WebAuthnCredential, error)
	GetWebAuthnCredentialByRawID(ctx context.Context, rpID string, credentialID []byte) (model.WebAuthnCredential, error)
	CreateWebAuthnCredential(ctx context.Context, cred model.WebAuthnCredential) (int, error)
	UpdateWebAuthnCredentialSignCount(ctx context.Context, id int, signCount uint32, cloneWarning, backupState bool, flagsRaw uint8) error
	DeleteWebAuthnCredential(ctx context.Context, id, mailboxID int) error
	DeleteAllWebAuthnCredentialsForMailbox(ctx context.Context, mailboxID int) error
	ListMailboxesWithWebAuthn(ctx context.Context, mailboxIDs []int) (map[int]bool, error)
}

const webauthnColumns = `
	id, mailbox_id, rp_id, credential_id, public_key,
	attestation_type, attestation_format, aaguid, sign_count, clone_warning,
	attachment, transports, flags_raw, backup_eligible, backup_state,
	name, last_used_at, created_at, updated_at`

func scanWebAuthnCredential(r rowScanner) (model.WebAuthnCredential, error) {
	var c model.WebAuthnCredential
	err := r.Scan(
		&c.ID, &c.MailboxID, &c.RPID, &c.CredentialID, &c.PublicKey,
		&c.AttestationType, &c.AttestationFormat, &c.AAGUID, &c.SignCount, &c.CloneWarning,
		&c.Attachment, &c.Transports, &c.FlagsRaw, &c.BackupEligible, &c.BackupState,
		&c.Name, &c.LastUsedAt, &c.CreatedAt, &c.UpdatedAt,
	)
	return c, err
}

func (s *SQLStore) ListWebAuthnCredentialsByMailbox(ctx context.Context, mailboxID int, rpID string) ([]model.WebAuthnCredential, error) {
	var qb strings.Builder
	qb.WriteString("SELECT " + webauthnColumns + " FROM webauthn_credentials WHERE mailbox_id = ?")
	args := []any{mailboxID}
	if rpID != "" {
		qb.WriteString(" AND rp_id = ?")
		args = append(args, rpID)
	}
	qb.WriteString(" ORDER BY created_at DESC, id DESC")

	rows, err := s.db.QueryContext(ctx, qb.String(), args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []model.WebAuthnCredential
	for rows.Next() {
		c, err := scanWebAuthnCredential(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

func (s *SQLStore) CountWebAuthnCredentialsByMailbox(ctx context.Context, mailboxID int, rpID string) (int, error) {
	var qb strings.Builder
	qb.WriteString("SELECT COUNT(*) FROM webauthn_credentials WHERE mailbox_id = ?")
	args := []any{mailboxID}
	if rpID != "" {
		qb.WriteString(" AND rp_id = ?")
		args = append(args, rpID)
	}
	var count int
	err := s.db.QueryRowContext(ctx, qb.String(), args...).Scan(&count)
	return count, err
}

func (s *SQLStore) GetWebAuthnCredentialByID(ctx context.Context, id, mailboxID int) (model.WebAuthnCredential, error) {
	query := "SELECT " + webauthnColumns + " FROM webauthn_credentials WHERE id = ? AND mailbox_id = ?"
	return scanWebAuthnCredential(s.db.QueryRowContext(ctx, query, id, mailboxID))
}

func (s *SQLStore) GetWebAuthnCredentialByRawID(ctx context.Context, rpID string, credentialID []byte) (model.WebAuthnCredential, error) {
	query := "SELECT " + webauthnColumns + " FROM webauthn_credentials WHERE rp_id = ? AND credential_id = ?"
	return scanWebAuthnCredential(s.db.QueryRowContext(ctx, query, rpID, credentialID))
}

func (s *SQLStore) CreateWebAuthnCredential(ctx context.Context, c model.WebAuthnCredential) (int, error) {
	aaguid := c.AAGUID
	if aaguid == nil {
		aaguid = make([]byte, 16)
	}
	query := `
		INSERT INTO webauthn_credentials (
			mailbox_id, rp_id, credential_id, public_key,
			attestation_type, attestation_format, aaguid, sign_count, clone_warning,
			attachment, transports, flags_raw, backup_eligible, backup_state, name
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
	`
	res, err := s.db.ExecContext(
		ctx,
		query,
		c.MailboxID, c.RPID, c.CredentialID, c.PublicKey,
		c.AttestationType, c.AttestationFormat, aaguid, c.SignCount, c.CloneWarning,
		c.Attachment, c.Transports, c.FlagsRaw, c.BackupEligible, c.BackupState, c.Name,
	)
	if err != nil {
		return 0, err
	}
	id, err := res.LastInsertId()
	return int(id), err
}

func (s *SQLStore) UpdateWebAuthnCredentialSignCount(ctx context.Context, id int, signCount uint32, cloneWarning, backupState bool, flagsRaw uint8) error {
	query := `
		UPDATE webauthn_credentials
		SET sign_count = ?, clone_warning = ?, backup_state = ?, flags_raw = ?, last_used_at = NOW()
		WHERE id = ?
	`
	_, err := s.db.ExecContext(ctx, query, signCount, cloneWarning, backupState, flagsRaw, id)
	return err
}

func (s *SQLStore) DeleteWebAuthnCredential(ctx context.Context, id, mailboxID int) error {
	res, err := s.db.ExecContext(ctx, "DELETE FROM webauthn_credentials WHERE id = ? AND mailbox_id = ?", id, mailboxID)
	if err != nil {
		return err
	}
	if n, err := res.RowsAffected(); err == nil && n == 0 {
		return sql.ErrNoRows
	}
	return nil
}

func (s *SQLStore) DeleteAllWebAuthnCredentialsForMailbox(ctx context.Context, mailboxID int) error {
	_, err := s.db.ExecContext(ctx, "DELETE FROM webauthn_credentials WHERE mailbox_id = ?", mailboxID)
	return err
}

func (s *SQLStore) ListMailboxesWithWebAuthn(ctx context.Context, mailboxIDs []int) (map[int]bool, error) {
	result := make(map[int]bool)
	if len(mailboxIDs) == 0 {
		return result, nil
	}
	var qb strings.Builder
	qb.WriteString("SELECT DISTINCT mailbox_id FROM webauthn_credentials WHERE mailbox_id IN (")
	args := make([]any, 0, len(mailboxIDs))
	for i, id := range mailboxIDs {
		if i > 0 {
			qb.WriteString(", ")
		}
		qb.WriteString("?")
		args = append(args, id)
	}
	qb.WriteString(")")

	rows, err := s.db.QueryContext(ctx, qb.String(), args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	for rows.Next() {
		var id int
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		result[id] = true
	}
	return result, rows.Err()
}
