package store

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"strings"

	"github.com/dominikschulz/vboxadm-go/internal/model"
)

const (
	recoveryAlphabet = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789" // 32 unambiguous chars (5 bits/char)
	recoveryCodeLen  = 15                                 // 75 bits of entropy per code (XXXXX-XXXXX-XXXXX)
	recoveryHashPref = "s256$"
)

// RecoveryCodeStore defines persistence operations for single-use 2FA recovery codes.
type RecoveryCodeStore interface {
	ReplaceRecoveryCodes(ctx context.Context, mailboxID int, codeHashes []string) error
	ListUnusedRecoveryCodes(ctx context.Context, mailboxID int) ([]model.RecoveryCode, error)
	CountUnusedRecoveryCodes(ctx context.Context, mailboxID int) (int, error)
	MarkRecoveryCodeUsed(ctx context.Context, id, mailboxID int) (bool, error)
	DeleteRecoveryCodesForMailbox(ctx context.Context, mailboxID int) error
}

// NormalizeRecoveryCode canonicalizes user input (uppercase, removing hyphens and spaces).
func NormalizeRecoveryCode(raw string) string {
	var b strings.Builder
	for _, r := range strings.ToUpper(raw) {
		if (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') {
			b.WriteRune(r)
		}
	}
	return b.String()
}

// HashRecoveryCode hashes a normalized recovery code with a fresh 16-byte random salt using SHA-256.
func HashRecoveryCode(code string) (string, error) {
	norm := NormalizeRecoveryCode(code)
	if norm == "" {
		return "", errors.New("empty recovery code")
	}
	salt := make([]byte, 16)
	if _, err := rand.Read(salt); err != nil {
		return "", err
	}
	h := sha256.New()
	h.Write(salt)
	h.Write([]byte(norm))
	digest := h.Sum(nil)
	return recoveryHashPref + hex.EncodeToString(salt) + "$" + hex.EncodeToString(digest), nil
}

// VerifyRecoveryCode validates a user-entered recovery code against a salted SHA-256 hash in constant time.
func VerifyRecoveryCode(code, storedHash string) bool {
	if !strings.HasPrefix(storedHash, recoveryHashPref) {
		return false
	}
	rest := strings.TrimPrefix(storedHash, recoveryHashPref)
	parts := strings.SplitN(rest, "$", 2)
	if len(parts) != 2 {
		return false
	}
	salt, err := hex.DecodeString(parts[0])
	if err != nil || len(salt) < 8 {
		return false
	}
	expectedDigest, err := hex.DecodeString(parts[1])
	if err != nil || len(expectedDigest) != sha256.Size {
		return false
	}
	norm := NormalizeRecoveryCode(code)
	if norm == "" {
		return false
	}
	h := sha256.New()
	h.Write(salt)
	h.Write([]byte(norm))
	gotDigest := h.Sum(nil)
	return subtle.ConstantTimeCompare(gotDigest, expectedDigest) == 1
}

// GenerateRecoveryCodes generates count high-entropy single-use recovery codes (plaintext + salted hashes).
func GenerateRecoveryCodes(count int) ([]string, []string, error) {
	if count <= 0 {
		count = 10
	}
	plain := make([]string, 0, count)
	hashes := make([]string, 0, count)
	buf := make([]byte, recoveryCodeLen)
	for range count {
		if _, err := rand.Read(buf); err != nil {
			return nil, nil, err
		}
		var sb strings.Builder
		for j, b := range buf {
			if j > 0 && j%5 == 0 {
				sb.WriteByte('-')
			}
			sb.WriteByte(recoveryAlphabet[int(b)%len(recoveryAlphabet)])
		}
		code := sb.String()
		hash, err := HashRecoveryCode(code)
		if err != nil {
			return nil, nil, err
		}
		plain = append(plain, code)
		hashes = append(hashes, hash)
	}
	return plain, hashes, nil
}

func (s *SQLStore) ReplaceRecoveryCodes(ctx context.Context, mailboxID int, codeHashes []string) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()

	if _, err := tx.ExecContext(ctx, "DELETE FROM totp_recovery_codes WHERE mailbox_id = ?", mailboxID); err != nil {
		return err
	}
	for _, h := range codeHashes {
		if _, err := tx.ExecContext(ctx, "INSERT INTO totp_recovery_codes (mailbox_id, code_hash) VALUES (?, ?)", mailboxID, h); err != nil {
			return err
		}
	}
	return tx.Commit()
}

func (s *SQLStore) ListUnusedRecoveryCodes(ctx context.Context, mailboxID int) ([]model.RecoveryCode, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT id, mailbox_id, code_hash, used_at, created_at
		FROM totp_recovery_codes
		WHERE mailbox_id = ? AND used_at IS NULL
		ORDER BY id ASC
	`, mailboxID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []model.RecoveryCode
	for rows.Next() {
		var rc model.RecoveryCode
		if err := rows.Scan(&rc.ID, &rc.MailboxID, &rc.CodeHash, &rc.UsedAt, &rc.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, rc)
	}
	return out, rows.Err()
}

func (s *SQLStore) CountUnusedRecoveryCodes(ctx context.Context, mailboxID int) (int, error) {
	var count int
	err := s.db.QueryRowContext(
		ctx,
		"SELECT COUNT(*) FROM totp_recovery_codes WHERE mailbox_id = ? AND used_at IS NULL",
		mailboxID,
	).Scan(&count)
	return count, err
}

func (s *SQLStore) MarkRecoveryCodeUsed(ctx context.Context, id, mailboxID int) (bool, error) {
	res, err := s.db.ExecContext(ctx, `
		UPDATE totp_recovery_codes
		SET used_at = NOW()
		WHERE id = ? AND mailbox_id = ? AND used_at IS NULL
	`, id, mailboxID)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return false, err
	}
	return n > 0, nil
}

func (s *SQLStore) DeleteRecoveryCodesForMailbox(ctx context.Context, mailboxID int) error {
	_, err := s.db.ExecContext(ctx, "DELETE FROM totp_recovery_codes WHERE mailbox_id = ?", mailboxID)
	return err
}
