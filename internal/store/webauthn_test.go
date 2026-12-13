package store

import (
	"database/sql"
	"regexp"
	"testing"
	"time"

	"github.com/DATA-DOG/go-sqlmock"
	"github.com/dominikschulz/vboxadm-go/internal/model"
)

func TestWebAuthnStore_LifecycleAndMultiDomainFilters(t *testing.T) {
	db, mock, err := sqlmock.New()
	if err != nil {
		t.Fatalf("sqlmock.New: %v", err)
	}
	defer db.Close()

	st := New(db)
	ctx := t.Context()
	now := time.Date(2026, 11, 10, 14, 30, 0, 0, time.UTC)

	cred := model.WebAuthnCredential{
		MailboxID:         7,
		RPID:              "mail.example.com",
		CredentialID:      []byte{0x01, 0x02, 0x03, 0x04},
		PublicKey:         []byte{0xa5, 0x01, 0x02},
		AttestationType:   "none",
		AttestationFormat: "none",
		AAGUID:            make([]byte, 16),
		SignCount:         1,
		CloneWarning:      false,
		Attachment:        "platform",
		Transports:        "internal,hybrid",
		FlagsRaw:          0x1d,
		BackupEligible:    true,
		BackupState:       true,
		Name:              "Laptop Passkey",
	}

	// 1. CreateWebAuthnCredential
	mock.ExpectExec("INSERT INTO webauthn_credentials").
		WithArgs(
			cred.MailboxID, cred.RPID, cred.CredentialID, cred.PublicKey,
			cred.AttestationType, cred.AttestationFormat, cred.AAGUID, cred.SignCount, cred.CloneWarning,
			cred.Attachment, cred.Transports, cred.FlagsRaw, cred.BackupEligible, cred.BackupState, cred.Name,
		).
		WillReturnResult(sqlmock.NewResult(12, 1))

	newID, err := st.CreateWebAuthnCredential(ctx, cred)
	if err != nil || newID != 12 {
		t.Fatalf("CreateWebAuthnCredential = (%d, %v), want (12, nil)", newID, err)
	}

	cols := []string{
		"id", "mailbox_id", "rp_id", "credential_id", "public_key",
		"attestation_type", "attestation_format", "aaguid", "sign_count", "clone_warning",
		"attachment", "transports", "flags_raw", "backup_eligible", "backup_state",
		"name", "last_used_at", "created_at", "updated_at",
	}

	// 2. GetWebAuthnCredentialByID
	mock.ExpectQuery("FROM webauthn_credentials WHERE id = \\? AND mailbox_id = \\?").
		WithArgs(12, 7).
		WillReturnRows(sqlmock.NewRows(cols).AddRow(
			12, 7, cred.RPID, cred.CredentialID, cred.PublicKey,
			cred.AttestationType, cred.AttestationFormat, cred.AAGUID, uint32(1), false,
			cred.Attachment, cred.Transports, cred.FlagsRaw, true, true,
			cred.Name, sql.NullTime{}, now, now,
		))
	gotByID, err := st.GetWebAuthnCredentialByID(ctx, 12, 7)
	if err != nil || gotByID.Name != "Laptop Passkey" || !gotByID.BackupEligible {
		t.Fatalf("GetWebAuthnCredentialByID = (%+v, %v)", gotByID, err)
	}

	// 3. GetWebAuthnCredentialByRawID (discoverable passkey lookup)
	mock.ExpectQuery("FROM webauthn_credentials WHERE rp_id = \\? AND credential_id = \\?").
		WithArgs("mail.example.com", cred.CredentialID).
		WillReturnRows(sqlmock.NewRows(cols).AddRow(
			12, 7, cred.RPID, cred.CredentialID, cred.PublicKey,
			cred.AttestationType, cred.AttestationFormat, cred.AAGUID, uint32(1), false,
			cred.Attachment, cred.Transports, cred.FlagsRaw, true, true,
			cred.Name, sql.NullTime{Time: now, Valid: true}, now, now,
		))
	gotByRaw, err := st.GetWebAuthnCredentialByRawID(ctx, "mail.example.com", cred.CredentialID)
	if err != nil || gotByRaw.MailboxID != 7 || !gotByRaw.LastUsedAt.Valid {
		t.Fatalf("GetWebAuthnCredentialByRawID = (%+v, %v)", gotByRaw, err)
	}

	// 4. ListWebAuthnCredentialsByMailbox & CountWebAuthnCredentialsByMailbox
	mock.ExpectQuery("FROM webauthn_credentials WHERE mailbox_id = \\? AND rp_id = \\? ORDER BY created_at DESC").
		WithArgs(7, "mail.example.com").
		WillReturnRows(sqlmock.NewRows(cols).AddRow(
			12, 7, cred.RPID, cred.CredentialID, cred.PublicKey,
			cred.AttestationType, cred.AttestationFormat, cred.AAGUID, uint32(1), false,
			cred.Attachment, cred.Transports, cred.FlagsRaw, true, true,
			cred.Name, sql.NullTime{}, now, now,
		))
	listed, err := st.ListWebAuthnCredentialsByMailbox(ctx, 7, "mail.example.com")
	if err != nil || len(listed) != 1 {
		t.Fatalf("ListWebAuthnCredentialsByMailbox = (%d, %v)", len(listed), err)
	}

	mock.ExpectQuery(regexp.QuoteMeta("SELECT COUNT(*) FROM webauthn_credentials WHERE mailbox_id = ? AND rp_id = ?")).
		WithArgs(7, "mail.example.com").
		WillReturnRows(sqlmock.NewRows([]string{"count"}).AddRow(2))
	cnt, err := st.CountWebAuthnCredentialsByMailbox(ctx, 7, "mail.example.com")
	if err != nil || cnt != 2 {
		t.Fatalf("CountWebAuthnCredentialsByMailbox = (%d, %v), want (2, nil)", cnt, err)
	}

	// 5. UpdateWebAuthnCredentialSignCount
	mock.ExpectExec("UPDATE webauthn_credentials").
		WithArgs(uint32(5), false, true, uint8(0x1d), 12).
		WillReturnResult(sqlmock.NewResult(0, 1))
	if err := st.UpdateWebAuthnCredentialSignCount(ctx, 12, 5, false, true, 0x1d); err != nil {
		t.Fatalf("UpdateWebAuthnCredentialSignCount: %v", err)
	}

	// 6. ListMailboxesWithWebAuthn
	mock.ExpectQuery(regexp.QuoteMeta("SELECT DISTINCT mailbox_id FROM webauthn_credentials WHERE mailbox_id IN (?, ?)")).
		WithArgs(7, 8).
		WillReturnRows(sqlmock.NewRows([]string{"mailbox_id"}).AddRow(7))
	withWA, err := st.ListMailboxesWithWebAuthn(ctx, []int{7, 8})
	if err != nil || !withWA[7] || withWA[8] {
		t.Fatalf("ListMailboxesWithWebAuthn = (%+v, %v)", withWA, err)
	}

	// 7. DeleteWebAuthnCredential & DeleteAllWebAuthnCredentialsForMailbox
	mock.ExpectExec(regexp.QuoteMeta("DELETE FROM webauthn_credentials WHERE id = ? AND mailbox_id = ?")).
		WithArgs(12, 7).
		WillReturnResult(sqlmock.NewResult(0, 1))
	if err := st.DeleteWebAuthnCredential(ctx, 12, 7); err != nil {
		t.Fatalf("DeleteWebAuthnCredential: %v", err)
	}

	mock.ExpectExec(regexp.QuoteMeta("DELETE FROM webauthn_credentials WHERE mailbox_id = ?")).
		WithArgs(7).
		WillReturnResult(sqlmock.NewResult(0, 2))
	if err := st.DeleteAllWebAuthnCredentialsForMailbox(ctx, 7); err != nil {
		t.Fatalf("DeleteAllWebAuthnCredentialsForMailbox: %v", err)
	}

	// 8. ListActiveDomainsByNames & Multi-domain DomainNames filter
	mock.ExpectQuery(regexp.QuoteMeta("SELECT id, name FROM domains WHERE is_active = 1 AND deleted_at IS NULL AND name IN (?, ?) ORDER BY name")).
		WithArgs("alpha.org", "beta.org").
		WillReturnRows(sqlmock.NewRows([]string{"id", "name"}).
			AddRow(1, "alpha.org").
			AddRow(2, "beta.org"))
	doms, err := st.ListActiveDomainsByNames(ctx, []string{"alpha.org", "beta.org"})
	if err != nil || len(doms) != 2 {
		t.Fatalf("ListActiveDomainsByNames = (%+v, %v)", doms, err)
	}

	mock.ExpectQuery("SELECT COUNT\\(\\*\\) FROM mailboxes m JOIN domains d ON m.domain_id = d.id WHERE m.deleted_at IS NULL AND d.deleted_at IS NULL AND d.name IN \\(\\?, \\?\\)").
		WithArgs("alpha.org", "beta.org").
		WillReturnRows(sqlmock.NewRows([]string{"count"}).AddRow(4))
	mbCnt, err := st.CountMailboxes(ctx, MailboxListFilter{DomainNames: []string{"alpha.org", "beta.org"}})
	if err != nil || mbCnt != 4 {
		t.Fatalf("CountMailboxes(DomainNames) = (%d, %v), want (4, nil)", mbCnt, err)
	}

	if err := mock.ExpectationsWereMet(); err != nil {
		t.Fatalf("unmet sqlmock expectations: %v", err)
	}
}
