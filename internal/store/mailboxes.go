package store

import (
	"context"
	"database/sql"
	"strings"
	"time"

	"github.com/dominikschulz/vboxadm-go/internal/model"
)

// MailboxListFilter configures filtering and pagination for mailbox queries.
type MailboxListFilter struct {
	DomainName  string
	DomainNames []string
	DomainID    *int
	MailboxID   *int
	Search      string
	Limit       int
	Offset      int
}

// MailboxListItem holds the joined mailbox + domain + 2FA status row for list views.
type MailboxListItem struct {
	ID                int
	DomainID          int
	LocalPart         string
	DomainName        string
	Name              string
	Quota             int64
	QuotaUsed         sql.NullInt64
	QuotaMessages     sql.NullInt64
	QuotaUpdatedAt    sql.NullTime
	IsActive          bool
	IsSiteAdmin       bool
	IsDomainAdmin     bool
	VacationIsOn      bool
	VacationStartDate sql.NullTime
	VacationEndDate   sql.NullTime
	Has2FA            bool
}

// MailboxCreateParams holds parameters to create a new mailbox.
type MailboxCreateParams struct {
	DomainID          int
	LocalPart         string
	PasswordHash      string
	Name              string
	Quota             int64
	IsActive          bool
	IsDomainAdmin     bool
	IsSiteAdmin       bool
	VacationIsOn      bool
	VacationSubject   string
	VacationBody      string
	VacationStartDate sql.NullTime
	VacationEndDate   sql.NullTime
}

// MailboxUpdateParams holds parameters to update an existing mailbox.
type MailboxUpdateParams struct {
	ID                int
	Name              string
	VacationIsOn      bool
	VacationSubject   string
	VacationBody      string
	VacationStartDate sql.NullTime
	VacationEndDate   sql.NullTime

	UpdateAdminFields bool
	DomainID          int
	LocalPart         string
	Quota             int64
	IsActive          bool

	UpdateRoleFlags bool
	IsDomainAdmin   bool
	IsSiteAdmin     bool

	PasswordHash *string
}

// SoftDeletedMailbox represents a soft-deleted mailbox awaiting retention expiry or restoration.
type SoftDeletedMailbox struct {
	ID            int
	DomainID      int
	LocalPart     string
	DomainName    string
	DomainDeleted bool
	Name          string
	DeletedAt     time.Time
}

func buildMailboxWhere(filter MailboxListFilter) (string, []any) {
	var wb strings.Builder
	wb.WriteString(" WHERE m.deleted_at IS NULL AND d.deleted_at IS NULL")
	var args []any

	if filter.DomainName != "" {
		wb.WriteString(" AND d.name = ?")
		args = append(args, filter.DomainName)
	}
	if filter.DomainID != nil {
		wb.WriteString(" AND m.domain_id = ?")
		args = append(args, *filter.DomainID)
	}
	if len(filter.DomainNames) > 0 {
		wb.WriteString(" AND d.name IN (")
		for i, dn := range filter.DomainNames {
			if i > 0 {
				wb.WriteString(", ")
			}
			wb.WriteString("?")
			args = append(args, dn)
		}
		wb.WriteString(")")
	}
	if filter.MailboxID != nil {
		wb.WriteString(" AND m.id = ?")
		args = append(args, *filter.MailboxID)
	}
	if filter.Search != "" {
		like := "%" + EscapeLike(filter.Search) + "%"
		wb.WriteString(" AND (m.local_part LIKE ? OR m.name LIKE ? OR CONCAT(m.local_part, '@', d.name) LIKE ?)")
		args = append(args, like, like, like)
	}
	return wb.String(), args
}

func (s *SQLStore) CountMailboxes(ctx context.Context, filter MailboxListFilter) (int, error) {
	whereClause, args := buildMailboxWhere(filter)
	query := `
		SELECT COUNT(*)
		FROM mailboxes m
		JOIN domains d ON m.domain_id = d.id
	` + whereClause

	var total int
	err := s.db.QueryRowContext(ctx, query, args...).Scan(&total)
	return total, err
}

func (s *SQLStore) ListMailboxes(ctx context.Context, filter MailboxListFilter) ([]MailboxListItem, error) {
	whereClause, args := buildMailboxWhere(filter)
	query := `
		SELECT
			m.id,
			m.domain_id,
			m.local_part,
			d.name,
			m.name,
			m.quota,
			m.is_active,
			m.is_site_admin,
			m.is_domain_admin,
			m.vacation_is_on,
			m.vacation_start_date,
			m.vacation_end_date,
			COALESCE(ts.is_active, 0),
			q.bytes,
			q.messages,
			q.updated_at
		FROM
			mailboxes m
		JOIN
			domains d ON m.domain_id = d.id
		LEFT JOIN
			totp_secrets ts ON m.id = ts.mailbox_id AND ts.is_active = 1
		LEFT JOIN
			mailbox_quota_usage q ON q.username = CONCAT(m.local_part, '@', d.name)
	` + whereClause + `
		ORDER BY
			d.name, m.local_part
		LIMIT ? OFFSET ?
	`
	args = append(args, filter.Limit, filter.Offset)

	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []MailboxListItem
	for rows.Next() {
		var item MailboxListItem
		if err := rows.Scan(
			&item.ID, &item.DomainID, &item.LocalPart, &item.DomainName, &item.Name,
			&item.Quota, &item.IsActive, &item.IsSiteAdmin, &item.IsDomainAdmin,
			&item.VacationIsOn, &item.VacationStartDate, &item.VacationEndDate,
			&item.Has2FA, &item.QuotaUsed, &item.QuotaMessages, &item.QuotaUpdatedAt,
		); err != nil {
			return nil, err
		}
		out = append(out, item)
	}
	return out, rows.Err()
}

func (s *SQLStore) GetMailboxByID(ctx context.Context, id int) (model.Mailbox, error) {
	query := "SELECT " + mailboxSafeColumns + " FROM mailboxes WHERE id = ? AND deleted_at IS NULL"
	return scanMailbox(s.db.QueryRowContext(ctx, query, id))
}

func (s *SQLStore) GetMailboxForEdit(ctx context.Context, id int, domainIDFilter *int, mailboxIDFilter *int) (model.Mailbox, error) {
	var qb strings.Builder
	qb.WriteString("SELECT " + mailboxSafeColumns + " FROM mailboxes WHERE id = ? AND deleted_at IS NULL")
	args := []any{id}

	if domainIDFilter != nil {
		qb.WriteString(" AND domain_id = ?")
		args = append(args, *domainIDFilter)
	}
	if mailboxIDFilter != nil {
		qb.WriteString(" AND id = ?")
		args = append(args, *mailboxIDFilter)
	}

	return scanMailbox(s.db.QueryRowContext(ctx, qb.String(), args...))
}

func (s *SQLStore) CountSoftDeletedMailbox(ctx context.Context, domainID int, localPart string) (int, error) {
	var count int
	err := s.db.QueryRowContext(
		ctx,
		"SELECT COUNT(*) FROM mailboxes WHERE domain_id = ? AND local_part = ? AND deleted_at IS NOT NULL",
		domainID, localPart,
	).Scan(&count)
	return count, err
}

func (s *SQLStore) CreateMailbox(ctx context.Context, p MailboxCreateParams) (int, error) {
	query := `
		INSERT INTO mailboxes (
			domain_id, local_part, password, name, quota, is_active,
			is_domain_admin, is_site_admin,
			vacation_is_on, vacation_subject, vacation_body,
			vacation_start_date, vacation_end_date
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
	`
	res, err := s.db.ExecContext(
		ctx,
		query,
		p.DomainID, p.LocalPart, p.PasswordHash, p.Name, p.Quota, p.IsActive,
		p.IsDomainAdmin, p.IsSiteAdmin,
		p.VacationIsOn, p.VacationSubject, p.VacationBody,
		p.VacationStartDate, p.VacationEndDate,
	)
	if err != nil {
		return 0, err
	}
	id, err := res.LastInsertId()
	return int(id), err
}

func (s *SQLStore) UpdateMailbox(ctx context.Context, p MailboxUpdateParams) error {
	var qb strings.Builder
	args := []any{}
	qb.WriteString(`
		UPDATE mailboxes
		SET
			name = ?
		  , vacation_is_on = ?
		  , vacation_subject = ?
		  , vacation_body = ?
		  , vacation_start_date = ?
		  , vacation_end_date = ?
	`)
	args = append(args, p.Name, p.VacationIsOn, p.VacationSubject, p.VacationBody, p.VacationStartDate, p.VacationEndDate)

	if p.UpdateAdminFields {
		qb.WriteString(`
			, domain_id = ?
			, local_part = ?
			, quota = ?
			, is_active = ?
		`)
		args = append(args, p.DomainID, p.LocalPart, p.Quota, p.IsActive)
	}
	if p.UpdateRoleFlags {
		qb.WriteString(`
			, is_domain_admin = ?
			, is_site_admin = ?
		`)
		args = append(args, p.IsDomainAdmin, p.IsSiteAdmin)
	}
	if p.PasswordHash != nil {
		qb.WriteString(", password = ?, pw_ts = NOW()")
		args = append(args, *p.PasswordHash)
	}
	qb.WriteString(" WHERE id = ? AND deleted_at IS NULL")
	args = append(args, p.ID)

	_, err := s.db.ExecContext(ctx, qb.String(), args...)
	return err
}

func (s *SQLStore) SoftDeleteMailbox(ctx context.Context, id int) error {
	_, err := s.db.ExecContext(ctx, "UPDATE mailboxes SET deleted_at = NOW() WHERE id = ? AND deleted_at IS NULL", id)
	return err
}

func (s *SQLStore) CountSiteAdmins(ctx context.Context) (int, error) {
	var count int
	err := s.db.QueryRowContext(ctx, "SELECT COUNT(*) FROM mailboxes WHERE is_site_admin = 1 AND deleted_at IS NULL").Scan(&count)
	return count, err
}

func (s *SQLStore) UpdateMailboxPasswordByEmail(ctx context.Context, localPart, domainName, passwordHash string) (int64, error) {
	query := `
		UPDATE mailboxes
		SET password = ?, pw_ts = NOW()
		WHERE local_part = ?
		  AND domain_id = (SELECT id FROM domains WHERE name = ? AND deleted_at IS NULL)
		  AND deleted_at IS NULL
	`
	res, err := s.db.ExecContext(ctx, query, passwordHash, localPart, domainName)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

func (s *SQLStore) ListSoftDeletedMailboxes(ctx context.Context) ([]SoftDeletedMailbox, error) {
	query := `
		SELECT
			m.id,
			m.domain_id,
			m.local_part,
			d.name,
			(d.deleted_at IS NOT NULL) AS domain_deleted,
			m.name,
			m.deleted_at
		FROM
			mailboxes m
		JOIN
			domains d ON m.domain_id = d.id
		WHERE
			m.deleted_at IS NOT NULL
		ORDER BY
			m.deleted_at DESC, d.name, m.local_part
	`
	rows, err := s.db.QueryContext(ctx, query)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []SoftDeletedMailbox
	for rows.Next() {
		var mb SoftDeletedMailbox
		if err := rows.Scan(&mb.ID, &mb.DomainID, &mb.LocalPart, &mb.DomainName, &mb.DomainDeleted, &mb.Name, &mb.DeletedAt); err != nil {
			return nil, err
		}
		out = append(out, mb)
	}
	return out, rows.Err()
}

func (s *SQLStore) GetSoftDeletedMailboxByID(ctx context.Context, id int) (model.Mailbox, bool, error) {
	query := `
		SELECT
			m.id, m.domain_id, m.local_part, m.name,
			m.is_active, m.quota, m.max_msg_size, m.is_domain_admin, m.is_site_admin,
			m.pw_ts, m.pw_lock, m.vacation_is_on, m.vacation_subject, m.vacation_body,
			m.vacation_start_date, m.vacation_end_date, m.created_at, m.updated_at,
			(d.deleted_at IS NOT NULL) AS domain_deleted
		FROM mailboxes m
		JOIN domains d ON m.domain_id = d.id
		WHERE m.id = ? AND m.deleted_at IS NOT NULL
	`
	var m model.Mailbox
	var domainDeleted bool
	err := s.db.QueryRowContext(ctx, query, id).Scan(
		&m.ID, &m.DomainID, &m.LocalPart, &m.Name,
		&m.IsActive, &m.Quota, &m.MaxMsgSize, &m.IsDomainAdmin, &m.IsSiteAdmin,
		&m.PwTs, &m.PwLock, &m.VacationIsOn, &m.VacationSubject, &m.VacationBody,
		&m.VacationStartDate, &m.VacationEndDate, &m.CreatedAt, &m.UpdatedAt,
		&domainDeleted,
	)
	return m, domainDeleted, err
}

func (s *SQLStore) RestoreMailbox(ctx context.Context, id int) error {
	res, err := s.db.ExecContext(ctx, "UPDATE mailboxes SET deleted_at = NULL WHERE id = ? AND deleted_at IS NOT NULL", id)
	if err != nil {
		return err
	}
	if n, err := res.RowsAffected(); err == nil && n == 0 {
		return sql.ErrNoRows
	}
	return nil
}

func (s *SQLStore) PurgeMailbox(ctx context.Context, id int) error {
	res, err := s.db.ExecContext(ctx, "DELETE FROM mailboxes WHERE id = ? AND deleted_at IS NOT NULL", id)
	if err != nil {
		return err
	}
	if n, err := res.RowsAffected(); err == nil && n == 0 {
		return sql.ErrNoRows
	}
	return nil
}

// GetMailboxQuotaUsage returns the real-time quota usage mirrored by Dovecot's quota_clone plugin.
// If no row exists for the username yet, it returns (zero, false, nil).
func (s *SQLStore) GetMailboxQuotaUsage(ctx context.Context, username string) (model.MailboxQuotaUsage, bool, error) {
	norm := strings.ToLower(strings.TrimSpace(username))
	if norm == "" {
		return model.MailboxQuotaUsage{}, false, nil
	}
	var u model.MailboxQuotaUsage
	err := s.db.QueryRowContext(
		ctx,
		"SELECT username, bytes, messages, updated_at FROM mailbox_quota_usage WHERE username = ?",
		norm,
	).Scan(&u.Username, &u.Bytes, &u.Messages, &u.UpdatedAt)
	if err == sql.ErrNoRows {
		return model.MailboxQuotaUsage{}, false, nil
	}
	if err != nil {
		return model.MailboxQuotaUsage{}, false, err
	}
	return u, true, nil
}

// RenameMailboxQuotaUsage updates the username key in mailbox_quota_usage when a mailbox is renamed.
func (s *SQLStore) RenameMailboxQuotaUsage(ctx context.Context, oldUsername, newUsername string) error {
	oldU := strings.ToLower(strings.TrimSpace(oldUsername))
	newU := strings.ToLower(strings.TrimSpace(newUsername))
	if oldU == "" || newU == "" || oldU == newU {
		return nil
	}
	_, err := s.db.ExecContext(
		ctx,
		"UPDATE IGNORE mailbox_quota_usage SET username = ? WHERE username = ?",
		newU, oldU,
	)
	return err
}
