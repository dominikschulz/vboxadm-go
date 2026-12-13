package store

import (
	"context"
	"database/sql"
	"time"

	"github.com/dominikschulz/vboxadm-go/internal/model"
)

func (s *SQLStore) GetVacationSettings(ctx context.Context, localPart, domainName string) (*model.Mailbox, error) {
	query := `
		SELECT
			m.id,
			m.vacation_is_on,
			m.vacation_subject,
			m.vacation_body,
			m.vacation_start_date,
			m.vacation_end_date
		FROM
			mailboxes m
		JOIN
			domains d ON m.domain_id = d.id
		WHERE
			m.local_part = ?
		AND
			d.name = ?
		AND
			m.is_active = TRUE
		AND
			d.is_active = TRUE
		AND
			d.deleted_at IS NULL
		AND
			m.deleted_at IS NULL
	`

	var v model.Mailbox
	err := s.db.QueryRowContext(ctx, query, localPart, domainName).Scan(
		&v.ID, &v.VacationIsOn, &v.VacationSubject, &v.VacationBody,
		&v.VacationStartDate, &v.VacationEndDate,
	)
	if err != nil {
		return nil, err
	}
	return &v, nil
}

func (s *SQLStore) GetLastVacationNotification(ctx context.Context, onVacation, notified string) (time.Time, bool, error) {
	var notifiedAt time.Time
	err := s.db.QueryRowContext(
		ctx,
		"SELECT notified_at FROM vacation_notify WHERE on_vacation = ? AND notified = ?",
		onVacation, notified,
	).Scan(&notifiedAt)
	if err != nil {
		if err == sql.ErrNoRows {
			return time.Time{}, false, nil
		}
		return time.Time{}, false, err
	}
	return notifiedAt, true, nil
}

func (s *SQLStore) RecordVacationNotification(ctx context.Context, onVacation, notified string, now time.Time) error {
	query := `
		INSERT INTO vacation_notify (on_vacation, notified, notified_at)
		VALUES (?, ?, ?)
		ON DUPLICATE KEY UPDATE notified_at = VALUES(notified_at)
	`
	_, err := s.db.ExecContext(ctx, query, onVacation, notified, now)
	return err
}
