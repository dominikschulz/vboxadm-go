package store

import (
	"context"
	"fmt"
)

func (s *SQLStore) GetRetainedDomainNames(ctx context.Context, retentionDays int) (map[string]bool, error) {
	rows, err := s.db.QueryContext(
		ctx,
		"SELECT name FROM domains WHERE deleted_at IS NULL OR deleted_at >= NOW() - INTERVAL ? DAY",
		retentionDays,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	domains := make(map[string]bool)
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			return nil, err
		}
		domains[name] = true
	}
	return domains, rows.Err()
}

func (s *SQLStore) GetRetainedMailboxes(ctx context.Context, retentionDays int) (map[string]bool, error) {
	query := `
		SELECT
			d.name,
			m.local_part
		FROM
			mailboxes m
		JOIN
			domains d ON m.domain_id = d.id
		WHERE
			(m.deleted_at IS NULL OR m.deleted_at >= NOW() - INTERVAL ? DAY)
		AND
			(d.deleted_at IS NULL OR d.deleted_at >= NOW() - INTERVAL ? DAY)
	`
	rows, err := s.db.QueryContext(ctx, query, retentionDays, retentionDays)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	mailboxes := make(map[string]bool)
	for rows.Next() {
		var domainName, localPart string
		if err := rows.Scan(&domainName, &localPart); err != nil {
			return nil, err
		}
		mailboxes[fmt.Sprintf("%s/%s", domainName, localPart)] = true
	}
	return mailboxes, rows.Err()
}

func (s *SQLStore) PurgeExpiredSoftDeletedMailboxes(ctx context.Context, retentionDays int) (int64, error) {
	res, err := s.db.ExecContext(
		ctx,
		"DELETE FROM mailboxes WHERE deleted_at IS NOT NULL AND deleted_at < NOW() - INTERVAL ? DAY",
		retentionDays,
	)
	if err != nil {
		return 0, err
	}
	n, _ := res.RowsAffected()
	return n, nil
}

func (s *SQLStore) PurgeExpiredSoftDeletedDomains(ctx context.Context, retentionDays int) (int64, error) {
	res, err := s.db.ExecContext(
		ctx,
		"DELETE FROM domains WHERE deleted_at IS NOT NULL AND deleted_at < NOW() - INTERVAL ? DAY",
		retentionDays,
	)
	if err != nil {
		return 0, err
	}
	n, _ := res.RowsAffected()
	return n, nil
}

func (s *SQLStore) PurgeStaleVacationNotifications(ctx context.Context, ttlDays int) (int64, error) {
	res, err := s.db.ExecContext(
		ctx,
		"DELETE FROM vacation_notify WHERE notified_at < NOW() - INTERVAL ? DAY",
		ttlDays,
	)
	if err != nil {
		return 0, err
	}
	n, _ := res.RowsAffected()
	return n, nil
}

func (s *SQLStore) PurgeOldAuditLogs(ctx context.Context, retentionDays int) (int64, error) {
	res, err := s.db.ExecContext(
		ctx,
		"DELETE FROM log WHERE created_at < NOW() - INTERVAL ? DAY",
		retentionDays,
	)
	if err != nil {
		return 0, err
	}
	n, _ := res.RowsAffected()
	return n, nil
}
