package store

import (
	"context"
	"database/sql"
	"strings"
)

// LogListFilter configures filtering and pagination for audit log queries.
type LogListFilter struct {
	ActorDomainName  string
	ActorDomainNames []string
	ActorDomainID    *int
	ActorMailboxID   *int
	Search           string
	Limit            int
	Offset           int
}

// LogEntry holds a single joined row from the audit log table.
type LogEntry struct {
	ID          int
	ActorEmail  string
	Action      string
	TargetType  string
	TargetID    int
	StateBefore sql.NullString
	StateAfter  sql.NullString
	CreatedAt   string
}

const logFromJoins = `
	FROM
		log l
	LEFT JOIN
		mailboxes actor ON l.mailbox_id = actor.id
	LEFT JOIN
		domains actor_domain ON actor.domain_id = actor_domain.id
`

func buildLogWhere(filter LogListFilter) (string, []any) {
	var wb strings.Builder
	wb.WriteString(" WHERE 1=1")
	var args []any

	if filter.ActorDomainName != "" {
		wb.WriteString(" AND actor_domain.name = ?")
		args = append(args, filter.ActorDomainName)
	}
	if filter.ActorDomainID != nil {
		wb.WriteString(" AND actor.domain_id = ?")
		args = append(args, *filter.ActorDomainID)
	}
	if len(filter.ActorDomainNames) > 0 {
		wb.WriteString(" AND actor_domain.name IN (")
		for i, dn := range filter.ActorDomainNames {
			if i > 0 {
				wb.WriteString(", ")
			}
			wb.WriteString("?")
			args = append(args, dn)
		}
		wb.WriteString(")")
	}
	if filter.ActorMailboxID != nil {
		wb.WriteString(" AND l.mailbox_id = ?")
		args = append(args, *filter.ActorMailboxID)
	}
	if filter.Search != "" {
		like := "%" + EscapeLike(filter.Search) + "%"
		wb.WriteString(`
			AND (
				l.action LIKE ?
				OR l.target_type LIKE ?
				OR COALESCE(CONCAT(actor.local_part, '@', actor_domain.name), 'system') LIKE ?
				OR COALESCE(l.state_before, '') LIKE ?
				OR COALESCE(l.state_after, '') LIKE ?
			)
		`)
		args = append(args, like, like, like, like, like)
	}
	return wb.String(), args
}

func (s *SQLStore) InsertAuditLog(ctx context.Context, mailboxID int, action, targetType string, targetID int, stateBefore, stateAfter string) error {
	var actorArg any
	if mailboxID > 0 {
		actorArg = mailboxID
	}
	query := `
		INSERT INTO log
			(mailbox_id, action, target_type, target_id, state_before, state_after)
		VALUES
			(?, ?, ?, ?, ?, ?)
	`
	_, err := s.db.ExecContext(ctx, query, actorArg, action, targetType, targetID, stateBefore, stateAfter)
	return err
}

func (s *SQLStore) CountLogs(ctx context.Context, filter LogListFilter) (int, error) {
	whereClause, args := buildLogWhere(filter)
	query := "SELECT COUNT(*) " + logFromJoins + whereClause
	var count int
	err := s.db.QueryRowContext(ctx, query, args...).Scan(&count)
	return count, err
}

func (s *SQLStore) ListLogs(ctx context.Context, filter LogListFilter) ([]LogEntry, error) {
	whereClause, args := buildLogWhere(filter)
	query := `
		SELECT
			l.id,
			COALESCE(CONCAT(actor.local_part, '@', actor_domain.name), 'system') AS actor_email,
			l.action,
			l.target_type,
			l.target_id,
			l.state_before,
			l.state_after,
			l.created_at
	` + logFromJoins + whereClause + `
		ORDER BY
			l.created_at DESC, l.id DESC
		LIMIT ? OFFSET ?
	`
	args = append(args, filter.Limit, filter.Offset)

	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []LogEntry
	for rows.Next() {
		var entry LogEntry
		if err := rows.Scan(
			&entry.ID, &entry.ActorEmail, &entry.Action, &entry.TargetType,
			&entry.TargetID, &entry.StateBefore, &entry.StateAfter, &entry.CreatedAt,
		); err != nil {
			return nil, err
		}
		out = append(out, entry)
	}
	return out, rows.Err()
}
