package store

import (
	"context"
	"strings"

	"github.com/dominikschulz/vboxadm-go/internal/model"
)

// AliasListFilter configures filtering and pagination for alias queries.
type AliasListFilter struct {
	DomainName  string
	DomainNames []string
	DomainID    *int
	GotoEmail   string
	Search      string
	Limit       int
	Offset      int
}

// AliasListItem holds a joined alias + domain row for list views.
type AliasListItem struct {
	ID         int
	DomainID   int
	LocalPart  string
	DomainName string
	Goto       string
	IsActive   bool
}

func buildAliasWhere(filter AliasListFilter) (string, []any) {
	var wb strings.Builder
	wb.WriteString(" WHERE d.deleted_at IS NULL")
	var args []any

	if filter.DomainName != "" {
		wb.WriteString(" AND d.name = ?")
		args = append(args, filter.DomainName)
	}
	if filter.DomainID != nil {
		wb.WriteString(" AND a.domain_id = ?")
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
	if filter.GotoEmail != "" {
		wb.WriteString(" AND a.goto = ?")
		args = append(args, filter.GotoEmail)
	}
	if filter.Search != "" {
		like := "%" + EscapeLike(filter.Search) + "%"
		wb.WriteString(" AND (a.local_part LIKE ? OR a.goto LIKE ? OR CONCAT(a.local_part, '@', d.name) LIKE ?)")
		args = append(args, like, like, like)
	}
	return wb.String(), args
}

func (s *SQLStore) CountAliases(ctx context.Context, filter AliasListFilter) (int, error) {
	whereClause, args := buildAliasWhere(filter)
	query := `
		SELECT COUNT(*)
		FROM aliases a
		JOIN domains d ON a.domain_id = d.id
	` + whereClause

	var total int
	err := s.db.QueryRowContext(ctx, query, args...).Scan(&total)
	return total, err
}

func (s *SQLStore) ListAliases(ctx context.Context, filter AliasListFilter) ([]AliasListItem, error) {
	whereClause, args := buildAliasWhere(filter)
	query := `
		SELECT
			a.id,
			a.domain_id,
			a.local_part,
			d.name,
			a.goto,
			a.is_active
		FROM
			aliases a
		JOIN
			domains d ON a.domain_id = d.id
	` + whereClause + `
		ORDER BY
			d.name, a.local_part
		LIMIT ? OFFSET ?
	`
	args = append(args, filter.Limit, filter.Offset)

	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []AliasListItem
	for rows.Next() {
		var a AliasListItem
		if err := rows.Scan(&a.ID, &a.DomainID, &a.LocalPart, &a.DomainName, &a.Goto, &a.IsActive); err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

func (s *SQLStore) GetAliasByID(ctx context.Context, id int) (model.Alias, error) {
	query := "SELECT " + aliasColumns + " FROM aliases WHERE id = ?"
	return scanAlias(s.db.QueryRowContext(ctx, query, id))
}

func (s *SQLStore) GetAliasWithDomain(ctx context.Context, id int, domainIDFilter *int) (model.Alias, string, error) {
	var qb strings.Builder
	qb.WriteString(`
		SELECT
			a.id, a.domain_id, a.local_part, a.goto, a.is_active, a.created_at, a.updated_at,
			d.name
		FROM aliases a
		JOIN domains d ON a.domain_id = d.id
		WHERE a.id = ? AND d.deleted_at IS NULL
	`)
	args := []any{id}
	if domainIDFilter != nil {
		qb.WriteString(" AND a.domain_id = ?")
		args = append(args, *domainIDFilter)
	}

	var a model.Alias
	var domainName string
	err := s.db.QueryRowContext(ctx, qb.String(), args...).Scan(
		&a.ID, &a.DomainID, &a.LocalPart, &a.Goto, &a.IsActive, &a.CreatedAt, &a.UpdatedAt,
		&domainName,
	)
	return a, domainName, err
}

func (s *SQLStore) CreateAlias(ctx context.Context, domainID int, localPart, gotoAddr string, isActive bool) (int, error) {
	res, err := s.db.ExecContext(
		ctx,
		"INSERT INTO aliases (domain_id, local_part, goto, is_active) VALUES (?, ?, ?, ?)",
		domainID, localPart, gotoAddr, isActive,
	)
	if err != nil {
		return 0, err
	}
	id, err := res.LastInsertId()
	return int(id), err
}

func (s *SQLStore) UpdateAlias(ctx context.Context, id, domainID int, localPart, gotoAddr string, isActive bool) error {
	_, err := s.db.ExecContext(
		ctx,
		"UPDATE aliases SET domain_id = ?, local_part = ?, goto = ?, is_active = ? WHERE id = ?",
		domainID, localPart, gotoAddr, isActive, id,
	)
	return err
}

func (s *SQLStore) DeleteAlias(ctx context.Context, id int) error {
	_, err := s.db.ExecContext(ctx, "DELETE FROM aliases WHERE id = ?", id)
	return err
}
