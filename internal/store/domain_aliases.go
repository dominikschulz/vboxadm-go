package store

import (
	"context"
	"strings"

	"github.com/dominikschulz/vboxadm-go/internal/model"
)

// DomainAliasListFilter configures filtering for domain alias list queries.
type DomainAliasListFilter struct {
	TargetDomainName string
	DomainNames      []string
	DomainID         *int
	Search           string
}

// DomainAliasListItem holds a joined domain_alias + target domain row.
type DomainAliasListItem struct {
	ID             int
	AliasName      string
	TargetDomain   string
	TargetDomainID int
	IsActive       bool
}

func (s *SQLStore) ListDomainAliases(ctx context.Context, filter DomainAliasListFilter) ([]DomainAliasListItem, error) {
	var qb strings.Builder
	qb.WriteString(`
		SELECT
			da.id,
			da.name,
			d.name AS target_domain,
			da.domain_id,
			da.is_active
		FROM
			domain_aliases da
		JOIN
			domains d ON da.domain_id = d.id
		WHERE
			1=1
	`)

	var args []any
	if filter.TargetDomainName != "" {
		qb.WriteString(" AND d.name = ?")
		args = append(args, filter.TargetDomainName)
	}
	if filter.DomainID != nil {
		qb.WriteString(" AND da.domain_id = ?")
		args = append(args, *filter.DomainID)
	}
	if len(filter.DomainNames) > 0 {
		qb.WriteString(" AND d.name IN (")
		for i, dn := range filter.DomainNames {
			if i > 0 {
				qb.WriteString(", ")
			}
			qb.WriteString("?")
			args = append(args, dn)
		}
		qb.WriteString(")")
	}
	if filter.Search != "" {
		like := "%" + EscapeLike(filter.Search) + "%"
		qb.WriteString(" AND (da.name LIKE ? OR d.name LIKE ?)")
		args = append(args, like, like)
	}
	qb.WriteString(" AND d.deleted_at IS NULL ORDER BY da.name")

	rows, err := s.db.QueryContext(ctx, qb.String(), args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []DomainAliasListItem
	for rows.Next() {
		var da DomainAliasListItem
		if err := rows.Scan(&da.ID, &da.AliasName, &da.TargetDomain, &da.TargetDomainID, &da.IsActive); err != nil {
			return nil, err
		}
		out = append(out, da)
	}
	return out, rows.Err()
}

func (s *SQLStore) GetDomainAliasByID(ctx context.Context, id int) (model.DomainAlias, error) {
	query := "SELECT " + domainAliasColumns + " FROM domain_aliases WHERE id = ?"
	return scanDomainAlias(s.db.QueryRowContext(ctx, query, id))
}

func (s *SQLStore) CreateDomainAlias(ctx context.Context, name string, domainID int, isActive bool) (int, error) {
	res, err := s.db.ExecContext(ctx, "INSERT INTO domain_aliases (name, domain_id, is_active) VALUES (?, ?, ?)", name, domainID, isActive)
	if err != nil {
		return 0, err
	}
	id, err := res.LastInsertId()
	return int(id), err
}

func (s *SQLStore) UpdateDomainAlias(ctx context.Context, id int, name string, domainID int, isActive bool) error {
	_, err := s.db.ExecContext(ctx, "UPDATE domain_aliases SET name = ?, domain_id = ?, is_active = ? WHERE id = ?", name, domainID, isActive, id)
	return err
}

func (s *SQLStore) DeleteDomainAlias(ctx context.Context, id int) error {
	_, err := s.db.ExecContext(ctx, "DELETE FROM domain_aliases WHERE id = ?", id)
	return err
}
