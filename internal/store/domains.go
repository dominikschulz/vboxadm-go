package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/dominikschulz/vboxadm-go/internal/model"
)

// DomainListFilter configures filtering for ListDomainSummaries.
type DomainListFilter struct {
	DomainID    *int
	DomainName  string
	DomainNames []string
	Search      string
}

// DomainSummary holds a domain row with aggregate counts of active child entities.
type DomainSummary struct {
	ID               int
	Name             string
	IsActive         bool
	IsRelayDomain    bool
	MailboxCount     int
	AliasCount       int
	DomainAliasCount int
}

// SoftDeletedDomain represents a soft-deleted domain awaiting retention expiry or restoration.
type SoftDeletedDomain struct {
	ID            int
	Name          string
	IsRelayDomain bool
	MailboxCount  int
	DeletedAt     time.Time
}

func (s *SQLStore) ListDomainSummaries(ctx context.Context, filter DomainListFilter) ([]DomainSummary, error) {
	var qb strings.Builder
	qb.WriteString(`
		SELECT
			d.id,
			d.name,
			d.is_active,
			d.is_relay_domain,
			COUNT(DISTINCT m.id) AS mailbox_count,
			COUNT(DISTINCT a.id) AS alias_count,
			COUNT(DISTINCT da.id) AS domain_alias_count
		FROM
			domains d
		LEFT JOIN
			mailboxes m ON d.id = m.domain_id AND m.deleted_at IS NULL
		LEFT JOIN
			aliases a ON d.id = a.domain_id
		LEFT JOIN
			domain_aliases da ON d.id = da.domain_id
		WHERE
			1=1
	`)

	var args []any
	if filter.DomainName != "" {
		qb.WriteString(" AND d.name = ?")
		args = append(args, filter.DomainName)
	}
	if filter.DomainID != nil {
		qb.WriteString(" AND d.id = ?")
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
		qb.WriteString(" AND d.name LIKE ?")
		args = append(args, "%"+EscapeLike(filter.Search)+"%")
	}
	qb.WriteString(" AND d.deleted_at IS NULL")
	qb.WriteString(`
		GROUP BY
			d.id,
			d.name,
			d.is_active,
			d.is_relay_domain
		ORDER BY
			d.name`)

	rows, err := s.db.QueryContext(ctx, qb.String(), args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []DomainSummary
	for rows.Next() {
		var d DomainSummary
		if err := rows.Scan(
			&d.ID, &d.Name, &d.IsActive, &d.IsRelayDomain,
			&d.MailboxCount, &d.AliasCount, &d.DomainAliasCount,
		); err != nil {
			return nil, err
		}
		out = append(out, d)
	}
	return out, rows.Err()
}

func (s *SQLStore) ListActiveDomains(ctx context.Context, onlyDomainID *int) ([]model.Domain, error) {
	var qb strings.Builder
	qb.WriteString(`
		SELECT id, name
		FROM domains
		WHERE is_active = 1 AND deleted_at IS NULL
	`)
	var args []any
	if onlyDomainID != nil {
		qb.WriteString(" AND id = ?")
		args = append(args, *onlyDomainID)
	}
	qb.WriteString(" ORDER BY name")

	rows, err := s.db.QueryContext(ctx, qb.String(), args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var domains []model.Domain
	for rows.Next() {
		var d model.Domain
		if err := rows.Scan(&d.ID, &d.Name); err != nil {
			return nil, err
		}
		domains = append(domains, d)
	}
	return domains, rows.Err()
}

func (s *SQLStore) ListActiveDomainsByNames(ctx context.Context, names []string) ([]model.Domain, error) {
	if len(names) == 0 {
		return nil, nil
	}
	var qb strings.Builder
	qb.WriteString("SELECT id, name FROM domains WHERE is_active = 1 AND deleted_at IS NULL AND name IN (")
	args := make([]any, 0, len(names))
	for i, n := range names {
		if i > 0 {
			qb.WriteString(", ")
		}
		qb.WriteString("?")
		args = append(args, n)
	}
	qb.WriteString(") ORDER BY name")

	rows, err := s.db.QueryContext(ctx, qb.String(), args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var domains []model.Domain
	for rows.Next() {
		var d model.Domain
		if err := rows.Scan(&d.ID, &d.Name); err != nil {
			return nil, err
		}
		domains = append(domains, d)
	}
	return domains, rows.Err()
}

func (s *SQLStore) GetDomainByID(ctx context.Context, id int) (model.Domain, error) {
	query := "SELECT " + domainColumns + " FROM domains WHERE id = ? AND deleted_at IS NULL"
	return scanDomain(s.db.QueryRowContext(ctx, query, id))
}

func (s *SQLStore) CountSoftDeletedDomainByName(ctx context.Context, name string) (int, error) {
	var count int
	err := s.db.QueryRowContext(ctx, "SELECT COUNT(*) FROM domains WHERE name = ? AND deleted_at IS NOT NULL", name).Scan(&count)
	return count, err
}

func (s *SQLStore) CreateDomain(ctx context.Context, name string, isActive, isRelayDomain bool) (int, error) {
	res, err := s.db.ExecContext(ctx, "INSERT INTO domains (name, is_active, is_relay_domain) VALUES (?, ?, ?)", name, isActive, isRelayDomain)
	if err != nil {
		return 0, err
	}
	id, err := res.LastInsertId()
	return int(id), err
}

func (s *SQLStore) UpdateDomain(ctx context.Context, id int, name string, isActive, isRelayDomain bool) error {
	_, err := s.db.ExecContext(ctx, "UPDATE domains SET name = ?, is_active = ?, is_relay_domain = ? WHERE id = ? AND deleted_at IS NULL", name, isActive, isRelayDomain, id)
	return err
}

func (s *SQLStore) SoftDeleteDomain(ctx context.Context, id int) error {
	_, err := s.db.ExecContext(ctx, "UPDATE domains SET deleted_at = NOW() WHERE id = ? AND deleted_at IS NULL", id)
	return err
}

func (s *SQLStore) GetOrCreateDomainByName(ctx context.Context, name string) (int, bool, error) {
	var id int
	var deletedAt sql.NullTime
	err := s.db.QueryRowContext(ctx, "SELECT id, deleted_at FROM domains WHERE name = ?", name).Scan(&id, &deletedAt)
	if err == nil {
		if deletedAt.Valid {
			return 0, false, fmt.Errorf("domain %q is soft-deleted; restore or purge it first", name)
		}
		return id, false, nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return 0, false, err
	}
	res, err := s.db.ExecContext(ctx, "INSERT INTO domains (name) VALUES (?)", name)
	if err != nil {
		return 0, false, err
	}
	newID, err := res.LastInsertId()
	if err != nil {
		return 0, false, err
	}
	return int(newID), true, nil
}

func (s *SQLStore) GetDomainRequire2FA(ctx context.Context, id int) (bool, error) {
	var req bool
	err := s.db.QueryRowContext(ctx, "SELECT require_2fa FROM domains WHERE id = ? AND deleted_at IS NULL", id).Scan(&req)
	if err == sql.ErrNoRows {
		return false, nil
	}
	return req, err
}

func (s *SQLStore) SetDomainRequire2FA(ctx context.Context, id int, require2FA bool) error {
	_, err := s.db.ExecContext(ctx, "UPDATE domains SET require_2fa = ? WHERE id = ? AND deleted_at IS NULL", require2FA, id)
	return err
}

func (s *SQLStore) ListDomainsRequire2FA(ctx context.Context, domainIDs []int) (map[int]bool, error) {
	result := make(map[int]bool)
	if len(domainIDs) == 0 {
		return result, nil
	}
	var qb strings.Builder
	qb.WriteString("SELECT id FROM domains WHERE require_2fa = 1 AND deleted_at IS NULL AND id IN (")
	args := make([]any, 0, len(domainIDs))
	for i, id := range domainIDs {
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

func (s *SQLStore) ListSoftDeletedDomains(ctx context.Context) ([]SoftDeletedDomain, error) {
	query := `
		SELECT
			d.id,
			d.name,
			d.is_relay_domain,
			COUNT(m.id) AS mailbox_count,
			d.deleted_at
		FROM
			domains d
		LEFT JOIN
			mailboxes m ON d.id = m.domain_id
		WHERE
			d.deleted_at IS NOT NULL
		GROUP BY
			d.id, d.name, d.is_relay_domain, d.deleted_at
		ORDER BY
			d.deleted_at DESC, d.name
	`
	rows, err := s.db.QueryContext(ctx, query)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []SoftDeletedDomain
	for rows.Next() {
		var d SoftDeletedDomain
		if err := rows.Scan(&d.ID, &d.Name, &d.IsRelayDomain, &d.MailboxCount, &d.DeletedAt); err != nil {
			return nil, err
		}
		out = append(out, d)
	}
	return out, rows.Err()
}

func (s *SQLStore) GetSoftDeletedDomainByID(ctx context.Context, id int) (model.Domain, error) {
	query := "SELECT " + domainColumns + " FROM domains WHERE id = ? AND deleted_at IS NOT NULL"
	return scanDomain(s.db.QueryRowContext(ctx, query, id))
}

func (s *SQLStore) RestoreDomain(ctx context.Context, id int) error {
	res, err := s.db.ExecContext(ctx, "UPDATE domains SET deleted_at = NULL WHERE id = ? AND deleted_at IS NOT NULL", id)
	if err != nil {
		return err
	}
	if n, err := res.RowsAffected(); err == nil && n == 0 {
		return sql.ErrNoRows
	}
	return nil
}

func (s *SQLStore) PurgeDomain(ctx context.Context, id int) error {
	res, err := s.db.ExecContext(ctx, "DELETE FROM domains WHERE id = ? AND deleted_at IS NOT NULL", id)
	if err != nil {
		return err
	}
	if n, err := res.RowsAffected(); err == nil && n == 0 {
		return sql.ErrNoRows
	}
	return nil
}
