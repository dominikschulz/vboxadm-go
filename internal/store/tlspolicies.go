package store

import (
	"context"
	"strings"

	"github.com/dominikschulz/vboxadm-go/internal/model"
)

func (s *SQLStore) ListTLSPolicies(ctx context.Context, search string) ([]model.TLSPolicy, error) {
	var qb strings.Builder
	var args []any

	qb.WriteString("SELECT " + tlsPolicyColumns + " FROM tlspolicies")
	if search != "" {
		like := "%" + EscapeLike(search) + "%"
		qb.WriteString(" WHERE (domain LIKE ? OR policy LIKE ? OR params LIKE ?)")
		args = append(args, like, like, like)
	}
	qb.WriteString(" ORDER BY domain")

	rows, err := s.db.QueryContext(ctx, qb.String(), args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var policies []model.TLSPolicy
	for rows.Next() {
		p, err := scanTLSPolicy(rows)
		if err != nil {
			return nil, err
		}
		policies = append(policies, p)
	}
	return policies, rows.Err()
}

func (s *SQLStore) GetTLSPolicyByDomain(ctx context.Context, domain string) (model.TLSPolicy, error) {
	query := "SELECT " + tlsPolicyColumns + " FROM tlspolicies WHERE domain = ?"
	return scanTLSPolicy(s.db.QueryRowContext(ctx, query, domain))
}

func (s *SQLStore) CreateTLSPolicy(ctx context.Context, domain, policy, params string) error {
	_, err := s.db.ExecContext(ctx, "INSERT INTO tlspolicies (domain, policy, params) VALUES (?, ?, ?)", domain, policy, params)
	return err
}

func (s *SQLStore) UpdateTLSPolicy(ctx context.Context, domain, policy, params string) error {
	_, err := s.db.ExecContext(ctx, "UPDATE tlspolicies SET policy = ?, params = ? WHERE domain = ?", policy, params, domain)
	return err
}

func (s *SQLStore) DeleteTLSPolicy(ctx context.Context, domain string) error {
	_, err := s.db.ExecContext(ctx, "DELETE FROM tlspolicies WHERE domain = ?", domain)
	return err
}
