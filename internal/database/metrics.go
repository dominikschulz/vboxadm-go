package database

import (
	"context"
	"database/sql"
	"log"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promauto"
)

// StartDBMetrics registers Prometheus gauges for important database counts and starts
// a background goroutine that updates them every 'interval' duration. It returns a
// stop function that cancels the background goroutine.
//
// NOTE: calling StartDBMetrics more than once will attempt to register the same metrics
// again and cause registration errors. Call once per process.
func StartDBMetrics(db *sql.DB, interval time.Duration) (stop func()) {
	// Gauges for mailboxes
	mailboxesActive := promauto.NewGauge(prometheus.GaugeOpts{
		Name: "vboxadm_mailboxes_active_total",
		Help: "Number of active (is_active=true, not deleted) mailboxes.",
	})
	mailboxesInactive := promauto.NewGauge(prometheus.GaugeOpts{
		Name: "vboxadm_mailboxes_inactive_total",
		Help: "Number of inactive (is_active=false, not deleted) mailboxes.",
	})
	mailboxesDeleted := promauto.NewGauge(prometheus.GaugeOpts{
		Name: "vboxadm_mailboxes_deleted_total",
		Help: "Number of soft-deleted mailboxes (deleted_at IS NOT NULL).",
	})

	// Domains
	domainsActive := promauto.NewGauge(prometheus.GaugeOpts{
		Name: "vboxadm_domains_active_total",
		Help: "Number of active domains (is_active=true, not deleted).",
	})
	domainsDeleted := promauto.NewGauge(prometheus.GaugeOpts{
		Name: "vboxadm_domains_deleted_total",
		Help: "Number of soft-deleted domains (deleted_at IS NOT NULL).",
	})

	// Aliases
	aliasesTotal := promauto.NewGauge(prometheus.GaugeOpts{
		Name: "vboxadm_aliases_total",
		Help: "Total number of aliases.",
	})

	// TOTP secrets
	totpSecretsTotal := promauto.NewGauge(prometheus.GaugeOpts{
		Name: "vboxadm_totp_secrets_total",
		Help: "Total number of TOTP secrets (rows in totp_secrets).",
	})

	// TLS policies
	tlsPoliciesTotal := promauto.NewGauge(prometheus.GaugeOpts{
		Name: "vboxadm_tls_policies_total",
		Help: "Total number of TLS policies.",
	})

	// Optional: log table entries (can be expensive for very large tables)
	logEntriesTotal := promauto.NewGauge(prometheus.GaugeOpts{
		Name: "vboxadm_log_entries_total",
		Help: "Total number of audit log entries.",
	})

	// Helper to execute a single count query with a timeout and return the value (or -1 on error).
	queryCount := func(q string, args ...any) int64 {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		var cnt int64
		if err := db.QueryRowContext(ctx, q, args...).Scan(&cnt); err != nil {
			// For large tables or transient DB issues we don't want to stop the collector.
			log.Printf("db metrics: query failed (%s): %v", q, err)
			return -1
		}
		return cnt
	}

	ticker := time.NewTicker(interval)
	done := make(chan struct{})

	// Perform one immediate collection before starting the ticker.
	collect := func() {
		if v := queryCount("SELECT COUNT(*) FROM mailboxes WHERE is_active = TRUE AND deleted_at IS NULL"); v >= 0 {
			mailboxesActive.Set(float64(v))
		}
		if v := queryCount("SELECT COUNT(*) FROM mailboxes WHERE is_active = FALSE AND deleted_at IS NULL"); v >= 0 {
			mailboxesInactive.Set(float64(v))
		}
		if v := queryCount("SELECT COUNT(*) FROM mailboxes WHERE deleted_at IS NOT NULL"); v >= 0 {
			mailboxesDeleted.Set(float64(v))
		}

		if v := queryCount("SELECT COUNT(*) FROM domains WHERE is_active = TRUE AND deleted_at IS NULL"); v >= 0 {
			domainsActive.Set(float64(v))
		}
		if v := queryCount("SELECT COUNT(*) FROM domains WHERE deleted_at IS NOT NULL"); v >= 0 {
			domainsDeleted.Set(float64(v))
		}

		if v := queryCount("SELECT COUNT(*) FROM aliases"); v >= 0 {
			aliasesTotal.Set(float64(v))
		}

		if v := queryCount("SELECT COUNT(*) FROM totp_secrets"); v >= 0 {
			totpSecretsTotal.Set(float64(v))
		}

		if v := queryCount("SELECT COUNT(*) FROM tlspolicies"); v >= 0 {
			tlsPoliciesTotal.Set(float64(v))
		}

		// log table can be large; keep it but allow DB to return errors gracefully
		if v := queryCount("SELECT COUNT(*) FROM log"); v >= 0 {
			logEntriesTotal.Set(float64(v))
		}
	}

	collect() // initial collection

	go func() {
		defer ticker.Stop()
		for {
			select {
			case <-ticker.C:
				collect()
			case <-done:
				return
			}
		}
	}()

	stop = func() { close(done) }
	return stop
}
