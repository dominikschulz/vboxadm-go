package cleanup

import (
	"context"
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strings"

	"github.com/dominikschulz/vboxadm-go/internal/store"
)

const (
	DefaultSoftDeleteRetentionDays = 90
	DefaultVacationNotifyTTLDays   = 30
	DefaultLogRetentionDays        = 365
)

// Option configures optional retention windows on a Cleaner.
type Option func(*Cleaner)

// WithRetentionDays overrides the retention window in days for soft-deleted domains and mailboxes.
func WithRetentionDays(days int) Option {
	return func(c *Cleaner) {
		if days > 0 {
			c.softDeleteRetentionDays = days
		}
	}
}

// WithVacationNotifyTTLDays overrides the TTL in days for stale vacation_notify rows.
func WithVacationNotifyTTLDays(days int) Option {
	return func(c *Cleaner) {
		if days > 0 {
			c.vacationNotifyTTLDays = days
		}
	}
}

// WithLogRetentionDays overrides the retention window in days for audit log entries.
func WithLogRetentionDays(days int) Option {
	return func(c *Cleaner) {
		if days > 0 {
			c.logRetentionDays = days
		}
	}
}

// Cleaner holds the dependencies and state for the cleanup process.
type Cleaner struct {
	store                   store.CleanupStore
	baseDir                 string
	blacklist               map[string]bool
	delete                  bool
	softDeleteRetentionDays int
	vacationNotifyTTLDays   int
	logRetentionDays        int
}

// New creates a new Cleaner instance backed by a CleanupStore.
func New(st store.CleanupStore, baseDir string, blacklist []string, deleteOrphans bool, opts ...Option) (*Cleaner, error) {
	cleaned := filepath.Clean(strings.TrimSpace(baseDir))
	if cleaned == "" || cleaned == "." || cleaned == "/" {
		return nil, fmt.Errorf("refusing unsafe base directory %q", baseDir)
	}
	if _, err := os.Stat(cleaned); os.IsNotExist(err) {
		return nil, fmt.Errorf("base directory '%s' does not exist", cleaned)
	}

	// Convert blacklist slice to a lowercase map for case-insensitive lookups.
	blMap := make(map[string]bool)
	for _, item := range blacklist {
		blMap[strings.ToLower(strings.TrimSpace(item))] = true
	}

	c := &Cleaner{
		store:                   st,
		baseDir:                 cleaned,
		blacklist:               blMap,
		delete:                  deleteOrphans,
		softDeleteRetentionDays: DefaultSoftDeleteRetentionDays,
		vacationNotifyTTLDays:   DefaultVacationNotifyTTLDays,
		logRetentionDays:        DefaultLogRetentionDays,
	}
	for _, opt := range opts {
		if opt != nil {
			opt(c)
		}
	}

	return c, nil
}

// Run executes the entire cleanup process.
func (c *Cleaner) Run() error {
	ctx := context.Background()
	log.Println("Starting cleanup process...")

	// 1. Fetch active (and within-retention soft-deleted) domains and mailboxes from the store.
	rawDomains, err := c.store.GetRetainedDomainNames(ctx, c.softDeleteRetentionDays)
	if err != nil {
		return fmt.Errorf("could not fetch active domains: %w", err)
	}
	rawMailboxes, err := c.store.GetRetainedMailboxes(ctx, c.softDeleteRetentionDays)
	if err != nil {
		return fmt.Errorf("could not fetch active mailboxes: %w", err)
	}

	// Guard against wiping all maildirs if pointed at an empty or misconfigured database.
	if c.delete && len(rawDomains) == 0 {
		return errors.New("refusing to delete directories: database returned 0 retained domains")
	}

	dbDomains := make(map[string]bool, len(rawDomains))
	for k, v := range rawDomains {
		dbDomains[strings.ToLower(k)] = v
	}
	dbMailboxes := make(map[string]bool, len(rawMailboxes))
	for k, v := range rawMailboxes {
		dbMailboxes[strings.ToLower(k)] = v
	}

	// 2. Scan the base directory for domain folders.
	domainDirs, err := os.ReadDir(c.baseDir)
	if err != nil {
		return fmt.Errorf("could not read base directory '%s': %w", c.baseDir, err)
	}

	for _, domainDir := range domainDirs {
		if !domainDir.IsDir() {
			continue // Skip non-directory files
		}
		domainName := domainDir.Name()
		normDomain := strings.ToLower(domainName)

		// 3. Check domain against blacklist and database.
		if c.blacklist[normDomain] {
			log.Printf("Skipping blacklisted domain: %s", domainName)
			continue
		}

		if !dbDomains[normDomain] {
			pathToDelete := filepath.Join(c.baseDir, domainName)
			if !c.delete {
				log.Printf("[DRY RUN] Would delete orphaned domain directory: %s", pathToDelete)
				continue
			}
			log.Printf("DELETING orphaned domain directory: %s", pathToDelete)
			if err := os.RemoveAll(pathToDelete); err != nil {
				log.Printf("ERROR: Failed to delete directory %s: %v", pathToDelete, err)
			}
			continue
		}

		// 4. If domain is valid, scan it for mailbox folders.
		c.cleanMailboxes(domainName, dbMailboxes)
	}

	// 5. In dry-run mode, do NOT delete rows from the database.
	if !c.delete {
		log.Println("Dry-run mode enabled: skipping database deletion of expired soft-deleted records, stale vacation notifications, and old audit logs.")
		log.Println("Cleanup process finished.")
		return nil
	}

	// Delete soft-deleted mailboxes and domains whose retention period has expired.
	rowsAffected, err := c.store.PurgeExpiredSoftDeletedMailboxes(ctx, c.softDeleteRetentionDays)
	if err != nil {
		return fmt.Errorf("could not delete soft-deleted mailboxes: %w", err)
	}
	log.Printf("Deleted %d soft-deleted mailboxes from database", rowsAffected)

	rowsAffected, err = c.store.PurgeExpiredSoftDeletedDomains(ctx, c.softDeleteRetentionDays)
	if err != nil {
		return fmt.Errorf("could not delete soft-deleted domains: %w", err)
	}
	log.Printf("Deleted %d soft-deleted domains from database", rowsAffected)

	// Delete stale vacation auto-responder notification tracking entries.
	rowsAffected, err = c.store.PurgeStaleVacationNotifications(ctx, c.vacationNotifyTTLDays)
	if err != nil {
		return fmt.Errorf("could not delete stale vacation notifications: %w", err)
	}
	log.Printf("Deleted %d stale vacation_notify entries older than %d days", rowsAffected, c.vacationNotifyTTLDays)

	// Delete expired audit log entries beyond retention window.
	rowsAffected, err = c.store.PurgeOldAuditLogs(ctx, c.logRetentionDays)
	if err != nil {
		return fmt.Errorf("could not delete old audit log entries: %w", err)
	}
	log.Printf("Deleted %d old audit log entries older than %d days", rowsAffected, c.logRetentionDays)

	log.Println("Cleanup process finished.")
	return nil
}

// cleanMailboxes scans a domain's directory for orphaned mailbox folders.
func (c *Cleaner) cleanMailboxes(domainName string, dbMailboxes map[string]bool) {
	domainPath := filepath.Join(c.baseDir, domainName)
	mailboxDirs, err := os.ReadDir(domainPath)
	if err != nil {
		log.Printf("ERROR: Could not read domain directory '%s': %v", domainPath, err)
		return
	}

	for _, mailboxDir := range mailboxDirs {
		if !mailboxDir.IsDir() {
			continue
		}
		localPart := mailboxDir.Name()
		fullMailboxPath := strings.ToLower(fmt.Sprintf("%s/%s", domainName, localPart))

		if c.blacklist[fullMailboxPath] {
			log.Printf("Skipping blacklisted mailbox: %s", fullMailboxPath)
			continue
		}

		if !dbMailboxes[fullMailboxPath] {
			pathToDelete := filepath.Join(domainPath, localPart)
			if !c.delete {
				log.Printf("[DRY RUN] Would delete orphaned mailbox directory: %s", pathToDelete)
				continue
			}
			log.Printf("DELETING orphaned mailbox directory: %s", pathToDelete)
			if err := os.RemoveAll(pathToDelete); err != nil {
				log.Printf("ERROR: Failed to delete directory %s: %v", pathToDelete, err)
			}
		}
	}
}
