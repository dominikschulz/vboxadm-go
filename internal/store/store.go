package store

import (
	"context"
	"database/sql"
	"errors"
	"strings"
	"time"

	"github.com/go-sql-driver/mysql"
	"github.com/dominikschulz/vboxadm-go/internal/model"
)

// DomainStore defines persistence operations for domains and soft-deleted domain management.
type DomainStore interface {
	ListDomainSummaries(ctx context.Context, filter DomainListFilter) ([]DomainSummary, error)
	ListActiveDomains(ctx context.Context, onlyDomainID *int) ([]model.Domain, error)
	ListActiveDomainsByNames(ctx context.Context, names []string) ([]model.Domain, error)
	GetDomainByID(ctx context.Context, id int) (model.Domain, error)
	CountSoftDeletedDomainByName(ctx context.Context, name string) (int, error)
	CreateDomain(ctx context.Context, name string, isActive, isRelayDomain bool) (int, error)
	UpdateDomain(ctx context.Context, id int, name string, isActive, isRelayDomain bool) error
	SoftDeleteDomain(ctx context.Context, id int) error
	GetOrCreateDomainByName(ctx context.Context, name string) (id int, created bool, err error)
	GetDomainRequire2FA(ctx context.Context, id int) (bool, error)
	SetDomainRequire2FA(ctx context.Context, id int, require2FA bool) error
	ListDomainsRequire2FA(ctx context.Context, domainIDs []int) (map[int]bool, error)
	ListSoftDeletedDomains(ctx context.Context) ([]SoftDeletedDomain, error)
	GetSoftDeletedDomainByID(ctx context.Context, id int) (model.Domain, error)
	RestoreDomain(ctx context.Context, id int) error
	PurgeDomain(ctx context.Context, id int) error
}

// MailboxStore defines persistence operations for mailboxes and soft-deleted mailbox management.
type MailboxStore interface {
	CountMailboxes(ctx context.Context, filter MailboxListFilter) (int, error)
	ListMailboxes(ctx context.Context, filter MailboxListFilter) ([]MailboxListItem, error)
	GetMailboxByID(ctx context.Context, id int) (model.Mailbox, error)
	GetMailboxForEdit(ctx context.Context, id int, domainIDFilter *int, mailboxIDFilter *int) (model.Mailbox, error)
	CountSoftDeletedMailbox(ctx context.Context, domainID int, localPart string) (int, error)
	CreateMailbox(ctx context.Context, p MailboxCreateParams) (int, error)
	UpdateMailbox(ctx context.Context, p MailboxUpdateParams) error
	SoftDeleteMailbox(ctx context.Context, id int) error
	CountSiteAdmins(ctx context.Context) (int, error)
	UpdateMailboxPasswordByEmail(ctx context.Context, localPart, domainName, passwordHash string) (int64, error)
	ListSoftDeletedMailboxes(ctx context.Context) ([]SoftDeletedMailbox, error)
	GetSoftDeletedMailboxByID(ctx context.Context, id int) (mailbox model.Mailbox, domainDeleted bool, err error)
	RestoreMailbox(ctx context.Context, id int) error
	PurgeMailbox(ctx context.Context, id int) error
	GetMailboxQuotaUsage(ctx context.Context, username string) (model.MailboxQuotaUsage, bool, error)
	RenameMailboxQuotaUsage(ctx context.Context, oldUsername, newUsername string) error
}

// AliasStore defines persistence operations for mail aliases.
type AliasStore interface {
	CountAliases(ctx context.Context, filter AliasListFilter) (int, error)
	ListAliases(ctx context.Context, filter AliasListFilter) ([]AliasListItem, error)
	GetAliasByID(ctx context.Context, id int) (model.Alias, error)
	GetAliasWithDomain(ctx context.Context, id int, domainIDFilter *int) (model.Alias, string, error)
	CreateAlias(ctx context.Context, domainID int, localPart, gotoAddr string, isActive bool) (int, error)
	UpdateAlias(ctx context.Context, id, domainID int, localPart, gotoAddr string, isActive bool) error
	DeleteAlias(ctx context.Context, id int) error
}

// DomainAliasStore defines persistence operations for domain aliases.
type DomainAliasStore interface {
	ListDomainAliases(ctx context.Context, filter DomainAliasListFilter) ([]DomainAliasListItem, error)
	GetDomainAliasByID(ctx context.Context, id int) (model.DomainAlias, error)
	CreateDomainAlias(ctx context.Context, name string, domainID int, isActive bool) (int, error)
	UpdateDomainAlias(ctx context.Context, id int, name string, domainID int, isActive bool) error
	DeleteDomainAlias(ctx context.Context, id int) error
}

// TLSPolicyStore defines persistence operations for Postfix outbound TLS policies.
type TLSPolicyStore interface {
	ListTLSPolicies(ctx context.Context, search string) ([]model.TLSPolicy, error)
	GetTLSPolicyByDomain(ctx context.Context, domain string) (model.TLSPolicy, error)
	CreateTLSPolicy(ctx context.Context, domain, policy, params string) error
	UpdateTLSPolicy(ctx context.Context, domain, policy, params string) error
	DeleteTLSPolicy(ctx context.Context, domain string) error
}

// AuthStore defines persistence operations for login authentication and TOTP 2FA secrets.
type AuthStore interface {
	GetLoginCredentials(ctx context.Context, localPart, domainName string, allowRegularUsers bool) (LoginCredentials, error)
	GetSessionUserInfo(ctx context.Context, userID int, allowRegularUsers bool) (SessionUserInfo, error)
	GetSessionAuthState(ctx context.Context, userID int) (SessionAuthState, error)
	GetBasicAuthCredentials(ctx context.Context, localPart, domainName string, allowRegularUsers bool) (BasicAuthCredentials, error)
	GetMailboxPasswordHash(ctx context.Context, userID int) (string, error)
	UpdateMailboxPasswordHash(ctx context.Context, userID int, passwordHash string) error
	GetActiveTOTPSecret(ctx context.Context, userID int) (string, error)
	GetActiveTOTPForVerify(ctx context.Context, userID int) (string, sql.NullInt64, error)
	ConsumeTOTPStep(ctx context.Context, userID int, step int64) (bool, error)
	GetTOTPStatus(ctx context.Context, userID int) (bool, time.Time, error)
	GetTOTPMeta(ctx context.Context, userID int) (model.TOTPSecret, error)
	UpsertTOTPSecret(ctx context.Context, userID int, encryptedSecret string) error
	DisableTOTP(ctx context.Context, userID int) error
}

// LogStore defines persistence operations for the audit changelog.
type LogStore interface {
	InsertAuditLog(ctx context.Context, mailboxID int, action, targetType string, targetID int, stateBefore, stateAfter string) error
	CountLogs(ctx context.Context, filter LogListFilter) (int, error)
	ListLogs(ctx context.Context, filter LogListFilter) ([]LogEntry, error)
}

// CleanupStore defines persistence operations for periodic filesystem and database cleanup.
type CleanupStore interface {
	GetRetainedDomainNames(ctx context.Context, retentionDays int) (map[string]bool, error)
	GetRetainedMailboxes(ctx context.Context, retentionDays int) (map[string]bool, error)
	PurgeExpiredSoftDeletedMailboxes(ctx context.Context, retentionDays int) (int64, error)
	PurgeExpiredSoftDeletedDomains(ctx context.Context, retentionDays int) (int64, error)
	PurgeStaleVacationNotifications(ctx context.Context, ttlDays int) (int64, error)
	PurgeOldAuditLogs(ctx context.Context, retentionDays int) (int64, error)
}

// VacationStore defines persistence operations for the vacation auto-responder binary.
type VacationStore interface {
	GetVacationSettings(ctx context.Context, localPart, domainName string) (*model.Mailbox, error)
	GetLastVacationNotification(ctx context.Context, onVacation, notified string) (time.Time, bool, error)
	RecordVacationNotification(ctx context.Context, onVacation, notified string, now time.Time) error
}

// Store composes all repository sub-interfaces for VBoxAdm.
type Store interface {
	DomainStore
	MailboxStore
	AliasStore
	DomainAliasStore
	TLSPolicyStore
	AuthStore
	WebAuthnStore
	WebAuthnCeremonyStore
	RecoveryCodeStore
	AppPasswordStore
	OIDCStore
	LogStore
	CleanupStore
	VacationStore
}

// SQLStore implements Store on top of standard database/sql (MySQL/MariaDB).
type SQLStore struct {
	db *sql.DB
}

// New creates a new SQLStore backed by db.
func New(db *sql.DB) *SQLStore {
	return &SQLStore{db: db}
}

// DB returns the underlying *sql.DB handle.
func (s *SQLStore) DB() *sql.DB {
	return s.db
}

// rowScanner abstracts *sql.Row and *sql.Rows for centralized struct scanning.
type rowScanner interface {
	Scan(dest ...any) error
}

// Centralized column lists that intentionally omit sensitive secrets (password, totp secret).
const (
	domainColumns = `id, name, is_active, is_relay_domain, created_at, updated_at`

	mailboxSafeColumns = `id, domain_id, local_part, name,
		is_active, quota, max_msg_size, is_domain_admin, is_site_admin,
		pw_ts, pw_lock, vacation_is_on, vacation_subject, vacation_body,
		vacation_start_date, vacation_end_date, created_at, updated_at`

	aliasColumns = `id, domain_id, local_part, goto, is_active, created_at, updated_at`

	domainAliasColumns = `id, name, domain_id, is_active, created_at, updated_at`

	tlsPolicyColumns = `domain, policy, params, created_at, updated_at`

	totpMetaColumns = `id, mailbox_id, is_active, created_at, updated_at`
)

func scanDomain(r rowScanner) (model.Domain, error) {
	var d model.Domain
	err := r.Scan(&d.ID, &d.Name, &d.IsActive, &d.IsRelayDomain, &d.CreatedAt, &d.UpdatedAt)
	return d, err
}

func scanMailbox(r rowScanner) (model.Mailbox, error) {
	var m model.Mailbox
	err := r.Scan(
		&m.ID, &m.DomainID, &m.LocalPart, &m.Name,
		&m.IsActive, &m.Quota, &m.MaxMsgSize, &m.IsDomainAdmin, &m.IsSiteAdmin,
		&m.PwTs, &m.PwLock, &m.VacationIsOn, &m.VacationSubject, &m.VacationBody,
		&m.VacationStartDate, &m.VacationEndDate, &m.CreatedAt, &m.UpdatedAt,
	)
	return m, err
}

func scanAlias(r rowScanner) (model.Alias, error) {
	var a model.Alias
	err := r.Scan(&a.ID, &a.DomainID, &a.LocalPart, &a.Goto, &a.IsActive, &a.CreatedAt, &a.UpdatedAt)
	return a, err
}

func scanDomainAlias(r rowScanner) (model.DomainAlias, error) {
	var da model.DomainAlias
	err := r.Scan(&da.ID, &da.Name, &da.DomainID, &da.IsActive, &da.CreatedAt, &da.UpdatedAt)
	return da, err
}

func scanTLSPolicy(r rowScanner) (model.TLSPolicy, error) {
	var p model.TLSPolicy
	err := r.Scan(&p.Domain, &p.Policy, &p.Params, &p.CreatedAt, &p.UpdatedAt)
	return p, err
}

func scanTOTPMeta(r rowScanner) (model.TOTPSecret, error) {
	var ts model.TOTPSecret
	err := r.Scan(&ts.ID, &ts.MailboxID, &ts.IsActive, &ts.CreatedAt, &ts.UpdatedAt)
	return ts, err
}

// EscapeLike escapes SQL LIKE wildcards so user search input is matched literally.
func EscapeLike(s string) string {
	r := strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`)
	return r.Replace(s)
}

// IsDuplicateEntryError reports whether err is a MySQL/MariaDB 1062 Duplicate entry error.
func IsDuplicateEntryError(err error) bool {
	if err == nil {
		return false
	}
	var mysqlErr *mysql.MySQLError
	if errors.As(err, &mysqlErr) && mysqlErr.Number == 1062 {
		return true
	}
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "duplicate entry") || strings.Contains(msg, "error 1062")
}
