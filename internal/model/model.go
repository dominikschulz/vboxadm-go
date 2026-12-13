package model

import (
	"database/sql"
	"time"
)

// Domain represents a domain.
type Domain struct {
	ID            int
	Name          string
	IsActive      bool
	IsRelayDomain bool
	Require2FA    bool
	CreatedAt     time.Time
	UpdatedAt     time.Time
}

// Mailbox represents a mailbox.
type Mailbox struct {
	ID                int
	DomainID          int
	LocalPart         string
	Password          string `json:"-"`
	PasswordUpdated   bool   `json:"PasswordUpdated,omitempty"`
	Name              string
	IsActive          bool
	Quota             int64
	QuotaUsed         sql.NullInt64 `json:"-"`
	QuotaMessages     sql.NullInt64 `json:"-"`
	QuotaUpdatedAt    sql.NullTime  `json:"-"`
	MaxMsgSize        int64
	IsDomainAdmin     bool
	IsSiteAdmin       bool
	PwTs              time.Time
	PwLock            bool
	VacationIsOn      bool
	VacationSubject   string
	VacationBody      string
	VacationStartDate sql.NullTime
	VacationEndDate   sql.NullTime
	CreatedAt         time.Time
	UpdatedAt         time.Time
}

// MailboxQuotaUsage represents real-time mailbox storage usage mirrored by Dovecot's quota_clone plugin.
type MailboxQuotaUsage struct {
	Username  string
	Bytes     int64
	Messages  int64
	UpdatedAt time.Time
}

// Alias represents an alias.
type Alias struct {
	ID        int
	DomainID  int
	LocalPart string
	Goto      string
	IsActive  bool
	CreatedAt time.Time
	UpdatedAt time.Time
}

// DomainAlias represents a domain alias.
type DomainAlias struct {
	ID        int
	Name      string
	DomainID  int
	IsActive  bool
	CreatedAt time.Time
	UpdatedAt time.Time
}

// VacationNotify represents a vacation notification.
type VacationNotify struct {
	OnVacation string
	Notified   string
	NotifiedAt time.Time
}

// TOTPSecret represents a TOTP secret for two-factor authentication.
type TOTPSecret struct {
	ID            int
	MailboxID     int
	Secret        string `json:"-"`
	SecretUpdated bool   `json:"SecretUpdated,omitempty"`
	IsActive      bool
	CreatedAt     time.Time
	UpdatedAt     time.Time
}

// TLSPolicy represents a TLS policy for a domain.
type TLSPolicy struct {
	Domain    string
	Policy    string
	Params    string
	CreatedAt time.Time
	UpdatedAt time.Time
}

// WebAuthnCredential represents a registered FIDO2 security key or passkey for a mailbox.
type WebAuthnCredential struct {
	ID                int
	MailboxID         int
	RPID              string
	CredentialID      []byte `json:"-"`
	PublicKey         []byte `json:"-"`
	AttestationType   string
	AttestationFormat string
	AAGUID            []byte `json:"-"`
	SignCount         uint32
	CloneWarning      bool
	Attachment        string
	Transports        string
	FlagsRaw          uint8
	BackupEligible    bool
	BackupState       bool
	Name              string
	LastUsedAt        sql.NullTime
	CreatedAt         time.Time
	UpdatedAt         time.Time
}

// RecoveryCode represents a single-use 2FA recovery code stored as a salted hash.
type RecoveryCode struct {
	ID        int
	MailboxID int
	CodeHash  string `json:"-"`
	UsedAt    sql.NullTime
	CreatedAt time.Time
}

// WebAuthnCeremony represents a short-lived multi-instance WebAuthn ceremony record.
type WebAuthnCeremony struct {
	TokenHash   string `json:"-"`
	Kind        string
	UserID      int
	KeyName     string
	SessionJSON string `json:"-"`
	ExpiresAt   time.Time
	CreatedAt   time.Time
}

// AppPassword represents a scoped mail-client application password bound to a mailbox.
type AppPassword struct {
	ID           int
	MailboxID    int
	Name         string
	Prefix       string
	PasswordHash string `json:"-"`
	Scopes       string
	AllowedCIDRs string
	ExpiresAt    sql.NullTime
	LastUsedAt   sql.NullTime
	LastUsedIP   sql.NullString
	CreatedAt    time.Time
	RevokedAt    sql.NullTime
}

// OAuthAuthorizationCode represents a single-use OIDC authorization code (stored SHA-256 hashed).
type OAuthAuthorizationCode struct {
	CodeHash      string `json:"-"`
	ClientID      string
	MailboxID     int
	RedirectURI   string
	Scope         string
	CodeChallenge string
	Nonce         string
	AMR           string
	ExpiresAt     time.Time
	UsedAt        sql.NullTime
	CreatedAt     time.Time
}

// OAuthAccessToken represents a short-lived OIDC Bearer access token (stored SHA-256 hashed).
type OAuthAccessToken struct {
	TokenHash string `json:"-"`
	ClientID  string
	MailboxID int
	Scope     string
	ExpiresAt time.Time
	CreatedAt time.Time
}
