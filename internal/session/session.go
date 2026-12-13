package session

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/dominikschulz/vboxadm-go/internal/crypto"
)

// SessionContextKey is the key used to store session data in the request context.
type contextKey string

const SessionContextKey = contextKey("session_data")

const (
	CookieName       = "vboxadm_session"
	Pre2FACookieName = "vboxadm_pre_2fa"

	// DefaultStepUpWindow is the duration during which a step-up re-authentication
	// remains valid for sensitive security actions.
	DefaultStepUpWindow = 5 * time.Minute

	// DefaultSessionTTL is the standard authenticated session lifetime.
	DefaultSessionTTL = 12 * time.Hour

	totpEncPrefix = "aesgcm:"
)

var ErrSessionNotFound = errors.New("session not found")

// SessionData holds the data for an active or pre-2FA user session.
type SessionData struct {
	// IDHash is the SHA-256 hex digest stored in sessions.session_id (never the raw bearer token).
	IDHash string

	UserID int

	Email     string
	ExpiresAt time.Time

	// Enriched session lifecycle metadata
	CreatedAt        time.Time
	LastSeenAt       time.Time
	IPAddress        string
	UserAgent        string
	AuthMethods      []string // OIDC amr values, e.g., ["pwd"], ["pwd","otp"], ["hwk","user"]
	StepUpAt         time.Time
	Requires2FASetup bool

	// Fields for permission management
	DomainID      int  // Primary domain of the user
	IsDomainAdmin bool // True if the user is a domain admin
	IsSiteAdmin   bool // True if the user is a site admin
	IsAdmin       bool // True if the user is either site or domain admin

	// Fields for pre-2FA login verification
	IsPre2FA       bool
	Pre2FAAttempts int

	// Fields for 2FA enrollment process
	TOTPEnrollSecret          string
	TOTPEnrollSecretExpiresAt time.Time
}

// HasRecentStepUp reports whether the session was step-up verified within window.
func (s SessionData) HasRecentStepUp(window time.Duration) bool {
	if window <= 0 {
		window = DefaultStepUpWindow
	}
	if s.StepUpAt.IsZero() {
		return false
	}
	return time.Since(s.StepUpAt) <= window
}

// Store defines the session storage backend interface.
type Store interface {
	// Create inserts a new session (storing SHA-256(token) as its key) and returns the raw bearer token.
	Create(s SessionData) (string, error)

	// Get retrieves a session by raw bearer token.
	Get(sessionID string) (SessionData, bool)

	// Delete removes a session by raw bearer token.
	Delete(sessionID string) error

	// DeleteByUserID revokes all sessions belonging to userID.
	DeleteByUserID(userID int) error

	// DeleteByUserIDExcept revokes all sessions belonging to userID except keepSessionIDHash.
	DeleteByUserIDExcept(userID int, keepSessionIDHash string) error

	// DeleteByHash revokes a specific session belonging to userID identified by its SHA-256 hash.
	DeleteByHash(userID int, sessionIDHash string) error

	// ListByUserID returns all active, non-pre-2FA sessions belonging to userID.
	ListByUserID(userID int) ([]SessionData, error)

	// UpdateLastSeen updates the last_seen_at timestamp for a session identified by raw token.
	UpdateLastSeen(sessionID string, lastSeen time.Time) error

	// UpdateStepUp updates step_up_at (and optionally auth_methods) for a session identified by raw token.
	UpdateStepUp(sessionID string, stepUpAt time.Time, authMethods []string) error

	// UpdateSessionPrivileges refreshes role/domain/email fields on an existing session.
	UpdateSessionPrivileges(sessionID string, domainID int, email string, siteAdmin, domainAdmin bool) error

	// ClearRequires2FASetup clears the forced 2FA enrollment flag on a session.
	ClearRequires2FASetup(sessionID string) error

	// IncrementPre2FAAttempts atomically increments failed 2FA attempts on a pre-2FA session.
	IncrementPre2FAAttempts(sessionID string) (int, error)

	// UpdateTOTPSecret updates the temporary TOTP enrollment secret and expiration.
	UpdateTOTPSecret(sessionID, secret string, expiresAt time.Time) error

	// ClearTOTPSecret clears the temporary TOTP enrollment secret.
	ClearTOTPSecret(sessionID string) error
}

// NewSessionOptions configures enriched metadata when creating an authenticated session.
type NewSessionOptions struct {
	UserID           int
	DomainID         int
	Email            string
	SiteAdmin        bool
	DomainAdmin      bool
	IPAddress        string
	UserAgent        string
	AuthMethods      []string
	StepUpAt         time.Time
	Requires2FASetup bool
	TTL              time.Duration
}

var (
	storeMu   sync.RWMutex
	storeImpl Store = NewInMemoryStore()

	encKeyMu sync.RWMutex
	encKey   string

	cookieSecureFlag atomic.Bool
)

func init() {
	cookieSecureFlag.Store(true)
}

func currentStore() Store {
	storeMu.RLock()
	s := storeImpl
	storeMu.RUnlock()
	return s
}

// HashToken returns the lowercase hex-encoded SHA-256 digest of a raw bearer token.
func HashToken(raw string) string {
	sum := sha256.Sum256([]byte(raw))
	return hex.EncodeToString(sum[:])
}

func generateRawToken() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

// SetEncryptionKey sets the 64-char hex AES-256 key used to encrypt temporary TOTP enrollment secrets in sessions.
func SetEncryptionKey(hexKey string) {
	encKeyMu.Lock()
	encKey = strings.TrimSpace(hexKey)
	encKeyMu.Unlock()
}

func getEncryptionKey() string {
	encKeyMu.RLock()
	k := encKey
	encKeyMu.RUnlock()
	return k
}

func encryptEnrollSecret(secret string) (string, error) {
	if secret == "" {
		return "", nil
	}
	key := getEncryptionKey()
	if key == "" {
		return secret, nil
	}
	ciphertext, err := crypto.Encrypt([]byte(secret), key)
	if err != nil {
		return "", err
	}
	return totpEncPrefix + ciphertext, nil
}

func decryptEnrollSecret(stored string) (string, error) {
	if stored == "" {
		return "", nil
	}
	key := getEncryptionKey()
	if strings.HasPrefix(stored, totpEncPrefix) {
		if key == "" {
			return "", errors.New("TOTP encryption key is not configured")
		}
		plain, err := crypto.Decrypt(strings.TrimPrefix(stored, totpEncPrefix), key)
		if err != nil {
			return "", err
		}
		return string(plain), nil
	}
	if key != "" {
		// Reject unencrypted enrollment secret when encryption is enabled.
		return "", errors.New("unencrypted TOTP enrollment secret rejected")
	}
	return stored, nil
}

// FormatAuthMethods serializes OIDC amr values into a deterministic comma-separated string.
func FormatAuthMethods(methods []string) string {
	if len(methods) == 0 {
		return ""
	}
	seen := make(map[string]bool, len(methods))
	out := make([]string, 0, len(methods))
	for _, m := range methods {
		m = strings.ToLower(strings.TrimSpace(m))
		if m != "" && !seen[m] {
			seen[m] = true
			out = append(out, m)
		}
	}
	return strings.Join(out, ",")
}

// ParseAuthMethods parses a comma-separated amr string into a slice.
func ParseAuthMethods(csv string) []string {
	csv = strings.TrimSpace(csv)
	if csv == "" {
		return nil
	}
	parts := strings.Split(csv, ",")
	out := make([]string, 0, len(parts))
	seen := make(map[string]bool, len(parts))
	for _, p := range parts {
		p = strings.ToLower(strings.TrimSpace(p))
		if p != "" && !seen[p] {
			seen[p] = true
			out = append(out, p)
		}
	}
	return out
}

// MergeAuthMethods returns the deduplicated union of a and b preserving order.
func MergeAuthMethods(a, b []string) []string {
	return ParseAuthMethods(FormatAuthMethods(append(append([]string(nil), a...), b...)))
}

// TruncateUserAgent normalizes and caps a User-Agent string to fit database storage.
func TruncateUserAgent(ua string) string {
	ua = strings.TrimSpace(ua)
	if len(ua) > 500 {
		return ua[:500]
	}
	return ua
}

// ParseUserAgentSummary extracts a concise human-readable browser/OS summary from a raw User-Agent header.
func ParseUserAgentSummary(ua string) string {
	ua = strings.TrimSpace(ua)
	if ua == "" {
		return "Unknown client"
	}
	low := strings.ToLower(ua)

	browser := "Browser"
	switch {
	case strings.Contains(low, "edg/") || strings.Contains(low, "edge/"):
		browser = "Edge"
	case strings.Contains(low, "opr/") || strings.Contains(low, "opera"):
		browser = "Opera"
	case strings.Contains(low, "firefox/"):
		browser = "Firefox"
	case strings.Contains(low, "chrome/") || strings.Contains(low, "chromium/"):
		browser = "Chrome"
	case strings.Contains(low, "safari/"):
		browser = "Safari"
	case strings.Contains(low, "curl/"):
		browser = "curl"
	}

	osName := ""
	switch {
	case strings.Contains(low, "iphone") || strings.Contains(low, "ipad") || strings.Contains(low, "ios"):
		osName = "iOS"
	case strings.Contains(low, "android"):
		osName = "Android"
	case strings.Contains(low, "windows"):
		osName = "Windows"
	case strings.Contains(low, "mac os x") || strings.Contains(low, "macintosh"):
		osName = "macOS"
	case strings.Contains(low, "linux"):
		osName = "Linux"
	}

	if osName != "" {
		return browser + " on " + osName
	}
	return browser
}

// SetCookieSecure configures whether session cookies include the Secure flag.
func SetCookieSecure(secure bool) {
	cookieSecureFlag.Store(secure)
}

// IsCookieSecure reports whether session cookies include the Secure flag.
func IsCookieSecure() bool {
	return cookieSecureFlag.Load()
}

// UseStore replaces the package-level session store implementation.
// Call this at application startup to switch to the SQL-backed store.
func UseStore(s Store) {
	if s != nil {
		storeMu.Lock()
		storeImpl = s
		storeMu.Unlock()
	}
}

// New creates a new authenticated session for a user and returns the raw session token.
func New(userID, domainID int, email string, siteAdmin, domainAdmin bool) (string, error) {
	return NewWithOptions(NewSessionOptions{
		UserID:      userID,
		DomainID:    domainID,
		Email:       email,
		SiteAdmin:   siteAdmin,
		DomainAdmin: domainAdmin,
		AuthMethods: []string{"pwd"},
	})
}

// NewWithOptions creates a new authenticated session with enriched metadata and returns the raw session token.
func NewWithOptions(opts NewSessionOptions) (string, error) {
	now := time.Now().UTC()
	ttl := opts.TTL
	if ttl <= 0 {
		ttl = DefaultSessionTTL
	}
	sessionData := SessionData{
		UserID:           opts.UserID,
		Email:            opts.Email,
		CreatedAt:        now,
		LastSeenAt:       now,
		ExpiresAt:        now.Add(ttl),
		IPAddress:        strings.TrimSpace(opts.IPAddress),
		UserAgent:        TruncateUserAgent(opts.UserAgent),
		AuthMethods:      ParseAuthMethods(FormatAuthMethods(opts.AuthMethods)),
		StepUpAt:         opts.StepUpAt,
		Requires2FASetup: opts.Requires2FASetup,
		DomainID:         opts.DomainID,
		IsDomainAdmin:    opts.DomainAdmin,
		IsSiteAdmin:      opts.SiteAdmin,
		IsAdmin:          opts.SiteAdmin || opts.DomainAdmin,
		IsPre2FA:         false,
	}
	return currentStore().Create(sessionData)
}

// NewPre2FA creates a short-lived server-side pre-2FA session and returns its raw token.
func NewPre2FA(userID int) (string, error) {
	now := time.Now().UTC()
	sessionData := SessionData{
		UserID:     userID,
		CreatedAt:  now,
		LastSeenAt: now,
		ExpiresAt:  now.Add(5 * time.Minute),
		IsPre2FA:   true,
	}
	return currentStore().Create(sessionData)
}

// Rotate creates a new session with newData and revokes oldRawToken.
func Rotate(oldRawToken string, newData SessionData) (string, error) {
	now := time.Now().UTC()
	if newData.CreatedAt.IsZero() {
		newData.CreatedAt = now
	}
	newData.LastSeenAt = now
	if newData.ExpiresAt.IsZero() {
		newData.ExpiresAt = now.Add(DefaultSessionTTL)
	}
	newData.IsAdmin = newData.IsSiteAdmin || newData.IsDomainAdmin
	st := currentStore()
	newToken, err := st.Create(newData)
	if err != nil {
		return "", err
	}
	if oldRawToken != "" {
		_ = st.Delete(oldRawToken)
	}
	return newToken, nil
}

// Get validates an authenticated session token and returns the session data.
// Pre-2FA sessions are explicitly rejected here so they cannot be used as full sessions.
func Get(sessionID string) (SessionData, bool) {
	if sessionID == "" {
		return SessionData{}, false
	}
	st := currentStore()
	s, found := st.Get(sessionID)
	if !found {
		return SessionData{}, false
	}

	if time.Now().After(s.ExpiresAt) {
		_ = st.Delete(sessionID)
		return SessionData{}, false
	}

	if s.IsPre2FA {
		return SessionData{}, false
	}

	s.IsAdmin = s.IsSiteAdmin || s.IsDomainAdmin
	if s.IDHash == "" {
		s.IDHash = HashToken(sessionID)
	}
	return s, true
}

// GetPre2FA validates a pre-2FA session token and returns its session data.
func GetPre2FA(sessionID string) (SessionData, bool) {
	if sessionID == "" {
		return SessionData{}, false
	}
	st := currentStore()
	s, found := st.Get(sessionID)
	if !found {
		return SessionData{}, false
	}

	if time.Now().After(s.ExpiresAt) {
		_ = st.Delete(sessionID)
		return SessionData{}, false
	}

	if !s.IsPre2FA {
		return SessionData{}, false
	}

	return s, true
}

// IncrementPre2FAAttempts increments the failed 2FA verification count for a pre-2FA session.
func IncrementPre2FAAttempts(sessionID string) (int, error) {
	return currentStore().IncrementPre2FAAttempts(sessionID)
}

// Delete removes a session from the store.
func Delete(sessionID string) {
	if sessionID == "" {
		return
	}
	_ = currentStore().Delete(sessionID)
}

// DeleteByUserID revokes all sessions belonging to userID.
func DeleteByUserID(userID int) error {
	if userID <= 0 {
		return nil
	}
	return currentStore().DeleteByUserID(userID)
}

// DeleteByUserIDExcept revokes all sessions belonging to userID except keepSessionIDHash.
func DeleteByUserIDExcept(userID int, keepSessionIDHash string) error {
	if userID <= 0 {
		return nil
	}
	return currentStore().DeleteByUserIDExcept(userID, keepSessionIDHash)
}

// DeleteByHash revokes a single session belonging to userID by its SHA-256 hash.
func DeleteByHash(userID int, sessionIDHash string) error {
	if userID <= 0 || sessionIDHash == "" {
		return nil
	}
	return currentStore().DeleteByHash(userID, sessionIDHash)
}

// ListByUserID returns all active authenticated sessions for userID.
func ListByUserID(userID int) ([]SessionData, error) {
	if userID <= 0 {
		return nil, nil
	}
	return currentStore().ListByUserID(userID)
}

// TouchLastSeen updates last_seen_at for sessionID if at least 1 minute has elapsed.
func TouchLastSeen(sessionID string, prevLastSeen time.Time) {
	if sessionID == "" {
		return
	}
	now := time.Now().UTC()
	if !prevLastSeen.IsZero() && now.Sub(prevLastSeen) < time.Minute {
		return
	}
	_ = currentStore().UpdateLastSeen(sessionID, now)
}

// MarkStepUp records a fresh step-up re-authentication timestamp (and optional amr additions) on sessionID.
func MarkStepUp(sessionID string, authMethods []string) error {
	if sessionID == "" {
		return ErrSessionNotFound
	}
	return currentStore().UpdateStepUp(sessionID, time.Now().UTC(), authMethods)
}

// UpdatePrivileges persists refreshed privilege/identity flags on an existing session.
func UpdatePrivileges(sessionID string, domainID int, email string, siteAdmin, domainAdmin bool) error {
	if sessionID == "" {
		return ErrSessionNotFound
	}
	return currentStore().UpdateSessionPrivileges(sessionID, domainID, email, siteAdmin, domainAdmin)
}

// ClearRequires2FASetup clears the forced 2FA enrollment gate on sessionID.
func ClearRequires2FASetup(sessionID string) error {
	if sessionID == "" {
		return ErrSessionNotFound
	}
	return currentStore().ClearRequires2FASetup(sessionID)
}

// SetCookie adds the authenticated session cookie to the HTTP response.
func SetCookie(w http.ResponseWriter, sessionID string) {
	http.SetCookie(w, &http.Cookie{
		Name:     CookieName,
		Value:    sessionID,
		Path:     "/",
		Expires:  time.Now().Add(DefaultSessionTTL),
		HttpOnly: true,
		Secure:   IsCookieSecure(),
		SameSite: http.SameSiteLaxMode,
	})
}

// SetPre2FACookie adds the short-lived pre-2FA session token cookie to the HTTP response.
func SetPre2FACookie(w http.ResponseWriter, token string) {
	http.SetCookie(w, &http.Cookie{
		Name:     Pre2FACookieName,
		Value:    token,
		Path:     "/",
		Expires:  time.Now().Add(5 * time.Minute),
		HttpOnly: true,
		Secure:   IsCookieSecure(),
		SameSite: http.SameSiteLaxMode,
	})
}

// ClearCookie removes a cookie by name.
func ClearCookie(w http.ResponseWriter, name string) {
	http.SetCookie(w, &http.Cookie{
		Name:     name,
		Value:    "",
		Path:     "/",
		MaxAge:   -1,
		Expires:  time.Unix(0, 0),
		HttpOnly: true,
		Secure:   IsCookieSecure(),
		SameSite: http.SameSiteLaxMode,
	})
}

// UpdateWithTOTPSecret adds a temporary TOTP secret to an existing session for verification.
func UpdateWithTOTPSecret(sessionID string, secret string) {
	expiresAt := time.Now().Add(10 * time.Minute)
	_ = currentStore().UpdateTOTPSecret(sessionID, secret, expiresAt)
}

// ClearTOTPSecret removes the temporary secret after enrollment is complete or failed.
func ClearTOTPSecret(sessionID string) {
	_ = currentStore().ClearTOTPSecret(sessionID)
}

// GetUserFromContext retrieves session data from the request context.
func GetUserFromContext(ctx context.Context) (SessionData, bool) {
	sessionData, ok := ctx.Value(SessionContextKey).(SessionData)
	return sessionData, ok
}

// ContextWithFakeSession is a helper for tests to inject a fake session into a context.
// Use for tests only!
func ContextWithFakeSession(ctx context.Context, userID int, email string, siteAdmin, domainAdmin bool) context.Context {
	return ContextWithSession(ctx, SessionData{
		UserID:        userID,
		Email:         email,
		ExpiresAt:     time.Now().Add(DefaultSessionTTL),
		IsSiteAdmin:   siteAdmin,
		IsDomainAdmin: domainAdmin,
		IsAdmin:       siteAdmin || domainAdmin,
	})
}

// ContextWithSession injects an explicit SessionData (including DomainID) into a context for tests or middleware.
func ContextWithSession(ctx context.Context, sessionData SessionData) context.Context {
	sessionData.IsAdmin = sessionData.IsSiteAdmin || sessionData.IsDomainAdmin
	return context.WithValue(ctx, SessionContextKey, sessionData)
}
