package middleware

import (
	"context"
	"fmt"
	"net/http"
	"strings"

	"github.com/dominikschulz/vboxadm-go/internal/config"
	"github.com/dominikschulz/vboxadm-go/internal/crypto/argon2id"
	"github.com/dominikschulz/vboxadm-go/internal/session"
	"github.com/dominikschulz/vboxadm-go/internal/store"
)

var dummyPasswordHash string

func init() {
	var err error
	dummyPasswordHash, err = argon2id.Generate("vboxadm-dummy-password-for-timing-parity", 0)
	if err != nil {
		panic("failed to initialize dummy argon2id hash: " + err.Error())
	}
}

// IsPasswordValidConstantTime checks legacy and modern hashes without an artificial sleep.
// Callers must invoke VerifyDummyPassword when a user record does not exist so that
// valid and non-existent usernames spend equivalent Argon2id verification time.
func IsPasswordValidConstantTime(in, hash string) bool {
	return isPasswordValid(in, hash)
}

// NeedsPasswordRehash reports whether a validated password hash uses a legacy scheme
// (anything other than {ARGON2ID}) and should be transparently upgraded.
func NeedsPasswordRehash(hash string) bool {
	return !strings.HasPrefix(hash, argon2id.Prefix)
}

// VerifyDummyPassword performs a full Argon2id verification against a precomputed
// dummy hash so missing-user login attempts match the timing profile of existing users.
func VerifyDummyPassword(in string) {
	_, _ = argon2id.Validate(in, dummyPasswordHash)
}

// isAllowedDuring2FASetup reports whether path may be accessed by a restricted session
// that must enroll a 2FA factor before accessing the rest of the application.
func isAllowedDuring2FASetup(path string) bool {
	switch path {
	case "/security", "/2fa/enroll", "/logout", "/lang",
		"/webauthn/register/begin", "/webauthn/register/finish":
		return true
	}
	return strings.HasPrefix(path, "/static/")
}

// NewSessionAuth returns a session authentication middleware that enforces:
//   - valid, non-expired, non-pre-2FA session cookie
//   - real-time mailbox/domain active status and role freshness (when st != nil)
//   - mandatory 2FA forced-enrollment gate (when session.Requires2FASetup is true)
//   - throttled last_seen_at updates
func NewSessionAuth(st store.AuthStore, cfg *config.Config) func(http.HandlerFunc) http.HandlerFunc {
	return func(next http.HandlerFunc) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			cookie, err := r.Cookie(session.CookieName)
			if err != nil {
				http.Redirect(w, r, "/login", http.StatusSeeOther)
				return
			}

			sessionData, ok := session.Get(cookie.Value)
			if !ok {
				session.ClearCookie(w, session.CookieName)
				http.Redirect(w, r, "/login", http.StatusSeeOther)
				return
			}

			if st != nil {
				state, err := st.GetSessionAuthState(r.Context(), sessionData.UserID)
				if err != nil || !state.IsActive || (!state.DomainIsActive && !state.IsSiteAdmin) {
					session.Delete(cookie.Value)
					session.ClearCookie(w, session.CookieName)
					http.Redirect(w, r, "/login", http.StatusSeeOther)
					return
				}

				liveEmail := fmt.Sprintf("%s@%s", state.LocalPart, state.DomainName)
				if cfg != nil && !state.IsSiteAdmin && !state.IsDomainAdmin &&
					!cfg.Auth.EnableRegularUsers && !cfg.HasCustomAuthzSubject(liveEmail) {
					session.Delete(cookie.Value)
					session.ClearCookie(w, session.CookieName)
					http.Redirect(w, r, "/login", http.StatusSeeOther)
					return
				}

				if sessionData.DomainID != state.DomainID ||
					!strings.EqualFold(sessionData.Email, liveEmail) ||
					sessionData.IsSiteAdmin != state.IsSiteAdmin ||
					sessionData.IsDomainAdmin != state.IsDomainAdmin {
					sessionData.DomainID = state.DomainID
					sessionData.Email = liveEmail
					sessionData.IsSiteAdmin = state.IsSiteAdmin
					sessionData.IsDomainAdmin = state.IsDomainAdmin
					sessionData.IsAdmin = state.IsSiteAdmin || state.IsDomainAdmin
					_ = session.UpdatePrivileges(cookie.Value, state.DomainID, liveEmail, state.IsSiteAdmin, state.IsDomainAdmin)
				}
			}

			session.TouchLastSeen(cookie.Value, sessionData.LastSeenAt)

			if sessionData.Requires2FASetup && !isAllowedDuring2FASetup(r.URL.Path) {
				http.Redirect(w, r, "/security", http.StatusSeeOther)
				return
			}

			ctx := context.WithValue(r.Context(), session.SessionContextKey, sessionData)
			next.ServeHTTP(w, r.WithContext(ctx))
		}
	}
}

// SessionAuth is the middleware that requires a valid user session (without live DB store validation).
func SessionAuth(next http.HandlerFunc) http.HandlerFunc {
	return NewSessionAuth(nil, nil)(next)
}
