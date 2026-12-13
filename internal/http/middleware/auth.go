package middleware

import (
	"crypto/subtle"
	"database/sql"
	"errors"
	"fmt"
	"log"
	"net/http"
	"strings"
	"time"

	"github.com/jsimonetti/pwscheme/md5crypt"
	"github.com/jsimonetti/pwscheme/ssha"
	"github.com/jsimonetti/pwscheme/ssha256"
	"github.com/jsimonetti/pwscheme/ssha512"
	"github.com/dominikschulz/vboxadm-go/internal/config"
	"github.com/dominikschulz/vboxadm-go/internal/crypto/argon2id"
	"github.com/dominikschulz/vboxadm-go/internal/session"
	"github.com/dominikschulz/vboxadm-go/internal/store"
)

// AuthMiddleware provides HTTP Basic Authentication backed by an AuthStore.
type AuthMiddleware struct {
	cfg   *config.Config
	store store.AuthStore
}

// NewAuthMiddleware creates a new instance of AuthMiddleware with the provided AuthStore.
func NewAuthMiddleware(st store.AuthStore, cfg *config.Config) *AuthMiddleware {
	return &AuthMiddleware{
		cfg:   cfg,
		store: st,
	}
}

// Auth is a middleware that provides HTTP Basic Authentication.
func (m *AuthMiddleware) Auth(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		email, password, ok := r.BasicAuth()
		if !ok || password == "" {
			writeBasicAuthChallenge(w)
			return
		}

		parts := strings.SplitN(email, "@", 2)
		if len(parts) != 2 || parts[0] == "" || parts[1] == "" {
			VerifyDummyPassword(password)
			log.Printf("Invalid email format used for authentication: %s", email)
			writeBasicAuthChallenge(w)
			return
		}
		localPart := parts[0]
		domainName := parts[1]

		creds, err := m.store.GetBasicAuthCredentials(r.Context(), localPart, domainName, m.cfg.Auth.EnableRegularUsers)
		if err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				VerifyDummyPassword(password)
				log.Printf("Authentication failed for user: %s", email)
			} else {
				log.Printf("Database error during authentication for %s: %v", email, err)
			}
			writeBasicAuthChallenge(w)
			return
		}

		// Validate the provided password against the stored hash.
		if !isPasswordValid(password, creds.PasswordHash) {
			log.Printf("Invalid password for user: %s", email)
			writeBasicAuthChallenge(w)
			return
		}

		ctx := session.ContextWithSession(r.Context(), session.SessionData{
			UserID:        creds.UserID,
			DomainID:      creds.DomainID,
			Email:         fmt.Sprintf("%s@%s", localPart, domainName),
			ExpiresAt:     time.Now().Add(time.Hour),
			IsSiteAdmin:   creds.IsSiteAdmin,
			IsDomainAdmin: creds.IsDomainAdmin,
			IsAdmin:       creds.IsSiteAdmin || creds.IsDomainAdmin,
		})
		next(w, r.WithContext(ctx))
	}
}

func writeBasicAuthChallenge(w http.ResponseWriter) {
	w.Header().Set("WWW-Authenticate", `Basic realm="Restricted"`)
	w.WriteHeader(http.StatusUnauthorized)
	_, _ = w.Write([]byte("Unauthorized.\n"))
}

func isPasswordValid(in, hash string) bool {
	if in == "" || hash == "" {
		return false
	}

	if plain, ok := strings.CutPrefix(hash, "{PLAIN}"); ok {
		return subtle.ConstantTimeCompare([]byte(in), []byte(plain)) == 1
	}

	if ok, err := md5crypt.Validate(in, hash); err == nil && ok {
		return true
	}

	if ok, err := ssha.Validate(in, hash); err == nil && ok {
		return true
	}

	if ok, err := ssha256.Validate(in, hash); err == nil && ok {
		return true
	}

	if ok, err := ssha512.Validate(in, hash); err == nil && ok {
		return true
	}

	if ok, err := argon2id.Validate(in, hash); err == nil && ok {
		return true
	}

	return false
}
