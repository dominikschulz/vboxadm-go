package middleware

import (
	"fmt"
	"net/http"
	"strings"

	"github.com/dominikschulz/vboxadm-go/internal/config"
)

const (
	defaultCSP          = "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; frame-ancestors 'none'; base-uri 'self'; form-action 'self'"
	permissionsPolicy   = "camera=(), microphone=(), geolocation=(), payment=()"
	DefaultMaxBodyBytes = 1 << 20 // 1 MiB
)

// SecurityHeaders adds standard defensive HTTP headers to all responses.
func SecurityHeaders(next http.Handler) http.Handler {
	return SecurityHeadersWithConfig(nil)(next)
}

// SecurityHeadersWithConfig adds standard defensive HTTP headers to all responses,
// including Cache-Control: no-store on non-static endpoints, Permissions-Policy,
// and Strict-Transport-Security when TLS or cookie_secure is enabled.
func SecurityHeadersWithConfig(cfg *config.Config) func(http.Handler) http.Handler {
	enableHSTS := cfg != nil && (cfg.TLS.Enabled || cfg.CookieSecure())
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			h := w.Header()
			h.Set("X-Content-Type-Options", "nosniff")
			h.Set("X-Frame-Options", "DENY")
			h.Set("Referrer-Policy", "same-origin")
			h.Set("Content-Security-Policy", defaultCSP)
			h.Set("Permissions-Policy", permissionsPolicy)

			if !strings.HasPrefix(r.URL.Path, "/static/") {
				h.Set("Cache-Control", "no-store")
				h.Set("Pragma", "no-cache")
			}

			if enableHSTS {
				h.Set("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
			}
			next.ServeHTTP(w, r)
		})
	}
}

// MaxBodyBytes wraps request bodies for state-changing HTTP methods with http.MaxBytesReader
// to guard against unbounded request body memory exhaustion.
func MaxBodyBytes(limit int64) func(http.Handler) http.Handler {
	if limit <= 0 {
		limit = DefaultMaxBodyBytes
	}
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Body != nil && (r.Method == http.MethodPost || r.Method == http.MethodPut || r.Method == http.MethodPatch) {
				r.Body = http.MaxBytesReader(w, r.Body, limit)
			}
			next.ServeHTTP(w, r)
		})
	}
}

// NewCSRFProtection constructs a Cross-Origin protection middleware using stdlib
// net/http.CrossOriginProtection, optionally trusting configured origins.
func NewCSRFProtection(trustedOrigins []string) (func(http.Handler) http.Handler, error) {
	cop := http.NewCrossOriginProtection()
	for _, origin := range trustedOrigins {
		if origin == "" {
			continue
		}
		if err := cop.AddTrustedOrigin(origin); err != nil {
			return nil, fmt.Errorf("invalid trusted origin %q: %w", origin, err)
		}
	}
	return cop.Handler, nil
}
