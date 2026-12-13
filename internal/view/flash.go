package view

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/dominikschulz/vboxadm-go/internal/session"
)

var (
	flashKeyMu sync.RWMutex
	flashKey   []byte
)

func init() {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err == nil {
		flashKey = b
	}
}

// SetFlashSigningKey derives a dedicated HMAC-SHA256 key for flash cookies from hexKey.
// Call at startup so multi-instance deployments share the same flash signing key.
func SetFlashSigningKey(hexKey string) {
	decoded, err := hex.DecodeString(strings.TrimSpace(hexKey))
	if err != nil || len(decoded) < 16 {
		return
	}
	mac := hmac.New(sha256.New, decoded)
	_, _ = mac.Write([]byte("vboxadm-flash-cookie-v1"))
	derived := mac.Sum(nil)

	flashKeyMu.Lock()
	flashKey = derived
	flashKeyMu.Unlock()
}

func currentFlashKey() []byte {
	flashKeyMu.RLock()
	k := flashKey
	flashKeyMu.RUnlock()
	return k
}

func signFlashValue(name, payloadB64 string) string {
	mac := hmac.New(sha256.New, currentFlashKey())
	_, _ = mac.Write([]byte(name))
	_, _ = mac.Write([]byte{0})
	_, _ = mac.Write([]byte(payloadB64))
	return hex.EncodeToString(mac.Sum(nil))
}

// SetFlash sets a temporary, HMAC-signed cookie that contains a message.
func SetFlash(w http.ResponseWriter, name, value string) {
	payloadB64 := base64.URLEncoding.EncodeToString([]byte(value))
	sig := signFlashValue(name, payloadB64)
	c := &http.Cookie{
		Name:     "flash_" + name,
		Value:    payloadB64 + "." + sig,
		Path:     "/",
		HttpOnly: true,
		Secure:   session.IsCookieSecure(),
		SameSite: http.SameSiteLaxMode,
	}
	http.SetCookie(w, c)
}

// GetFlash verifies, retrieves, and immediately expires a flash cookie.
// Tampered or malformed cookies are discarded silently.
func GetFlash(w http.ResponseWriter, r *http.Request, name string) string {
	c, err := r.Cookie("flash_" + name)
	if err != nil {
		return ""
	}

	// Expire the cookie immediately so it doesn't show again
	dc := &http.Cookie{
		Name:     "flash_" + name,
		MaxAge:   -1,
		Expires:  time.Unix(1, 0),
		Path:     "/",
		HttpOnly: true,
		Secure:   session.IsCookieSecure(),
		SameSite: http.SameSiteLaxMode,
	}
	http.SetCookie(w, dc)

	parts := strings.SplitN(c.Value, ".", 2)
	if len(parts) != 2 {
		return ""
	}
	expectedSig := signFlashValue(name, parts[0])
	if !hmac.Equal([]byte(parts[1]), []byte(expectedSig)) {
		return ""
	}
	value, err := base64.URLEncoding.DecodeString(parts[0])
	if err != nil {
		return ""
	}
	return string(value)
}
