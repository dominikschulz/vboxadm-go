package handler

import (
	"context"
	"crypto/subtle"
	"database/sql"
	"errors"
	"fmt"
	"log"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/pquerna/otp"
	"github.com/pquerna/otp/totp"
	"github.com/dominikschulz/vboxadm-go/internal/crypto"
	"github.com/dominikschulz/vboxadm-go/internal/crypto/argon2id"
	"github.com/dominikschulz/vboxadm-go/internal/http/middleware"
	"github.com/dominikschulz/vboxadm-go/internal/iputil"
	"github.com/dominikschulz/vboxadm-go/internal/ratelimit"
	"github.com/dominikschulz/vboxadm-go/internal/session"
	"github.com/dominikschulz/vboxadm-go/internal/store"
	"github.com/dominikschulz/vboxadm-go/internal/view"
)

const (
	Pre2FACookieName   = session.Pre2FACookieName
	ReturnToCookieName = "vboxadm_return_to"
	maxPre2FAAttempts  = 5
)

func isSafeReturnTo(raw string) bool {
	raw = strings.TrimSpace(raw)
	if raw == "" || !strings.HasPrefix(raw, "/") || strings.HasPrefix(raw, "//") || strings.ContainsAny(raw, "\r\n\\") {
		return false
	}
	u, err := url.Parse(raw)
	return err == nil && u.Scheme == "" && u.Host == ""
}

func (h *AuthHandler) setReturnToCookie(w http.ResponseWriter, raw string) {
	if !isSafeReturnTo(raw) {
		return
	}
	http.SetCookie(w, &http.Cookie{
		Name:     ReturnToCookieName,
		Value:    raw,
		Path:     "/",
		MaxAge:   600,
		HttpOnly: true,
		Secure:   session.IsCookieSecure(),
		SameSite: http.SameSiteLaxMode,
	})
}

func (h *AuthHandler) consumeReturnTo(w http.ResponseWriter, r *http.Request) string {
	if v := strings.TrimSpace(r.FormValue("return_to")); isSafeReturnTo(v) {
		session.ClearCookie(w, ReturnToCookieName)
		return v
	}
	if c, err := r.Cookie(ReturnToCookieName); err == nil {
		session.ClearCookie(w, ReturnToCookieName)
		if isSafeReturnTo(c.Value) {
			return c.Value
		}
	}
	return ""
}

func (h *AuthHandler) postLoginRedirectURL(w http.ResponseWriter, r *http.Request, sess session.SessionData) string {
	if sess.Requires2FASetup {
		return "/security"
	}
	if rt := h.consumeReturnTo(w, r); rt != "" {
		return rt
	}
	return h.landingURL(sess)
}

var defaultAuthTracker = ratelimit.New(ratelimit.Options{})

func getIPForLimiter(r *http.Request) string {
	return ratelimit.NormalizeIPKey(iputil.GetClientIP(r))
}

func writeRateLimitExceeded(w http.ResponseWriter, dec ratelimit.Decision) {
	if sec := int(dec.RetryAfter.Seconds()); sec > 0 {
		w.Header().Set("Retry-After", strconv.Itoa(sec))
	}
	http.Error(w, "Too many requests", http.StatusTooManyRequests)
}

// validateTOTPWithReplay validates a 6-digit TOTP code across the standard ±1 30s skew window
// and returns the matched time step only if it is strictly greater than lastUsedStep.
func validateTOTPWithReplay(code, secret string, now time.Time, lastUsedStep sql.NullInt64) (int64, bool) {
	code = strings.TrimSpace(code)
	if len(code) != 6 {
		return 0, false
	}
	const period int64 = 30
	nowStep := now.Unix() / period
	opts := totp.ValidateOpts{
		Period:    uint(period),
		Skew:      0,
		Digits:    otp.DigitsSix,
		Algorithm: otp.AlgorithmSHA1,
	}
	for _, step := range []int64{nowStep - 1, nowStep, nowStep + 1} {
		expected, err := totp.GenerateCodeCustom(secret, time.Unix(step*period, 0).UTC(), opts)
		if err != nil {
			continue
		}
		if subtle.ConstantTimeCompare([]byte(code), []byte(expected)) == 1 {
			if lastUsedStep.Valid && step <= lastUsedStep.Int64 {
				return 0, false
			}
			return step, true
		}
	}
	return 0, false
}

// userRequires2FA evaluates whether mandatory 2FA policy applies to userSession
// (checking global config, CEL expression, and per-domain require_2fa).
func (h *AuthHandler) userRequires2FA(ctx context.Context, userSession session.SessionData) bool {
	if h.cfg == nil || (!h.cfg.Auth.EnableTOTP && !h.cfg.WebAuthn.Enabled) {
		return false
	}
	if h.authz != nil && h.authz.Requires2FA(userSession, false) {
		return true
	}
	if userSession.DomainID > 0 {
		if domReq, err := h.store.GetDomainRequire2FA(ctx, userSession.DomainID); err == nil && domReq {
			return true
		}
	}
	return false
}

// userHasActive2FA reports whether userID has an active TOTP secret or at least one WebAuthn credential.
func (h *AuthHandler) userHasActive2FA(ctx context.Context, userID int) (hasTOTP bool, hasWebAuthn bool) {
	if h.cfg != nil && h.cfg.Auth.EnableTOTP {
		if sec, err := h.store.GetActiveTOTPSecret(ctx, userID); err == nil && sec != "" {
			hasTOTP = true
		}
	}
	if h.cfg != nil && h.cfg.WebAuthn.Enabled {
		if cnt, err := h.store.CountWebAuthnCredentialsByMailbox(ctx, userID, strings.TrimSpace(h.cfg.WebAuthn.RPID)); err == nil && cnt > 0 {
			hasWebAuthn = true
		}
	}
	return hasTOTP, hasWebAuthn
}

func (h *AuthHandler) loginPageData(r *http.Request, errMsg string) map[string]any {
	passkeyLogin := h.cfg != nil && h.cfg.WebAuthn.Enabled && h.cfg.WebAuthn.EnablePasswordless
	return map[string]any{
		"Title":              trMsg(r, h.cfg, "auth.login_title"),
		"Error":              errMsg,
		"EnablePasskeyLogin": passkeyLogin,
	}
}

func (h *AuthHandler) landingURL(sess session.SessionData) string {
	if h.authz != nil {
		return h.authz.LandingURL(sess)
	}
	return LandingURLForUser(sess)
}

// LoginGet displays the login page and any errors passed via query parameters.
func (h *AuthHandler) LoginGet(w http.ResponseWriter, r *http.Request) {
	var errMsg string
	switch r.URL.Query().Get("error") {
	case "invalid":
		errMsg = "Invalid credentials. Please try again."
	case "2fa_error":
		errMsg = "There was an error verifying your 2FA code. Please log in again."
	case "2fa_invalid":
		errMsg = "Invalid two-factor authentication code. Please log in again."
	}
	data := h.loginPageData(r, errMsg)
	if rt := strings.TrimSpace(r.URL.Query().Get("return_to")); isSafeReturnTo(rt) {
		h.setReturnToCookie(w, rt)
		data["ReturnTo"] = rt
	}
	h.render.Render(w, r, "login.html", data)
}

// LoginPost handles the login form submission.
func (h *AuthHandler) LoginPost(w http.ResponseWriter, r *http.Request) {
	clientIP := iputil.GetClientIP(r)
	email := strings.TrimSpace(r.FormValue("email"))
	password := r.FormValue("password")

	if dec := h.rateTracker().Check(clientIP, email, "web"); !dec.Allowed {
		writeRateLimitExceeded(w, dec)
		return
	}

	parts := strings.SplitN(email, "@", 2)
	if len(parts) != 2 || parts[0] == "" || parts[1] == "" {
		middleware.VerifyDummyPassword(password)
		h.rateTracker().RecordFailure(clientIP, email, "web", "invalid_email")
		h.render.Render(w, r, "login.html", h.loginPageData(r, "Invalid credentials."))
		return
	}
	localPart, domainName := parts[0], parts[1]

	allowLogin := h.cfg.Auth.EnableRegularUsers || h.cfg.HasCustomAuthzSubject(email)
	creds, err := h.store.GetLoginCredentials(r.Context(), localPart, domainName, allowLogin)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			middleware.VerifyDummyPassword(password)
			h.rateTracker().RecordFailure(clientIP, email, "web", "unknown_user")
			log.Printf("Login failed for user: %s", email)
			h.render.Render(w, r, "login.html", h.loginPageData(r, "Invalid credentials."))
			return
		}
		log.Printf("Database error during login for %s: %v", email, err)
		http.Error(w, "Internal Server Error", http.StatusInternalServerError)
		return
	}

	if !middleware.IsPasswordValidConstantTime(password, creds.PasswordHash) {
		h.rateTracker().RecordFailure(clientIP, email, "web", "invalid_password")
		log.Printf("Invalid password for user: %s", email)
		h.render.Render(w, r, "login.html", h.loginPageData(r, "Invalid credentials."))
		return
	}

	h.rateTracker().RecordSuccess(clientIP, email)

	// Transparently upgrade legacy password hashes ({PLAIN}, md5crypt, ssha*) to {ARGON2ID}.
	if middleware.NeedsPasswordRehash(creds.PasswordHash) {
		if upgraded, err := argon2id.Generate(password, 0); err == nil {
			if upErr := h.store.UpdateMailboxPasswordHash(r.Context(), creds.UserID, upgraded); upErr != nil {
				log.Printf("WARNING: Failed to transparently upgrade password hash for user %d: %v", creds.UserID, upErr)
			} else {
				log.Printf("INFO: Transparently upgraded legacy password hash to Argon2id for user %d", creds.UserID)
			}
		}
	}

	hasTOTP := h.cfg.Auth.EnableTOTP && creds.TOTPSecret.Valid && creds.TOTPSecret.String != ""
	hasWebAuthn := false
	if h.cfg.WebAuthn.Enabled {
		if cnt, err := h.store.CountWebAuthnCredentialsByMailbox(r.Context(), creds.UserID, strings.TrimSpace(h.cfg.WebAuthn.RPID)); err == nil && cnt > 0 {
			hasWebAuthn = true
		}
	}

	if hasTOTP || hasWebAuthn {
		if rt := strings.TrimSpace(r.FormValue("return_to")); isSafeReturnTo(rt) {
			h.setReturnToCookie(w, rt)
		}
		preToken, err := session.NewPre2FA(creds.UserID)
		if err != nil {
			log.Printf("Failed to create pre-2FA session for %s: %v", email, err)
			http.Error(w, "Internal Server Error", http.StatusInternalServerError)
			return
		}
		session.SetPre2FACookie(w, preToken)
		http.Redirect(w, r, "/login/2fa", http.StatusSeeOther)
		return
	}

	sess, err := h.setSessionFor(w, r, creds.UserID, false)
	if err != nil {
		log.Printf("Failed to create session for %s: %v", email, err)
		http.Error(w, "Internal Server Error", http.StatusInternalServerError)
		return
	}

	http.Redirect(w, r, h.postLoginRedirectURL(w, r, sess), http.StatusSeeOther)
}

func (h *AuthHandler) verify2FAViewData(r *http.Request, userID int, errMsg string) map[string]any {
	hasTOTP := h.cfg.Auth.EnableTOTP
	hasWebAuthn := false
	hasRecovery := false
	if h.cfg.WebAuthn.Enabled {
		if cnt, err := h.store.CountWebAuthnCredentialsByMailbox(r.Context(), userID, strings.TrimSpace(h.cfg.WebAuthn.RPID)); err == nil && cnt > 0 {
			hasWebAuthn = true
		}
		if hasTOTP {
			if sec, err := h.store.GetActiveTOTPSecret(r.Context(), userID); err != nil || sec == "" {
				hasTOTP = false
			}
		}
	}
	if cnt, err := h.store.CountUnusedRecoveryCodes(r.Context(), userID); err == nil && cnt > 0 {
		hasRecovery = true
	}
	return map[string]any{
		"Title":            trMsg(r, h.cfg, "auth.2fa_title"),
		"Error":            errMsg,
		"HasTOTP":          hasTOTP,
		"HasWebAuthn":      hasWebAuthn,
		"HasRecoveryCodes": hasRecovery,
	}
}

// Verify2FAGet displays the 2FA code / WebAuthn verification form.
func (h *AuthHandler) Verify2FAGet(w http.ResponseWriter, r *http.Request) {
	preAuthCookie, err := r.Cookie(Pre2FACookieName)
	if err != nil {
		http.Redirect(w, r, "/login", http.StatusSeeOther)
		return
	}
	preSess, ok := session.GetPre2FA(preAuthCookie.Value)
	if !ok {
		session.ClearCookie(w, Pre2FACookieName)
		http.Redirect(w, r, "/login", http.StatusSeeOther)
		return
	}
	h.render.Render(w, r, "verify_2fa.html", h.verify2FAViewData(r, preSess.UserID, ""))
}

// Verify2FAPost handles the submission of the TOTP code.
func (h *AuthHandler) Verify2FAPost(w http.ResponseWriter, r *http.Request) {
	clientIP := iputil.GetClientIP(r)
	if dec := h.rateTracker().Check(clientIP, "", "web_2fa"); !dec.Allowed {
		writeRateLimitExceeded(w, dec)
		return
	}

	preAuthCookie, err := r.Cookie(Pre2FACookieName)
	if err != nil {
		http.Redirect(w, r, "/login", http.StatusSeeOther)
		return
	}

	preSess, ok := session.GetPre2FA(preAuthCookie.Value)
	if !ok {
		session.ClearCookie(w, Pre2FACookieName)
		http.Redirect(w, r, "/login", http.StatusSeeOther)
		return
	}
	userID := preSess.UserID

	// Support single-use recovery code verification alongside TOTP.
	recoveryInput := strings.TrimSpace(r.FormValue("recovery_code"))
	if recoveryInput != "" {
		codes, err := h.store.ListUnusedRecoveryCodes(r.Context(), userID)
		matchedID := 0
		if err == nil {
			for _, rc := range codes {
				if store.VerifyRecoveryCode(recoveryInput, rc.CodeHash) {
					matchedID = rc.ID
					break
				}
			}
		}
		if matchedID > 0 {
			consumed, err := h.store.MarkRecoveryCodeUsed(r.Context(), matchedID, userID)
			if err == nil && consumed {
				h.rateTracker().RecordSuccess(clientIP, fmt.Sprintf("uid:%d", userID))
				session.Delete(preAuthCookie.Value)
				session.ClearCookie(w, Pre2FACookieName)

				sess, err := h.setSessionForWithAMR(w, r, userID, []string{"pwd", "rec"})
				if err != nil {
					log.Printf("Failed to create session after recovery code for %d: %v", userID, err)
					http.Error(w, "Internal Server Error", http.StatusInternalServerError)
					return
				}
				h.logger.Log(context.WithValue(r.Context(), session.SessionContextKey, sess), "use_recovery_code", "totp", userID, struct{}{}, map[string]any{
					"recovery_code_id": matchedID,
					"remote_ip":        clientIP,
				})
				view.SetFlash(w, "success", trMsg(r, h.cfg, "security.flash_recovery_used"))
				http.Redirect(w, r, h.postLoginRedirectURL(w, r, sess), http.StatusSeeOther)
				return
			}
		}

		h.rateTracker().RecordFailure(clientIP, fmt.Sprintf("uid:%d", userID), "web_2fa", "invalid_recovery_code")
		attempts, incErr := session.IncrementPre2FAAttempts(preAuthCookie.Value)
		if incErr != nil || attempts >= maxPre2FAAttempts {
			session.Delete(preAuthCookie.Value)
			session.ClearCookie(w, Pre2FACookieName)
			http.Redirect(w, r, "/login?error=2fa_invalid", http.StatusSeeOther)
			return
		}
		h.render.Render(w, r, "verify_2fa.html", h.verify2FAViewData(r, userID, trMsg(r, h.cfg, "security.err_invalid_recovery_code")))
		return
	}

	encryptedSecret, lastUsedStep, err := h.store.GetActiveTOTPForVerify(r.Context(), userID)
	if err != nil {
		session.Delete(preAuthCookie.Value)
		session.ClearCookie(w, Pre2FACookieName)
		http.Redirect(w, r, "/login?error=2fa_error", http.StatusSeeOther)
		return
	}

	decryptedSecretBytes, err := crypto.Decrypt(encryptedSecret, h.cfg.Totp.EncryptionKey)
	if err != nil {
		log.Printf("Failed to decrypt TOTP secret for user %d: %v", userID, err)
		session.Delete(preAuthCookie.Value)
		session.ClearCookie(w, Pre2FACookieName)
		http.Redirect(w, r, "/login?error=2fa_error", http.StatusSeeOther)
		return
	}

	userCode := strings.TrimSpace(r.FormValue("totp_code"))
	step, valid := validateTOTPWithReplay(userCode, string(decryptedSecretBytes), time.Now(), lastUsedStep)
	if valid {
		consumed, consErr := h.store.ConsumeTOTPStep(r.Context(), userID, step)
		if consErr != nil || !consumed {
			valid = false
		}
	}

	if !valid {
		h.rateTracker().RecordFailure(clientIP, fmt.Sprintf("uid:%d", userID), "web_2fa", "invalid_totp")
		log.Printf("Invalid or replayed TOTP code for user %d", userID)
		attempts, incErr := session.IncrementPre2FAAttempts(preAuthCookie.Value)
		if incErr != nil || attempts >= maxPre2FAAttempts {
			session.Delete(preAuthCookie.Value)
			session.ClearCookie(w, Pre2FACookieName)
			http.Redirect(w, r, "/login?error=2fa_invalid", http.StatusSeeOther)
			return
		}
		h.render.Render(w, r, "verify_2fa.html", h.verify2FAViewData(r, userID, "Invalid two-factor authentication code. Please try again."))
		return
	}

	h.rateTracker().RecordSuccess(clientIP, fmt.Sprintf("uid:%d", userID))
	session.Delete(preAuthCookie.Value)
	session.ClearCookie(w, Pre2FACookieName)

	sess, err := h.setSessionFor(w, r, userID, true)
	if err != nil {
		log.Printf("Failed to create session for %d after 2FA success: %v", userID, err)
		http.Error(w, "Internal Server Error", http.StatusInternalServerError)
		return
	}

	http.Redirect(w, r, h.postLoginRedirectURL(w, r, sess), http.StatusSeeOther)
}

func (h *AuthHandler) setSessionFor(w http.ResponseWriter, r *http.Request, userID int, twoFA bool) (session.SessionData, error) {
	amr := []string{"pwd"}
	if twoFA {
		amr = []string{"pwd", "otp"}
	}
	return h.setSessionForWithAMR(w, r, userID, amr)
}

func (h *AuthHandler) setSessionForWithAMR(w http.ResponseWriter, r *http.Request, userID int, authMethods []string) (session.SessionData, error) {
	allowNonAdmin := h.cfg.Auth.EnableRegularUsers || len(h.cfg.Authz.RoleBindings) > 0 || len(h.cfg.Authz.MultiDomainAdmins) > 0
	info, err := h.store.GetSessionUserInfo(r.Context(), userID, allowNonAdmin)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			log.Printf("Login failed for user: %d. Not found.", userID)
			return session.SessionData{}, fmt.Errorf("user not found or inactive: %d", userID)
		}
		return session.SessionData{}, fmt.Errorf("database error during login for %d: %w", userID, err)
	}

	email := fmt.Sprintf("%s@%s", info.LocalPart, info.DomainName)
	if !info.IsSiteAdmin && !info.IsDomainAdmin && !h.cfg.Auth.EnableRegularUsers && !h.cfg.HasCustomAuthzSubject(email) {
		return session.SessionData{}, fmt.Errorf("user login not permitted: %s", email)
	}

	twoFA := false
	for _, m := range authMethods {
		if m == "otp" || m == "hwk" || m == "mfa" || m == "rec" {
			twoFA = true
			break
		}
	}

	requires2FASetup := false
	if !twoFA {
		preview := session.SessionData{
			UserID:        userID,
			DomainID:      info.DomainID,
			Email:         email,
			IsSiteAdmin:   info.IsSiteAdmin,
			IsDomainAdmin: info.IsDomainAdmin,
			IsAdmin:       info.IsSiteAdmin || info.IsDomainAdmin,
		}
		if h.userRequires2FA(r.Context(), preview) {
			requires2FASetup = true
		}
	}

	clientIP := iputil.GetClientIP(r)
	sessionID, err := session.NewWithOptions(session.NewSessionOptions{
		UserID:           userID,
		DomainID:         info.DomainID,
		Email:            email,
		SiteAdmin:        info.IsSiteAdmin,
		DomainAdmin:      info.IsDomainAdmin,
		IPAddress:        clientIP,
		UserAgent:        r.UserAgent(),
		AuthMethods:      authMethods,
		Requires2FASetup: requires2FASetup,
	})
	if err != nil {
		return session.SessionData{}, fmt.Errorf("failed to create session for %s: %w", email, err)
	}
	session.SetCookie(w, sessionID)

	sessionData, _ := session.Get(sessionID)
	h.logger.Log(context.WithValue(r.Context(), session.SessionContextKey, sessionData), "login", "user", userID, struct{}{}, struct {
		RemoteIP string
		TwoFA    bool
		AMR      []string `json:"AMR,omitempty"`
	}{
		RemoteIP: clientIP,
		TwoFA:    twoFA,
		AMR:      authMethods,
	})

	return sessionData, nil
}

// LogoutPost handles user logout.
func (h *AuthHandler) LogoutPost(w http.ResponseWriter, r *http.Request) {
	userSession, ok := session.GetUserFromContext(r.Context())
	if ok {
		h.logger.Log(r.Context(), "logout", "user", userSession.UserID, struct{}{}, struct{}{})
		if h.cfg != nil && h.cfg.OIDC.Enabled && h.store != nil {
			_ = h.store.DeleteOAuthTokensByMailbox(r.Context(), userSession.UserID)
		}
	}

	if cookie, err := r.Cookie(session.CookieName); err == nil {
		if !ok {
			if sess, found := session.Get(cookie.Value); found {
				h.logger.Log(context.WithValue(r.Context(), session.SessionContextKey, sess), "logout", "user", sess.UserID, struct{}{}, struct{}{})
				if h.cfg != nil && h.cfg.OIDC.Enabled && h.store != nil {
					_ = h.store.DeleteOAuthTokensByMailbox(r.Context(), sess.UserID)
				}
			}
		}
		session.Delete(cookie.Value)
	}
	if preCookie, err := r.Cookie(Pre2FACookieName); err == nil {
		session.Delete(preCookie.Value)
	}
	session.ClearCookie(w, session.CookieName)
	session.ClearCookie(w, Pre2FACookieName)
	view.SetFlash(w, "success", "You have been logged out.")

	http.Redirect(w, r, "/login", http.StatusSeeOther)
}
