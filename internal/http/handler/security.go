package handler

import (
	"database/sql"
	"errors"
	"log"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/dominikschulz/vboxadm-go/internal/crypto"
	"github.com/dominikschulz/vboxadm-go/internal/crypto/argon2id"
	"github.com/dominikschulz/vboxadm-go/internal/http/middleware"
	"github.com/dominikschulz/vboxadm-go/internal/iputil"
	"github.com/dominikschulz/vboxadm-go/internal/model"
	"github.com/dominikschulz/vboxadm-go/internal/passwordpolicy"
	"github.com/dominikschulz/vboxadm-go/internal/session"
	"github.com/dominikschulz/vboxadm-go/internal/store"
	"github.com/dominikschulz/vboxadm-go/internal/view"
)

func safeSecurityRedirect(raw string) string {
	raw = strings.TrimSpace(raw)
	if !isSafeReturnTo(raw) {
		return "/security"
	}
	return raw
}

// StepUpPost verifies the user's current password (plus active TOTP if enrolled)
// and records a 5-minute step-up verification window on their active session.
func (h *AuthHandler) StepUpPost(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
		return
	}
	userSession, ok := session.GetUserFromContext(r.Context())
	if !ok {
		http.Error(w, "Unauthorized", http.StatusUnauthorized)
		return
	}
	if err := r.ParseForm(); err != nil {
		http.Error(w, "Error parsing form", http.StatusBadRequest)
		return
	}

	clientIP := iputil.GetClientIP(r)
	if dec := h.rateTracker().Check(clientIP, userSession.Email, "web_stepup"); !dec.Allowed {
		writeRateLimitExceeded(w, dec)
		return
	}

	returnTo := safeSecurityRedirect(r.FormValue("return_to"))
	currentPassword := r.FormValue("current_password")
	totpCode := strings.TrimSpace(r.FormValue("totp_code"))

	storedHash, err := h.store.GetMailboxPasswordHash(r.Context(), userSession.UserID)
	if err != nil || !middleware.IsPasswordValidConstantTime(currentPassword, storedHash) {
		h.rateTracker().RecordFailure(clientIP, userSession.Email, "web_stepup", "invalid_password")
		view.SetFlash(w, "error", trMsg(r, h.cfg, "security.err_step_up_failed"))
		http.Redirect(w, r, returnTo, http.StatusSeeOther)
		return
	}

	amr := []string{"pwd"}
	if h.cfg != nil && h.cfg.Auth.EnableTOTP {
		if encSecret, lastStep, err := h.store.GetActiveTOTPForVerify(r.Context(), userSession.UserID); err == nil && encSecret != "" {
			plain, decErr := crypto.Decrypt(encSecret, h.cfg.Totp.EncryptionKey)
			valid := false
			if decErr == nil && totpCode != "" {
				var step int64
				step, valid = validateTOTPWithReplay(totpCode, string(plain), time.Now(), lastStep)
				if valid {
					consumed, consErr := h.store.ConsumeTOTPStep(r.Context(), userSession.UserID, step)
					if consErr != nil || !consumed {
						valid = false
					}
				}
			}
			if !valid {
				h.rateTracker().RecordFailure(clientIP, userSession.Email, "web_stepup", "invalid_totp")
				view.SetFlash(w, "error", trMsg(r, h.cfg, "security.err_step_up_failed"))
				http.Redirect(w, r, returnTo, http.StatusSeeOther)
				return
			}
			amr = append(amr, "otp")
		}
	}

	h.rateTracker().RecordSuccess(clientIP, userSession.Email)

	if cookie, err := r.Cookie(session.CookieName); err == nil && cookie.Value != "" {
		if err := session.MarkStepUp(cookie.Value, amr); err != nil {
			log.Printf("Failed to persist step-up timestamp for user %d: %v", userSession.UserID, err)
			http.Error(w, "Internal Server Error", http.StatusInternalServerError)
			return
		}
	}

	h.logger.Log(r.Context(), "step_up_auth", "user", userSession.UserID, struct{}{}, map[string]any{
		"amr": amr,
	})
	view.SetFlash(w, "success", trMsg(r, h.cfg, "security.flash_step_up_ok"))
	http.Redirect(w, r, returnTo, http.StatusSeeOther)
}

// RevokeSessionPost revokes a single active session belonging to the current user by its hash.
func (h *AuthHandler) RevokeSessionPost(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
		return
	}
	userSession, ok := session.GetUserFromContext(r.Context())
	if !ok {
		http.Error(w, "Unauthorized", http.StatusUnauthorized)
		return
	}
	hash := strings.TrimSpace(r.PathValue("hash"))
	if len(hash) != 64 {
		http.Error(w, "Invalid session identifier", http.StatusBadRequest)
		return
	}

	if err := session.DeleteByHash(userSession.UserID, hash); err != nil {
		log.Printf("Error revoking session for user %d: %v", userSession.UserID, err)
		http.Error(w, "Internal Server Error", http.StatusInternalServerError)
		return
	}

	h.logger.Log(r.Context(), "revoke_session", "user", userSession.UserID, struct{}{}, map[string]any{
		"revoked_current": hash == userSession.IDHash,
	})

	if userSession.IDHash != "" && hash == userSession.IDHash {
		session.ClearCookie(w, session.CookieName)
		view.SetFlash(w, "success", trMsg(r, h.cfg, "security.flash_session_revoked"))
		http.Redirect(w, r, "/login", http.StatusSeeOther)
		return
	}

	view.SetFlash(w, "success", trMsg(r, h.cfg, "security.flash_session_revoked"))
	http.Redirect(w, r, "/security", http.StatusSeeOther)
}

// RevokeOtherSessionsPost logs out all other active sessions for the current user.
func (h *AuthHandler) RevokeOtherSessionsPost(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
		return
	}
	userSession, ok := session.GetUserFromContext(r.Context())
	if !ok {
		http.Error(w, "Unauthorized", http.StatusUnauthorized)
		return
	}

	if err := session.DeleteByUserIDExcept(userSession.UserID, userSession.IDHash); err != nil {
		log.Printf("Error revoking other sessions for user %d: %v", userSession.UserID, err)
		http.Error(w, "Internal Server Error", http.StatusInternalServerError)
		return
	}

	h.logger.Log(r.Context(), "revoke_other_sessions", "user", userSession.UserID, struct{}{}, struct{}{})
	view.SetFlash(w, "success", trMsg(r, h.cfg, "security.flash_other_sessions_revoked"))
	http.Redirect(w, r, "/security", http.StatusSeeOther)
}

// ChangePasswordPost allows a stepped-up user to change their own password from /security,
// revoking all other active sessions.
func (h *AuthHandler) ChangePasswordPost(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
		return
	}
	userSession, ok := session.GetUserFromContext(r.Context())
	if !ok {
		http.Error(w, "Unauthorized", http.StatusUnauthorized)
		return
	}
	if !userSession.HasRecentStepUp(session.DefaultStepUpWindow) {
		view.SetFlash(w, "error", trMsg(r, h.cfg, "security.err_step_up_required"))
		http.Redirect(w, r, "/security", http.StatusSeeOther)
		return
	}
	if err := r.ParseForm(); err != nil {
		http.Error(w, "Error parsing form", http.StatusBadRequest)
		return
	}

	newPassword := r.FormValue("new_password")
	confirmPassword := r.FormValue("confirm_password")
	if newPassword == "" {
		view.SetFlash(w, "error", trMsg(r, h.cfg, "mailboxes.err_password_required"))
		http.Redirect(w, r, "/security", http.StatusSeeOther)
		return
	}
	if newPassword != confirmPassword {
		view.SetFlash(w, "error", trMsg(r, h.cfg, "mailboxes.err_password_mismatch"))
		http.Redirect(w, r, "/security", http.StatusSeeOther)
		return
	}

	localPart, domainName := "", ""
	if parts := strings.SplitN(userSession.Email, "@", 2); len(parts) == 2 {
		localPart, domainName = parts[0], parts[1]
	}
	if v := passwordpolicy.Validate(h.cfg.Auth.PasswordPolicy, newPassword, localPart, domainName); v != nil {
		view.SetFlash(w, "error", trMsg(r, h.cfg, v.Key, v.Args...))
		http.Redirect(w, r, "/security", http.StatusSeeOther)
		return
	}

	hashedPassword, err := argon2id.Generate(newPassword, 0)
	if err != nil {
		log.Printf("Error hashing password for user %d: %v", userSession.UserID, err)
		http.Error(w, "Internal Server Error", http.StatusInternalServerError)
		return
	}

	if err := h.store.UpdateMailboxPasswordHash(r.Context(), userSession.UserID, hashedPassword); err != nil {
		log.Printf("Error updating password for user %d: %v", userSession.UserID, err)
		http.Error(w, "Internal Server Error", http.StatusInternalServerError)
		return
	}

	_ = session.DeleteByUserIDExcept(userSession.UserID, userSession.IDHash)
	h.logger.Log(r.Context(), "change_password", "mailbox", userSession.UserID, struct{}{}, map[string]any{
		"PasswordUpdated": true,
	})
	view.SetFlash(w, "success", trMsg(r, h.cfg, "security.flash_password_changed"))
	http.Redirect(w, r, "/security", http.StatusSeeOther)
}

// GenerateRecoveryCodesPost generates 10 fresh single-use 2FA recovery codes (replacing any prior codes),
// requiring step-up re-authentication, and renders the plaintext codes once on /security.
func (h *AuthHandler) GenerateRecoveryCodesPost(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
		return
	}
	userSession, ok := session.GetUserFromContext(r.Context())
	if !ok {
		http.Error(w, "Unauthorized", http.StatusUnauthorized)
		return
	}
	if !userSession.HasRecentStepUp(session.DefaultStepUpWindow) {
		view.SetFlash(w, "error", trMsg(r, h.cfg, "security.err_step_up_required"))
		http.Redirect(w, r, "/security", http.StatusSeeOther)
		return
	}

	hasTOTP, hasWebAuthn := h.userHasActive2FA(r.Context(), userSession.UserID)
	if !hasTOTP && !hasWebAuthn {
		view.SetFlash(w, "error", trMsg(r, h.cfg, "security.err_recovery_requires_2fa"))
		http.Redirect(w, r, "/security", http.StatusSeeOther)
		return
	}

	plainCodes, hashes, err := store.GenerateRecoveryCodes(10)
	if err != nil {
		log.Printf("Failed to generate recovery codes for user %d: %v", userSession.UserID, err)
		http.Error(w, "Internal Server Error", http.StatusInternalServerError)
		return
	}

	if err := h.store.ReplaceRecoveryCodes(r.Context(), userSession.UserID, hashes); err != nil {
		log.Printf("Failed to save recovery codes for user %d: %v", userSession.UserID, err)
		http.Error(w, "Internal Server Error", http.StatusInternalServerError)
		return
	}

	h.logger.Log(r.Context(), "generate_recovery_codes", "totp", userSession.UserID, struct{}{}, map[string]any{
		"count": len(plainCodes),
	})

	isEnrolled, updatedAt := h.get2FAStatus(r.Context(), userSession.UserID)
	data := h.attachWebAuthnEnrollData(r, userSession.UserID, map[string]any{
		"Title":            trMsg(r, h.cfg, "security.title"),
		"ActiveNav":        "2fa",
		"IsEnrolled":       isEnrolled,
		"UpdatedAt":        updatedAt,
		"ShowSetup":        false,
		"NewRecoveryCodes": plainCodes,
		"Success":          trMsg(r, h.cfg, "security.flash_recovery_generated"),
	})
	h.render.Render(w, r, "enroll_2fa.html", data)
}

// CreateAppPasswordPost creates a scoped Application Password for the logged-in user,
// requiring step-up re-authentication, and displays the full secret once on /security.
func (h *AuthHandler) CreateAppPasswordPost(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
		return
	}
	userSession, ok := session.GetUserFromContext(r.Context())
	if !ok {
		http.Error(w, "Unauthorized", http.StatusUnauthorized)
		return
	}
	if !userSession.HasRecentStepUp(session.DefaultStepUpWindow) {
		view.SetFlash(w, "error", trMsg(r, h.cfg, "security.err_step_up_required"))
		http.Redirect(w, r, "/security", http.StatusSeeOther)
		return
	}
	if err := r.ParseForm(); err != nil {
		http.Error(w, "Error parsing form", http.StatusBadRequest)
		return
	}

	name := strings.TrimSpace(r.FormValue("name"))
	if name == "" {
		view.SetFlash(w, "error", trMsg(r, h.cfg, "app_passwords.err_name_required"))
		http.Redirect(w, r, "/security", http.StatusSeeOther)
		return
	}
	if len(name) > 120 {
		name = name[:120]
	}

	scopesCSV, err := store.ValidateAppPasswordScopes(r.Form["scopes"])
	if err != nil {
		view.SetFlash(w, "error", trMsg(r, h.cfg, "app_passwords.err_scopes_required"))
		http.Redirect(w, r, "/security", http.StatusSeeOther)
		return
	}

	allowedCIDRs, err := store.ValidateAllowedCIDRs(r.FormValue("allowed_cidrs"))
	if err != nil {
		view.SetFlash(w, "error", trMsg(r, h.cfg, "app_passwords.err_invalid_cidrs"))
		http.Redirect(w, r, "/security", http.StatusSeeOther)
		return
	}

	var expiresAt sql.NullTime
	if rawExp := strings.TrimSpace(r.FormValue("expires_at")); rawExp != "" {
		t, err := time.Parse("2006-01-02", rawExp)
		if err != nil || !t.Add(24*time.Hour).After(time.Now().UTC()) {
			view.SetFlash(w, "error", trMsg(r, h.cfg, "app_passwords.err_invalid_expiry"))
			http.Redirect(w, r, "/security", http.StatusSeeOther)
			return
		}
		expiresAt = sql.NullTime{Time: t.Add(23*time.Hour + 59*time.Minute + 59*time.Second), Valid: true}
	}

	prefix, fullToken, argonHash, err := store.GenerateAppPasswordToken()
	if err != nil {
		log.Printf("Failed to generate app password for user %d: %v", userSession.UserID, err)
		http.Error(w, "Internal Server Error", http.StatusInternalServerError)
		return
	}

	ap := model.AppPassword{
		MailboxID:    userSession.UserID,
		Name:         name,
		Prefix:       prefix,
		PasswordHash: argonHash,
		Scopes:       scopesCSV,
		AllowedCIDRs: allowedCIDRs,
		ExpiresAt:    expiresAt,
	}
	newID, err := h.store.CreateAppPassword(r.Context(), ap)
	if err != nil {
		log.Printf("Failed to store app password for user %d: %v", userSession.UserID, err)
		http.Error(w, "Internal Server Error", http.StatusInternalServerError)
		return
	}

	// Never log PasswordHash or fullToken in audit logs (PasswordHash has json:"-").
	ap.ID = newID
	h.logger.Log(r.Context(), "create_app_password", "app_password", newID, nil, ap)

	isEnrolled, updatedAt := h.get2FAStatus(r.Context(), userSession.UserID)
	data := h.attachWebAuthnEnrollData(r, userSession.UserID, map[string]any{
		"Title":               trMsg(r, h.cfg, "security.title"),
		"ActiveNav":           "2fa",
		"IsEnrolled":          isEnrolled,
		"UpdatedAt":           updatedAt,
		"ShowSetup":           false,
		"NewAppPasswordToken": fullToken,
		"NewAppPasswordName":  name,
		"Success":             trMsg(r, h.cfg, "app_passwords.flash_created", name),
	})
	h.render.Render(w, r, "enroll_2fa.html", data)
}

// RevokeAppPasswordPost revokes a single Application Password belonging to the logged-in user.
func (h *AuthHandler) RevokeAppPasswordPost(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
		return
	}
	userSession, ok := session.GetUserFromContext(r.Context())
	if !ok {
		http.Error(w, "Unauthorized", http.StatusUnauthorized)
		return
	}
	if !userSession.HasRecentStepUp(session.DefaultStepUpWindow) {
		view.SetFlash(w, "error", trMsg(r, h.cfg, "security.err_step_up_required"))
		http.Redirect(w, r, "/security", http.StatusSeeOther)
		return
	}

	id, err := strconv.Atoi(r.PathValue("id"))
	if err != nil || id <= 0 {
		http.Error(w, "Invalid app password ID", http.StatusBadRequest)
		return
	}

	if err := h.store.RevokeAppPassword(r.Context(), id, userSession.UserID); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			http.NotFound(w, r)
			return
		}
		log.Printf("Failed to revoke app password %d for user %d: %v", id, userSession.UserID, err)
		http.Error(w, "Internal Server Error", http.StatusInternalServerError)
		return
	}

	h.logger.Log(r.Context(), "revoke_app_password", "app_password", id, struct{}{}, map[string]any{"revoked": true})
	view.SetFlash(w, "success", trMsg(r, h.cfg, "app_passwords.flash_revoked"))
	http.Redirect(w, r, "/security", http.StatusSeeOther)
}
