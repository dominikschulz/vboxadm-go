package handler

import (
	"bytes"
	"context"
	"encoding/base64"
	"fmt"
	"html/template"
	"image/png"
	"log"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/pquerna/otp"
	"github.com/pquerna/otp/totp"
	"github.com/dominikschulz/vboxadm-go/internal/auditlog"
	"github.com/dominikschulz/vboxadm-go/internal/authz"
	"github.com/dominikschulz/vboxadm-go/internal/config"
	"github.com/dominikschulz/vboxadm-go/internal/crypto"
	"github.com/dominikschulz/vboxadm-go/internal/http/middleware"
	"github.com/dominikschulz/vboxadm-go/internal/iputil"
	"github.com/dominikschulz/vboxadm-go/internal/passwordpolicy"
	"github.com/dominikschulz/vboxadm-go/internal/ratelimit"
	"github.com/dominikschulz/vboxadm-go/internal/session"
	"github.com/dominikschulz/vboxadm-go/internal/store"
	"github.com/dominikschulz/vboxadm-go/internal/view"
)

// AuthHandler holds the dependencies for the authentication and 2FA/WebAuthn handlers.
type AuthHandler struct {
	cfg     *config.Config
	store   store.Store
	render  *view.TemplateRenderer
	logger  *auditlog.Logger
	authz   *authz.Engine
	tracker *ratelimit.Tracker
}

// NewAuthHandler creates a new handler with its dependencies.
func NewAuthHandler(cfg *config.Config, st store.Store, render *view.TemplateRenderer, logger *auditlog.Logger) *AuthHandler {
	return &AuthHandler{
		cfg:     cfg,
		store:   st,
		render:  render,
		logger:  logger,
		authz:   authz.NewDefault(cfg),
		tracker: defaultAuthTracker,
	}
}

// WithAuthorizer attaches a shared CEL policy engine to the handler.
func (h *AuthHandler) WithAuthorizer(az *authz.Engine) *AuthHandler {
	if az != nil {
		h.authz = az
	}
	return h
}

// WithRateLimiter attaches a shared dual-axis brute-force tracker (shared with Dovecot auth/auth_policy).
func (h *AuthHandler) WithRateLimiter(tr *ratelimit.Tracker) *AuthHandler {
	if tr != nil {
		h.tracker = tr
	}
	return h
}

func (h *AuthHandler) rateTracker() *ratelimit.Tracker {
	if h.tracker != nil {
		return h.tracker
	}
	return defaultAuthTracker
}

// ActiveSessionView formats an active session row for display on the /security portal.
type ActiveSessionView struct {
	IDHash      string
	IPAddress   string
	ClientLabel string
	UserAgent   string
	CreatedAt   string
	LastSeenAt  string
	AuthMethods string
	IsCurrent   bool
}

// AppPasswordView formats an active Application Password row for display on /security.
type AppPasswordView struct {
	ID           int
	Name         string
	Prefix       string
	Scopes       string
	AllowedCIDRs string
	ExpiresAt    string
	LastUsedAt   string
	LastUsedIP   string
	CreatedAt    string
}

func (h *AuthHandler) attachWebAuthnEnrollData(r *http.Request, userID int, data map[string]any) map[string]any {
	if data == nil {
		data = make(map[string]any)
	}
	userSession, _ := session.GetUserFromContext(r.Context())
	data["StepUpActive"] = userSession.HasRecentStepUp(session.DefaultStepUpWindow)
	data["Requires2FASetup"] = userSession.Requires2FASetup
	if h.cfg != nil {
		data["PasswordPolicyMinLength"] = passwordpolicy.EffectiveMinLength(h.cfg.Auth.PasswordPolicy)
		data["PasswordPolicyMixedClasses"] = h.cfg.Auth.PasswordPolicy.RequireMixedClasses
	} else {
		data["PasswordPolicyMinLength"] = passwordpolicy.DefaultMinLength
	}

	data["WebAuthnEnabled"] = h.cfg != nil && h.cfg.WebAuthn.Enabled
	views, hasWebAuthn := h.loadWebAuthnViews(r.Context(), userID)
	if views != nil {
		data["WebAuthnCredentials"] = views
	}
	data["HasWebAuthn"] = hasWebAuthn
	if userID > 0 {
		if cnt, err := h.store.CountUnusedRecoveryCodes(r.Context(), userID); err == nil {
			data["UnusedRecoveryCodesCount"] = cnt
		}
		data["Mandatory2FA"] = h.userRequires2FA(r.Context(), userSession)
		if apViews := h.loadAppPasswordViews(r.Context(), userID); apViews != nil {
			data["AppPasswords"] = apViews
		}
		if sessionsView := loadActiveSessionViews(userID, userSession.IDHash); sessionsView != nil {
			data["ActiveSessions"] = sessionsView
		}

		uid := userID
		if logs, err := h.store.ListLogs(r.Context(), store.LogListFilter{
			ActorMailboxID: &uid,
			Limit:          15,
			Offset:         0,
		}); err == nil {
			data["RecentActivity"] = logs
		}
	}

	return data
}

func (h *AuthHandler) loadWebAuthnViews(ctx context.Context, userID int) ([]WebAuthnCredentialView, bool) {
	if h.cfg == nil || !h.cfg.WebAuthn.Enabled || userID <= 0 {
		return nil, false
	}
	rows, err := h.store.ListWebAuthnCredentialsByMailbox(ctx, userID, strings.TrimSpace(h.cfg.WebAuthn.RPID))
	if err != nil {
		return nil, false
	}
	views := make([]WebAuthnCredentialView, 0, len(rows))
	for _, row := range rows {
		lastUsed := ""
		if row.LastUsedAt.Valid {
			lastUsed = row.LastUsedAt.Time.Format("2006-01-02 15:04")
		}
		views = append(views, WebAuthnCredentialView{
			ID:             row.ID,
			Name:           row.Name,
			CreatedAt:      row.CreatedAt.Format("2006-01-02 15:04"),
			LastUsedAt:     lastUsed,
			BackupEligible: row.BackupEligible,
			BackupState:    row.BackupState,
		})
	}
	return views, len(views) > 0
}

func (h *AuthHandler) loadAppPasswordViews(ctx context.Context, userID int) []AppPasswordView {
	aps, err := h.store.ListAppPasswordsByMailbox(ctx, userID)
	if err != nil {
		return nil
	}
	apViews := make([]AppPasswordView, 0, len(aps))
	for _, ap := range aps {
		exp := ""
		if ap.ExpiresAt.Valid {
			exp = ap.ExpiresAt.Time.Format("2006-01-02")
		}
		lastUsed := ""
		if ap.LastUsedAt.Valid {
			lastUsed = ap.LastUsedAt.Time.Format("2006-01-02 15:04")
		}
		lastIP := ""
		if ap.LastUsedIP.Valid {
			lastIP = ap.LastUsedIP.String
		}
		apViews = append(apViews, AppPasswordView{
			ID:           ap.ID,
			Name:         ap.Name,
			Prefix:       ap.Prefix,
			Scopes:       ap.Scopes,
			AllowedCIDRs: ap.AllowedCIDRs,
			ExpiresAt:    exp,
			LastUsedAt:   lastUsed,
			LastUsedIP:   lastIP,
			CreatedAt:    ap.CreatedAt.Format("2006-01-02 15:04"),
		})
	}
	return apViews
}

func loadActiveSessionViews(userID int, currentIDHash string) []ActiveSessionView {
	activeList, err := session.ListByUserID(userID)
	if err != nil {
		return nil
	}
	sessionsView := make([]ActiveSessionView, 0, len(activeList))
	for _, s := range activeList {
		sessionsView = append(sessionsView, ActiveSessionView{
			IDHash:      s.IDHash,
			IPAddress:   s.IPAddress,
			ClientLabel: session.ParseUserAgentSummary(s.UserAgent),
			UserAgent:   s.UserAgent,
			CreatedAt:   s.CreatedAt.Format("2006-01-02 15:04"),
			LastSeenAt:  s.LastSeenAt.Format("2006-01-02 15:04"),
			AuthMethods: session.FormatAuthMethods(s.AuthMethods),
			IsCurrent:   currentIDHash != "" && s.IDHash == currentIDHash,
		})
	}
	return sessionsView
}

// Enroll2FA handles GET for viewing/enrolling TOTP + WebAuthn and POST for TOTP actions.
func (h *AuthHandler) Enroll2FA(w http.ResponseWriter, r *http.Request) {
	if !h.cfg.Auth.EnableTOTP {
		if r.Method == http.MethodPost {
			http.Error(w, "2FA enrollment is disabled.", http.StatusForbidden)
			return
		}
		userSession, _ := session.GetUserFromContext(r.Context())
		data := h.attachWebAuthnEnrollData(r, userSession.UserID, map[string]any{
			"Title":        trMsg(r, h.cfg, "security.title"),
			"ActiveNav":    "2fa",
			"TOTPDisabled": true,
		})
		h.render.Render(w, r, "enroll_2fa.html", data)
		return
	}
	if r.Method == http.MethodPost {
		h.handleEnroll2FAPost(w, r)
		return
	}
	h.handleEnroll2FAGet(w, r)
}

func (h *AuthHandler) get2FAStatus(ctx context.Context, userID int) (bool, string) {
	isActive, updatedAt, err := h.store.GetTOTPStatus(ctx, userID)
	if err != nil || !isActive {
		return false, ""
	}
	return true, updatedAt.Format("2006-01-02 15:04:05")
}

func qrCodeFromKey(key *otp.Key) (template.URL, error) {
	img, err := key.Image(256, 256)
	if err != nil {
		return "", err
	}
	var buf bytes.Buffer
	if err := png.Encode(&buf, img); err != nil {
		return "", err
	}
	return template.URL("data:image/png;base64," + base64.StdEncoding.EncodeToString(buf.Bytes())), nil //nolint:gosec // safe data URI generated from local PNG encoding
}

func qrCodeFromSecret(email, secret string) (template.URL, error) {
	rawURL := fmt.Sprintf(
		"otpauth://totp/vboxadm:%s?issuer=vboxadm&secret=%s",
		url.PathEscape(email),
		url.QueryEscape(secret),
	)
	key, err := otp.NewKeyFromURL(rawURL)
	if err != nil {
		return "", err
	}
	return qrCodeFromKey(key)
}

func (h *AuthHandler) startNewEnrollmentSecret(r *http.Request, userSession session.SessionData) (string, template.URL, error) {
	accountName := userSession.Email
	if accountName == "" {
		accountName = fmt.Sprintf("user-%d", userSession.UserID)
	}
	key, err := totp.Generate(totp.GenerateOpts{
		Issuer:      "vboxadm",
		AccountName: accountName,
	})
	if err != nil {
		return "", "", fmt.Errorf("could not generate TOTP key: %w", err)
	}

	qrCode, err := qrCodeFromKey(key)
	if err != nil {
		return "", "", fmt.Errorf("could not generate QR code: %w", err)
	}

	if cookie, err := r.Cookie(session.CookieName); err == nil && cookie.Value != "" {
		session.UpdateWithTOTPSecret(cookie.Value, key.Secret())
	}

	return key.Secret(), qrCode, nil
}

func (h *AuthHandler) handleEnroll2FAGet(w http.ResponseWriter, r *http.Request) {
	userSession, ok := session.GetUserFromContext(r.Context())
	if !ok {
		http.Error(w, "Unauthorized", http.StatusUnauthorized)
		return
	}

	isEnrolled, updatedAt := h.get2FAStatus(r.Context(), userSession.UserID)
	if isEnrolled {
		data := h.attachWebAuthnEnrollData(r, userSession.UserID, map[string]any{
			"Title":      trMsg(r, h.cfg, "security.title"),
			"ActiveNav":  "2fa",
			"IsEnrolled": true,
			"UpdatedAt":  updatedAt,
			"ShowSetup":  false,
		})
		h.render.Render(w, r, "enroll_2fa.html", data)
		return
	}

	var secret string
	var qrCode template.URL
	var err error
	if userSession.TOTPEnrollSecret != "" && time.Now().Before(userSession.TOTPEnrollSecretExpiresAt) {
		secret = userSession.TOTPEnrollSecret
		qrCode, err = qrCodeFromSecret(userSession.Email, secret)
	}
	if secret == "" || err != nil {
		secret, qrCode, err = h.startNewEnrollmentSecret(r, userSession)
		if err != nil {
			log.Printf("Error generating 2FA enrollment secret for user %d: %v", userSession.UserID, err)
			http.Error(w, "Could not generate TOTP key", http.StatusInternalServerError)
			return
		}
	}

	data := h.attachWebAuthnEnrollData(r, userSession.UserID, map[string]any{
		"Title":      trMsg(r, h.cfg, "security.title"),
		"ActiveNav":  "2fa",
		"IsEnrolled": false,
		"ShowSetup":  true,
		"QRCode":     qrCode,
		"Secret":     secret,
	})
	h.render.Render(w, r, "enroll_2fa.html", data)
}

func (h *AuthHandler) handleEnroll2FAPost(w http.ResponseWriter, r *http.Request) {
	userSession, ok := session.GetUserFromContext(r.Context())
	if !ok {
		http.Error(w, "Unauthorized", http.StatusUnauthorized)
		return
	}

	if err := r.ParseForm(); err != nil {
		http.Error(w, "Error parsing form", http.StatusBadRequest)
		return
	}

	action := r.FormValue("action")
	isEnrolled, updatedAt := h.get2FAStatus(r.Context(), userSession.UserID)

	switch action {
	case "regenerate":
		if !userSession.HasRecentStepUp(session.DefaultStepUpWindow) {
			h.render.Render(w, r, "enroll_2fa.html", h.attachWebAuthnEnrollData(r, userSession.UserID, map[string]any{
				"Title":      trMsg(r, h.cfg, "security.title"),
				"ActiveNav":  "2fa",
				"IsEnrolled": isEnrolled,
				"UpdatedAt":  updatedAt,
				"ShowSetup":  false,
				"Error":      trMsg(r, h.cfg, "security.err_step_up_required"),
			}))
			return
		}
		secret, qrCode, err := h.startNewEnrollmentSecret(r, userSession)
		if err != nil {
			log.Printf("Error generating regenerated 2FA secret for user %d: %v", userSession.UserID, err)
			http.Error(w, "Could not generate TOTP key", http.StatusInternalServerError)
			return
		}
		h.render.Render(w, r, "enroll_2fa.html", h.attachWebAuthnEnrollData(r, userSession.UserID, map[string]any{
			"Title":          trMsg(r, h.cfg, "security.title"),
			"ActiveNav":      "2fa",
			"IsEnrolled":     isEnrolled,
			"UpdatedAt":      updatedAt,
			"ShowSetup":      true,
			"IsRegenerating": true,
			"QRCode":         qrCode,
			"Secret":         secret,
		}))
		return

	case "cancel_regenerate":
		if cookie, err := r.Cookie(session.CookieName); err == nil && cookie.Value != "" {
			session.ClearTOTPSecret(cookie.Value)
		}
		http.Redirect(w, r, "/security", http.StatusSeeOther)
		return

	case "disable":
		h.handleDisable2FAPost(w, r, userSession, isEnrolled, updatedAt)
		return

	default:
		h.handleVerifyEnroll2FAPost(w, r, userSession, isEnrolled, updatedAt)
		return
	}
}

func (h *AuthHandler) handleDisable2FAPost(w http.ResponseWriter, r *http.Request, userSession session.SessionData, isEnrolled bool, updatedAt string) {
	if !isEnrolled {
		view.SetFlash(w, "error", "Two-factor authentication is not currently enabled.")
		http.Redirect(w, r, "/security", http.StatusSeeOther)
		return
	}

	// Block disabling TOTP when mandatory 2FA applies and no WebAuthn credential remains.
	if h.userRequires2FA(r.Context(), userSession) {
		hasWebAuthn := false
		if h.cfg != nil && h.cfg.WebAuthn.Enabled {
			if cnt, err := h.store.CountWebAuthnCredentialsByMailbox(r.Context(), userSession.UserID, strings.TrimSpace(h.cfg.WebAuthn.RPID)); err == nil && cnt > 0 {
				hasWebAuthn = true
			}
		}
		if !hasWebAuthn {
			h.render.Render(w, r, "enroll_2fa.html", h.attachWebAuthnEnrollData(r, userSession.UserID, map[string]any{
				"Title":      trMsg(r, h.cfg, "security.title"),
				"ActiveNav":  "2fa",
				"IsEnrolled": true,
				"UpdatedAt":  updatedAt,
				"ShowSetup":  false,
				"Error":      trMsg(r, h.cfg, "security.err_mandatory_2fa_cannot_disable"),
			}))
			return
		}
	}

	verified := userSession.HasRecentStepUp(session.DefaultStepUpWindow)
	if !verified {
		clientIP := iputil.GetClientIP(r)
		if dec := h.rateTracker().Check(clientIP, userSession.Email, "web_2fa_disable"); !dec.Allowed {
			writeRateLimitExceeded(w, dec)
			return
		}

		// When not recently stepped up, require BOTH current password AND a valid non-replayed TOTP code.
		verified = h.verifyDisable2FACredentials(r.Context(), userSession.UserID, r.FormValue("current_password"), strings.TrimSpace(r.FormValue("totp_code")))
		if verified {
			h.rateTracker().RecordSuccess(clientIP, userSession.Email)
			if cookie, err := r.Cookie(session.CookieName); err == nil && cookie.Value != "" {
				_ = session.MarkStepUp(cookie.Value, []string{"pwd", "otp"})
			}
		} else {
			h.rateTracker().RecordFailure(clientIP, userSession.Email, "web_2fa_disable", "invalid_credentials")
		}
	}

	if !verified {
		h.render.Render(w, r, "enroll_2fa.html", h.attachWebAuthnEnrollData(r, userSession.UserID, map[string]any{
			"Title":      trMsg(r, h.cfg, "security.title"),
			"ActiveNav":  "2fa",
			"IsEnrolled": true,
			"UpdatedAt":  updatedAt,
			"ShowSetup":  false,
			"Error":      trMsg(r, h.cfg, "security.err_disable_verify"),
		}))
		return
	}

	oldTotp, _ := h.store.GetTOTPMeta(r.Context(), userSession.UserID)

	if err := h.store.DisableTOTP(r.Context(), userSession.UserID); err != nil {
		log.Printf("Error disabling TOTP for user %d: %v", userSession.UserID, err)
		http.Error(w, "Internal Server Error", http.StatusInternalServerError)
		return
	}

	if newTotp, err := h.store.GetTOTPMeta(r.Context(), userSession.UserID); err == nil {
		h.logger.Log(r.Context(), "disable_totp", "totp", userSession.UserID, oldTotp, newTotp)
	}

	if cookie, err := r.Cookie(session.CookieName); err == nil && cookie.Value != "" {
		session.ClearTOTPSecret(cookie.Value)
	}

	view.SetFlash(w, "success", trMsg(r, h.cfg, "security.flash_disabled"))
	http.Redirect(w, r, "/2fa/enroll", http.StatusSeeOther)
}

func (h *AuthHandler) handleVerifyEnroll2FAPost(w http.ResponseWriter, r *http.Request, userSession session.SessionData, isEnrolled bool, updatedAt string) {
	if userSession.TOTPEnrollSecret == "" || time.Now().After(userSession.TOTPEnrollSecretExpiresAt) {
		secret, qrCode, err := h.startNewEnrollmentSecret(r, userSession)
		if err != nil {
			http.Error(w, "Could not generate TOTP key", http.StatusInternalServerError)
			return
		}
		h.render.Render(w, r, "enroll_2fa.html", h.attachWebAuthnEnrollData(r, userSession.UserID, map[string]any{
			"Title":          trMsg(r, h.cfg, "security.title"),
			"ActiveNav":      "2fa",
			"IsEnrolled":     isEnrolled,
			"UpdatedAt":      updatedAt,
			"ShowSetup":      true,
			"IsRegenerating": isEnrolled,
			"QRCode":         qrCode,
			"Secret":         secret,
			"Error":          "Your enrollment session expired. Please scan the new QR code below and enter the 6-digit verification code.",
		}))
		return
	}

	userCode := strings.TrimSpace(r.FormValue("totp_code"))
	valid := totp.Validate(userCode, userSession.TOTPEnrollSecret)
	if !valid {
		qrCode, err := qrCodeFromSecret(userSession.Email, userSession.TOTPEnrollSecret)
		if err != nil {
			log.Printf("Error rebuilding QR code on failed verification for user %d: %v", userSession.UserID, err)
		}
		h.render.Render(w, r, "enroll_2fa.html", h.attachWebAuthnEnrollData(r, userSession.UserID, map[string]any{
			"Title":          trMsg(r, h.cfg, "security.title"),
			"ActiveNav":      "2fa",
			"IsEnrolled":     isEnrolled,
			"UpdatedAt":      updatedAt,
			"ShowSetup":      true,
			"IsRegenerating": isEnrolled,
			"QRCode":         qrCode,
			"Secret":         userSession.TOTPEnrollSecret,
			"Error":          trMsg(r, h.cfg, "security.err_invalid_code"),
		}))
		return
	}

	encryptedSecret, err := crypto.Encrypt([]byte(userSession.TOTPEnrollSecret), h.cfg.Totp.EncryptionKey)
	if err != nil {
		log.Printf("Error encrypting TOTP secret for user %d: %v", userSession.UserID, err)
		http.Error(w, "Internal Server Error", http.StatusInternalServerError)
		return
	}

	oldTotp, _ := h.store.GetTOTPMeta(r.Context(), userSession.UserID)

	if err := h.store.UpsertTOTPSecret(r.Context(), userSession.UserID, encryptedSecret); err != nil {
		log.Printf("Error saving TOTP secret for user %d: %v", userSession.UserID, err)
		http.Error(w, "Internal Server Error", http.StatusInternalServerError)
		return
	}

	if newTotp, err := h.store.GetTOTPMeta(r.Context(), userSession.UserID); err == nil {
		newTotp.SecretUpdated = true
		h.logger.Log(r.Context(), "update_totp", "totp", userSession.UserID, oldTotp, newTotp)
	}

	if cookie, err := r.Cookie(session.CookieName); err == nil && cookie.Value != "" {
		session.ClearTOTPSecret(cookie.Value)
		if userSession.Requires2FASetup {
			rotated := userSession
			rotated.Requires2FASetup = false
			rotated.TOTPEnrollSecret = ""
			rotated.TOTPEnrollSecretExpiresAt = time.Time{}
			rotated.AuthMethods = session.MergeAuthMethods(userSession.AuthMethods, []string{"otp"})
			if newTok, rotErr := session.Rotate(cookie.Value, rotated); rotErr == nil {
				session.SetCookie(w, newTok)
			} else {
				_ = session.ClearRequires2FASetup(cookie.Value)
			}
		}
	}

	if isEnrolled {
		view.SetFlash(w, "success", trMsg(r, h.cfg, "security.flash_regenerated"))
	} else {
		view.SetFlash(w, "success", trMsg(r, h.cfg, "security.flash_enabled"))
	}
	http.Redirect(w, r, "/security", http.StatusSeeOther)
}

func (h *AuthHandler) verifyDisable2FACredentials(ctx context.Context, userID int, currentPassword, totpCode string) bool {
	if currentPassword == "" || totpCode == "" {
		return false
	}
	storedPassword, err := h.store.GetMailboxPasswordHash(ctx, userID)
	if err != nil || !middleware.IsPasswordValidConstantTime(currentPassword, storedPassword) {
		return false
	}
	encryptedSecret, lastStep, err := h.store.GetActiveTOTPForVerify(ctx, userID)
	if err != nil || encryptedSecret == "" {
		return false
	}
	decryptedBytes, err := crypto.Decrypt(encryptedSecret, h.cfg.Totp.EncryptionKey)
	if err != nil {
		return false
	}
	step, ok := validateTOTPWithReplay(totpCode, string(decryptedBytes), time.Now(), lastStep)
	if !ok {
		return false
	}
	consumed, err := h.store.ConsumeTOTPStep(ctx, userID, step)
	return err == nil && consumed
}
