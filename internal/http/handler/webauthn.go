package handler

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"
	"github.com/dominikschulz/vboxadm-go/internal/config"
	"github.com/dominikschulz/vboxadm-go/internal/i18n"
	"github.com/dominikschulz/vboxadm-go/internal/iputil"
	"github.com/dominikschulz/vboxadm-go/internal/model"
	"github.com/dominikschulz/vboxadm-go/internal/session"
	"github.com/dominikschulz/vboxadm-go/internal/view"
)

const (
	// WebAuthnCeremonyCookieName holds the short-lived server-side ceremony lookup token.
	WebAuthnCeremonyCookieName = "vboxadm_webauthn_ceremony"
	webAuthnCeremonyTTL        = 5 * time.Minute
)

type ceremonyEntry struct {
	kind      string // "register", "2fa", "passkey", "step_up"
	userID    int
	keyName   string
	data      webauthn.SessionData
	expiresAt time.Time
}

func (h *AuthHandler) saveCeremony(ctx context.Context, kind string, userID int, keyName string, data webauthn.SessionData) (string, error) {
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return "", err
	}
	token := hex.EncodeToString(raw)
	payload, err := json.Marshal(data)
	if err != nil {
		return "", err
	}
	expiresAt := time.Now().UTC().Add(webAuthnCeremonyTTL)
	err = h.store.SaveWebAuthnCeremony(ctx, model.WebAuthnCeremony{
		TokenHash:   session.HashToken(token),
		Kind:        kind,
		UserID:      userID,
		KeyName:     keyName,
		SessionJSON: string(payload),
		ExpiresAt:   expiresAt,
	})
	if err != nil {
		return "", err
	}
	return token, nil
}

func (h *AuthHandler) consumeCeremony(ctx context.Context, token, expectedKind string, expectedUserID int) (ceremonyEntry, bool) {
	if token == "" {
		return ceremonyEntry{}, false
	}
	row, ok, err := h.store.ConsumeWebAuthnCeremony(ctx, session.HashToken(token), expectedKind, expectedUserID)
	if err != nil || !ok {
		return ceremonyEntry{}, false
	}
	var sessData webauthn.SessionData
	if err := json.Unmarshal([]byte(row.SessionJSON), &sessData); err != nil {
		return ceremonyEntry{}, false
	}
	return ceremonyEntry{
		kind:      row.Kind,
		userID:    row.UserID,
		keyName:   row.KeyName,
		data:      sessData,
		expiresAt: row.ExpiresAt,
	}, true
}

// WebAuthnCredentialView formats a stored credential for display on the Security page.
type WebAuthnCredentialView struct {
	ID             int
	Name           string
	CreatedAt      string
	LastUsedAt     string
	BackupEligible bool
	BackupState    bool
}

type webAuthnUser struct {
	mailboxID   int
	userHandle  []byte
	email       string
	displayName string
	creds       []webauthn.Credential
	dbCredIDs   map[string]int // hex(credentialID) -> webauthn_credentials.id
}

func (u *webAuthnUser) WebAuthnID() []byte                         { return u.userHandle }
func (u *webAuthnUser) WebAuthnName() string                       { return u.email }
func (u *webAuthnUser) WebAuthnDisplayName() string                { return u.displayName }
func (u *webAuthnUser) WebAuthnCredentials() []webauthn.Credential { return u.creds }

func computeWebAuthnUserHandle(cfg *config.Config, mailboxID int) []byte {
	secret := []byte("vboxadm-default-webauthn-handle-key")
	rpID := ""
	if cfg != nil {
		rpID = strings.ToLower(strings.TrimSpace(cfg.WebAuthn.RPID))
		if decoded, err := hex.DecodeString(cfg.Totp.EncryptionKey); err == nil && len(decoded) >= 16 {
			secret = decoded
		}
	}
	mac := hmac.New(sha256.New, secret)
	_, _ = fmt.Fprintf(mac, "vboxadm-webauthn-user:%s:%d", rpID, mailboxID)
	return mac.Sum(nil)
}

func modelToWebAuthnCredentials(rows []model.WebAuthnCredential) ([]webauthn.Credential, map[string]int) {
	out := make([]webauthn.Credential, 0, len(rows))
	idMap := make(map[string]int, len(rows))
	for _, row := range rows {
		var transports []protocol.AuthenticatorTransport
		if row.Transports != "" {
			for t := range strings.SplitSeq(row.Transports, ",") {
				if trimmed := strings.TrimSpace(t); trimmed != "" {
					transports = append(transports, protocol.AuthenticatorTransport(trimmed))
				}
			}
		}
		flags := webauthn.NewCredentialFlags(protocol.AuthenticatorFlags(row.FlagsRaw))
		out = append(out, webauthn.Credential{
			ID:                row.CredentialID,
			PublicKey:         row.PublicKey,
			AttestationType:   row.AttestationType,
			AttestationFormat: row.AttestationFormat,
			Transport:         transports,
			Flags:             flags,
			Authenticator: webauthn.Authenticator{
				AAGUID:       row.AAGUID,
				SignCount:    row.SignCount,
				CloneWarning: row.CloneWarning,
				Attachment:   protocol.AuthenticatorAttachment(row.Attachment),
			},
		})
		idMap[hex.EncodeToString(row.CredentialID)] = row.ID
	}
	return out, idMap
}

func webAuthnCredentialToModel(mailboxID int, rpID, name string, cred *webauthn.Credential) model.WebAuthnCredential {
	transports := make([]string, 0, len(cred.Transport))
	for _, t := range cred.Transport {
		if s := strings.TrimSpace(string(t)); s != "" {
			transports = append(transports, s)
		}
	}
	aaguid := cred.Authenticator.AAGUID
	if len(aaguid) == 0 {
		aaguid = make([]byte, 16)
	}
	return model.WebAuthnCredential{
		MailboxID:         mailboxID,
		RPID:              rpID,
		CredentialID:      cred.ID,
		PublicKey:         cred.PublicKey,
		AttestationType:   cred.AttestationType,
		AttestationFormat: cred.AttestationFormat,
		AAGUID:            aaguid,
		SignCount:         cred.Authenticator.SignCount,
		CloneWarning:      cred.Authenticator.CloneWarning,
		Attachment:        string(cred.Authenticator.Attachment),
		Transports:        strings.Join(transports, ","),
		FlagsRaw:          uint8(cred.Flags.ProtocolValue()),
		BackupEligible:    cred.Flags.BackupEligible,
		BackupState:       cred.Flags.BackupState,
		Name:              name,
	}
}

func newWebAuthnRP(cfg *config.Config) (*webauthn.WebAuthn, error) {
	if cfg == nil || !cfg.WebAuthn.Enabled {
		return nil, errors.New("webauthn is disabled")
	}
	displayName := strings.TrimSpace(cfg.WebAuthn.RPDisplayName)
	if displayName == "" {
		displayName = "vboxadm"
	}
	rpID := strings.TrimSpace(cfg.WebAuthn.RPID)
	return webauthn.New(&webauthn.Config{
		RPDisplayName:                     displayName,
		RPID:                              rpID,
		RPOrigins:                         cfg.WebAuthn.RPOrigins,
		AttestationPreference:             protocol.PreferNoAttestation,
		ExtensionsUnsolicitedOutputPolicy: protocol.UnsolicitedOutputPolicyIgnore,
		AuthenticatorSelection: protocol.AuthenticatorSelection{
			ResidentKey:      protocol.ResidentKeyRequirementPreferred,
			UserVerification: protocol.VerificationPreferred,
		},
	})
}

func writeJSONResponse(w http.ResponseWriter, status int, payload any) {
	var buf bytes.Buffer
	if err := json.NewEncoder(&buf).Encode(payload); err != nil {
		http.Error(w, "Internal Server Error", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_, _ = w.Write(buf.Bytes())
}

func writeJSONError(w http.ResponseWriter, status int, message string) {
	writeJSONResponse(w, status, map[string]any{
		"ok":    false,
		"error": message,
	})
}

func (h *AuthHandler) setCeremonyCookie(w http.ResponseWriter, token string) {
	http.SetCookie(w, &http.Cookie{
		Name:     WebAuthnCeremonyCookieName,
		Value:    token,
		Path:     "/",
		MaxAge:   int(webAuthnCeremonyTTL.Seconds()),
		HttpOnly: true,
		Secure:   h.cfg.CookieSecure(),
		SameSite: http.SameSiteLaxMode,
	})
}

func (h *AuthHandler) clearCeremonyCookie(w http.ResponseWriter) {
	http.SetCookie(w, &http.Cookie{
		Name:     WebAuthnCeremonyCookieName,
		Value:    "",
		Path:     "/",
		MaxAge:   -1,
		HttpOnly: true,
		Secure:   h.cfg.CookieSecure(),
		SameSite: http.SameSiteLaxMode,
	})
}

func (h *AuthHandler) loadWebAuthnUser(r *http.Request, mailboxID int, email string) (*webAuthnUser, error) {
	rpID := strings.TrimSpace(h.cfg.WebAuthn.RPID)
	rows, err := h.store.ListWebAuthnCredentialsByMailbox(r.Context(), mailboxID, rpID)
	if err != nil {
		return nil, err
	}
	creds, idMap := modelToWebAuthnCredentials(rows)
	display := email
	if display == "" {
		display = fmt.Sprintf("user-%d", mailboxID)
	}
	return &webAuthnUser{
		mailboxID:   mailboxID,
		userHandle:  computeWebAuthnUserHandle(h.cfg, mailboxID),
		email:       display,
		displayName: display,
		creds:       creds,
		dbCredIDs:   idMap,
	}, nil
}

// BeginWebAuthnRegistration starts a WebAuthn credential creation ceremony for the logged-in user.
func (h *AuthHandler) BeginWebAuthnRegistration(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
		return
	}
	if !h.cfg.WebAuthn.Enabled {
		writeJSONError(w, http.StatusNotFound, "WebAuthn is disabled.")
		return
	}
	userSession, ok := session.GetUserFromContext(r.Context())
	if !ok {
		writeJSONError(w, http.StatusUnauthorized, "Unauthorized")
		return
	}
	if !userSession.Requires2FASetup && !userSession.HasRecentStepUp(session.DefaultStepUpWindow) {
		writeJSONError(w, http.StatusForbidden, trMsg(r, h.cfg, "security.err_step_up_required"))
		return
	}

	wa, err := newWebAuthnRP(h.cfg)
	if err != nil {
		log.Printf("WebAuthn RP init error: %v", err)
		writeJSONError(w, http.StatusInternalServerError, "WebAuthn configuration error.")
		return
	}

	keyName := strings.TrimSpace(r.URL.Query().Get("name"))
	if len(keyName) > 120 {
		keyName = keyName[:120]
	}

	waUser, err := h.loadWebAuthnUser(r, userSession.UserID, userSession.Email)
	if err != nil {
		log.Printf("Error loading WebAuthn credentials for user %d: %v", userSession.UserID, err)
		writeJSONError(w, http.StatusInternalServerError, "Failed to load credentials.")
		return
	}

	exclusions := make([]protocol.CredentialDescriptor, 0, len(waUser.creds))
	for _, c := range waUser.creds {
		exclusions = append(exclusions, c.Descriptor())
	}

	creation, sessData, err := wa.BeginRegistration(
		waUser,
		webauthn.WithExclusions(exclusions),
	)
	if err != nil {
		log.Printf("Error starting WebAuthn registration for user %d: %v", userSession.UserID, err)
		writeJSONError(w, http.StatusInternalServerError, "Failed to start WebAuthn registration.")
		return
	}

	token, err := h.saveCeremony(r.Context(), "register", userSession.UserID, keyName, *sessData)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "Failed to create ceremony token.")
		return
	}
	h.setCeremonyCookie(w, token)
	writeJSONResponse(w, http.StatusOK, creation)
}

// FinishWebAuthnRegistration verifies the attestation response and persists the credential.
func (h *AuthHandler) FinishWebAuthnRegistration(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
		return
	}
	if !h.cfg.WebAuthn.Enabled {
		writeJSONError(w, http.StatusNotFound, "WebAuthn is disabled.")
		return
	}
	userSession, ok := session.GetUserFromContext(r.Context())
	if !ok {
		writeJSONError(w, http.StatusUnauthorized, "Unauthorized")
		return
	}
	if !userSession.Requires2FASetup && !userSession.HasRecentStepUp(session.DefaultStepUpWindow) {
		writeJSONError(w, http.StatusForbidden, trMsg(r, h.cfg, "security.err_step_up_required"))
		return
	}

	cCookie, err := r.Cookie(WebAuthnCeremonyCookieName)
	h.clearCeremonyCookie(w)
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, i18n.TR(r, h.cfg.DefaultLocale(), "auth.session_expired"))
		return
	}
	ceremony, ok := h.consumeCeremony(r.Context(), cCookie.Value, "register", userSession.UserID)
	if !ok {
		writeJSONError(w, http.StatusBadRequest, i18n.TR(r, h.cfg.DefaultLocale(), "auth.session_expired"))
		return
	}

	wa, err := newWebAuthnRP(h.cfg)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "WebAuthn configuration error.")
		return
	}

	waUser, err := h.loadWebAuthnUser(r, userSession.UserID, userSession.Email)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "Failed to load credentials.")
		return
	}

	cred, err := wa.FinishRegistration(waUser, ceremony.data, r)
	if err != nil {
		log.Printf("WebAuthn FinishRegistration failed for user %d: %v", userSession.UserID, err)
		writeJSONError(w, http.StatusBadRequest, i18n.TR(r, h.cfg.DefaultLocale(), "webauthn.js_failed"))
		return
	}

	label := strings.TrimSpace(ceremony.keyName)
	if qLabel := strings.TrimSpace(r.URL.Query().Get("name")); qLabel != "" {
		label = qLabel
	}
	if label == "" {
		label = fmt.Sprintf("Passkey (%s)", time.Now().UTC().Format("2006-01-02"))
	}
	if len(label) > 120 {
		label = label[:120]
	}

	rpID := strings.TrimSpace(h.cfg.WebAuthn.RPID)
	dbCred := webAuthnCredentialToModel(userSession.UserID, rpID, label, cred)
	newID, err := h.store.CreateWebAuthnCredential(r.Context(), dbCred)
	if err != nil {
		log.Printf("Error saving WebAuthn credential for user %d: %v", userSession.UserID, err)
		writeJSONError(w, http.StatusInternalServerError, "Failed to store credential.")
		return
	}

	if saved, err := h.store.GetWebAuthnCredentialByID(r.Context(), newID, userSession.UserID); err == nil {
		h.logger.Log(r.Context(), "register_webauthn", "webauthn", newID, nil, saved)
	}

	if userSession.Requires2FASetup {
		if cookie, err := r.Cookie(session.CookieName); err == nil && cookie.Value != "" {
			rotated := userSession
			rotated.Requires2FASetup = false
			rotated.AuthMethods = session.MergeAuthMethods(userSession.AuthMethods, []string{"hwk"})
			if newTok, rotErr := session.Rotate(cookie.Value, rotated); rotErr == nil {
				session.SetCookie(w, newTok)
			} else {
				_ = session.ClearRequires2FASetup(cookie.Value)
			}
		}
	}

	view.SetFlash(w, "success", i18n.TR(r, h.cfg.DefaultLocale(), "webauthn.flash_registered"))
	writeJSONResponse(w, http.StatusOK, map[string]any{
		"ok":       true,
		"redirect": "/security",
	})
}

// DeleteWebAuthnCredential removes one of the current user's WebAuthn credentials.
func (h *AuthHandler) DeleteWebAuthnCredential(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
		return
	}
	if !h.cfg.WebAuthn.Enabled {
		http.NotFound(w, r)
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
		http.Error(w, "Invalid credential ID", http.StatusBadRequest)
		return
	}

	oldCred, err := h.store.GetWebAuthnCredentialByID(r.Context(), id, userSession.UserID)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			http.NotFound(w, r)
			return
		}
		http.Error(w, "Internal Server Error", http.StatusInternalServerError)
		return
	}

	// Block deleting the last WebAuthn credential when mandatory 2FA applies and no TOTP is active.
	if h.userRequires2FA(r.Context(), userSession) {
		hasTOTP := false
		if h.cfg != nil && h.cfg.Auth.EnableTOTP {
			if sec, err := h.store.GetActiveTOTPSecret(r.Context(), userSession.UserID); err == nil && sec != "" {
				hasTOTP = true
			}
		}
		if !hasTOTP {
			cnt, cntErr := h.store.CountWebAuthnCredentialsByMailbox(r.Context(), userSession.UserID, strings.TrimSpace(h.cfg.WebAuthn.RPID))
			if cntErr != nil || cnt <= 1 {
				view.SetFlash(w, "error", trMsg(r, h.cfg, "security.err_mandatory_2fa_cannot_remove_last_key"))
				http.Redirect(w, r, "/security", http.StatusSeeOther)
				return
			}
		}
	}

	if err := h.store.DeleteWebAuthnCredential(r.Context(), id, userSession.UserID); err != nil {
		http.Error(w, "Internal Server Error", http.StatusInternalServerError)
		return
	}

	h.logger.Log(r.Context(), "delete_webauthn", "webauthn", id, oldCred, nil)
	view.SetFlash(w, "success", i18n.TR(r, h.cfg.DefaultLocale(), "webauthn.flash_deleted"))
	http.Redirect(w, r, "/security", http.StatusSeeOther)
}

// BeginWebAuthn2FALogin initiates a second-factor WebAuthn assertion for a user with a valid pre-2FA cookie.
func (h *AuthHandler) BeginWebAuthn2FALogin(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
		return
	}
	if !h.cfg.WebAuthn.Enabled {
		writeJSONError(w, http.StatusNotFound, "WebAuthn is disabled.")
		return
	}
	if dec := h.rateTracker().Check(iputil.GetClientIP(r), "", "webauthn"); !dec.Allowed {
		writeJSONError(w, http.StatusTooManyRequests, "Too many requests")
		return
	}

	preCookie, err := r.Cookie(Pre2FACookieName)
	if err != nil {
		writeJSONError(w, http.StatusUnauthorized, i18n.TR(r, h.cfg.DefaultLocale(), "auth.session_expired"))
		return
	}
	preSess, ok := session.GetPre2FA(preCookie.Value)
	if !ok {
		session.ClearCookie(w, Pre2FACookieName)
		writeJSONError(w, http.StatusUnauthorized, i18n.TR(r, h.cfg.DefaultLocale(), "auth.session_expired"))
		return
	}

	wa, err := newWebAuthnRP(h.cfg)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "WebAuthn configuration error.")
		return
	}

	waUser, err := h.loadWebAuthnUser(r, preSess.UserID, "")
	if err != nil || len(waUser.creds) == 0 {
		writeJSONError(w, http.StatusBadRequest, "No WebAuthn credentials registered.")
		return
	}

	assertion, sessData, err := wa.BeginLogin(
		waUser,
		webauthn.WithUserVerification(protocol.VerificationPreferred),
	)
	if err != nil {
		log.Printf("BeginWebAuthn2FALogin failed for user %d: %v", preSess.UserID, err)
		writeJSONError(w, http.StatusInternalServerError, "Failed to initiate WebAuthn challenge.")
		return
	}

	token, err := h.saveCeremony(r.Context(), "2fa", preSess.UserID, "", *sessData)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "Failed to create ceremony token.")
		return
	}
	h.setCeremonyCookie(w, token)
	writeJSONResponse(w, http.StatusOK, assertion)
}

// FinishWebAuthn2FALogin verifies the second-factor WebAuthn assertion and issues an authenticated session.
func (h *AuthHandler) FinishWebAuthn2FALogin(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
		return
	}
	if !h.cfg.WebAuthn.Enabled {
		writeJSONError(w, http.StatusNotFound, "WebAuthn is disabled.")
		return
	}
	if dec := h.rateTracker().Check(iputil.GetClientIP(r), "", "webauthn"); !dec.Allowed {
		writeJSONError(w, http.StatusTooManyRequests, "Too many requests")
		return
	}

	preCookie, err := r.Cookie(Pre2FACookieName)
	if err != nil {
		writeJSONError(w, http.StatusUnauthorized, i18n.TR(r, h.cfg.DefaultLocale(), "auth.session_expired"))
		return
	}
	preSess, ok := session.GetPre2FA(preCookie.Value)
	if !ok {
		session.ClearCookie(w, Pre2FACookieName)
		writeJSONError(w, http.StatusUnauthorized, i18n.TR(r, h.cfg.DefaultLocale(), "auth.session_expired"))
		return
	}

	cCookie, err := r.Cookie(WebAuthnCeremonyCookieName)
	h.clearCeremonyCookie(w)
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, i18n.TR(r, h.cfg.DefaultLocale(), "auth.session_expired"))
		return
	}
	ceremony, ok := h.consumeCeremony(r.Context(), cCookie.Value, "2fa", preSess.UserID)
	if !ok {
		writeJSONError(w, http.StatusBadRequest, i18n.TR(r, h.cfg.DefaultLocale(), "auth.session_expired"))
		return
	}

	wa, err := newWebAuthnRP(h.cfg)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "WebAuthn configuration error.")
		return
	}

	waUser, err := h.loadWebAuthnUser(r, preSess.UserID, "")
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "Failed to load credentials.")
		return
	}

	cred, err := wa.FinishLogin(waUser, ceremony.data, r)
	if err != nil {
		log.Printf("FinishWebAuthn2FALogin failed for user %d: %v", preSess.UserID, err)
		attempts, incErr := session.IncrementPre2FAAttempts(preCookie.Value)
		if incErr != nil || attempts >= maxPre2FAAttempts {
			session.Delete(preCookie.Value)
			session.ClearCookie(w, Pre2FACookieName)
		}
		writeJSONError(w, http.StatusUnauthorized, i18n.TR(r, h.cfg.DefaultLocale(), "webauthn.js_failed"))
		return
	}

	if cred.Authenticator.CloneWarning {
		log.Printf("SECURITY WARNING: cloned WebAuthn authenticator detected for user %d", preSess.UserID)
		writeJSONError(w, http.StatusForbidden, i18n.TR(r, h.cfg.DefaultLocale(), "webauthn.js_failed"))
		return
	}

	if dbID, found := waUser.dbCredIDs[hex.EncodeToString(cred.ID)]; found {
		_ = h.store.UpdateWebAuthnCredentialSignCount(
			r.Context(),
			dbID,
			cred.Authenticator.SignCount,
			cred.Authenticator.CloneWarning,
			cred.Flags.BackupState,
			uint8(cred.Flags.ProtocolValue()),
		)
	}

	session.Delete(preCookie.Value)
	session.ClearCookie(w, Pre2FACookieName)

	sess, err := h.setSessionForWithAMR(w, r, preSess.UserID, []string{"pwd", "hwk"})
	if err != nil {
		log.Printf("Failed to create session after WebAuthn 2FA for %d: %v", preSess.UserID, err)
		writeJSONError(w, http.StatusInternalServerError, "Failed to establish session.")
		return
	}

	writeJSONResponse(w, http.StatusOK, map[string]any{
		"ok":       true,
		"redirect": h.postLoginRedirectURL(w, r, sess),
	})
}

// BeginPasskeyLogin starts a passwordless discoverable WebAuthn login ceremony.
func (h *AuthHandler) BeginPasskeyLogin(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
		return
	}
	if !h.cfg.WebAuthn.Enabled || !h.cfg.WebAuthn.EnablePasswordless {
		writeJSONError(w, http.StatusNotFound, "Passwordless passkey login is disabled.")
		return
	}
	if dec := h.rateTracker().Check(iputil.GetClientIP(r), "", "webauthn"); !dec.Allowed {
		writeJSONError(w, http.StatusTooManyRequests, "Too many requests")
		return
	}

	wa, err := newWebAuthnRP(h.cfg)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "WebAuthn configuration error.")
		return
	}

	assertion, sessData, err := wa.BeginDiscoverableLogin(
		webauthn.WithUserVerification(protocol.VerificationRequired),
	)
	if err != nil {
		log.Printf("BeginPasskeyLogin failed: %v", err)
		writeJSONError(w, http.StatusInternalServerError, "Failed to start passkey login.")
		return
	}

	token, err := h.saveCeremony(r.Context(), "passkey", 0, "", *sessData)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "Failed to create ceremony token.")
		return
	}
	h.setCeremonyCookie(w, token)
	writeJSONResponse(w, http.StatusOK, assertion)
}

// FinishPasskeyLogin completes a passwordless discoverable WebAuthn login ceremony.
func (h *AuthHandler) FinishPasskeyLogin(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
		return
	}
	if !h.cfg.WebAuthn.Enabled || !h.cfg.WebAuthn.EnablePasswordless {
		writeJSONError(w, http.StatusNotFound, "Passwordless passkey login is disabled.")
		return
	}
	if dec := h.rateTracker().Check(iputil.GetClientIP(r), "", "webauthn"); !dec.Allowed {
		writeJSONError(w, http.StatusTooManyRequests, "Too many requests")
		return
	}

	cCookie, err := r.Cookie(WebAuthnCeremonyCookieName)
	h.clearCeremonyCookie(w)
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, i18n.TR(r, h.cfg.DefaultLocale(), "auth.session_expired"))
		return
	}
	ceremony, ok := h.consumeCeremony(r.Context(), cCookie.Value, "passkey", 0)
	if !ok {
		writeJSONError(w, http.StatusBadRequest, i18n.TR(r, h.cfg.DefaultLocale(), "auth.session_expired"))
		return
	}

	wa, err := newWebAuthnRP(h.cfg)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "WebAuthn configuration error.")
		return
	}

	rpID := strings.TrimSpace(h.cfg.WebAuthn.RPID)
	var resolvedUser *webAuthnUser

	//nolint:contextcheck // go-webauthn DiscoverableUserHandler signature does not accept context.Context
	discoverHandler := func(rawID, userHandle []byte) (webauthn.User, error) {
		credRow, err := h.store.GetWebAuthnCredentialByRawID(r.Context(), rpID, rawID)
		if err != nil {
			return nil, errors.New("unknown credential")
		}
		expectedHandle := computeWebAuthnUserHandle(h.cfg, credRow.MailboxID)
		if !hmac.Equal(userHandle, expectedHandle) {
			return nil, errors.New("user handle mismatch")
		}
		info, err := h.store.GetSessionUserInfo(r.Context(), credRow.MailboxID, true)
		if err != nil {
			return nil, errors.New("inactive or missing mailbox")
		}
		email := fmt.Sprintf("%s@%s", info.LocalPart, info.DomainName)
		if !info.IsSiteAdmin && !info.IsDomainAdmin && !h.cfg.Auth.EnableRegularUsers && !h.cfg.HasCustomAuthzSubject(email) {
			return nil, errors.New("user login not permitted")
		}
		u, err := h.loadWebAuthnUser(r, credRow.MailboxID, email)
		if err != nil {
			return nil, err
		}
		resolvedUser = u
		return u, nil
	}

	_, cred, err := wa.FinishPasskeyLogin(discoverHandler, ceremony.data, r)
	if err != nil || resolvedUser == nil {
		log.Printf("FinishPasskeyLogin failed: %v", err)
		writeJSONError(w, http.StatusUnauthorized, i18n.TR(r, h.cfg.DefaultLocale(), "webauthn.js_failed"))
		return
	}

	if cred.Authenticator.CloneWarning {
		log.Printf("SECURITY WARNING: cloned passkey detected for user %d", resolvedUser.mailboxID)
		writeJSONError(w, http.StatusForbidden, i18n.TR(r, h.cfg.DefaultLocale(), "webauthn.js_failed"))
		return
	}

	if dbID, found := resolvedUser.dbCredIDs[hex.EncodeToString(cred.ID)]; found {
		_ = h.store.UpdateWebAuthnCredentialSignCount(
			r.Context(),
			dbID,
			cred.Authenticator.SignCount,
			cred.Authenticator.CloneWarning,
			cred.Flags.BackupState,
			uint8(cred.Flags.ProtocolValue()),
		)
	}

	sess, err := h.setSessionForWithAMR(w, r, resolvedUser.mailboxID, []string{"hwk", "user"})
	if err != nil {
		log.Printf("Failed to create session after passkey login for %d: %v", resolvedUser.mailboxID, err)
		writeJSONError(w, http.StatusInternalServerError, "Failed to establish session.")
		return
	}

	writeJSONResponse(w, http.StatusOK, map[string]any{
		"ok":       true,
		"redirect": h.postLoginRedirectURL(w, r, sess),
	})
}

// BeginWebAuthnStepUp starts a UV-required WebAuthn assertion for step-up re-authentication.
func (h *AuthHandler) BeginWebAuthnStepUp(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
		return
	}
	if !h.cfg.WebAuthn.Enabled {
		writeJSONError(w, http.StatusNotFound, "WebAuthn is disabled.")
		return
	}
	userSession, ok := session.GetUserFromContext(r.Context())
	if !ok {
		writeJSONError(w, http.StatusUnauthorized, "Unauthorized")
		return
	}

	wa, err := newWebAuthnRP(h.cfg)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "WebAuthn configuration error.")
		return
	}

	waUser, err := h.loadWebAuthnUser(r, userSession.UserID, userSession.Email)
	if err != nil || len(waUser.creds) == 0 {
		writeJSONError(w, http.StatusBadRequest, "No WebAuthn credentials registered.")
		return
	}

	assertion, sessData, err := wa.BeginLogin(
		waUser,
		webauthn.WithUserVerification(protocol.VerificationRequired),
	)
	if err != nil {
		log.Printf("BeginWebAuthnStepUp failed for user %d: %v", userSession.UserID, err)
		writeJSONError(w, http.StatusInternalServerError, "Failed to initiate WebAuthn step-up.")
		return
	}

	token, err := h.saveCeremony(r.Context(), "step_up", userSession.UserID, "", *sessData)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "Failed to create ceremony token.")
		return
	}
	h.setCeremonyCookie(w, token)
	writeJSONResponse(w, http.StatusOK, assertion)
}

// FinishWebAuthnStepUp completes a UV-required WebAuthn step-up ceremony and marks step_up_at.
func (h *AuthHandler) FinishWebAuthnStepUp(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
		return
	}
	if !h.cfg.WebAuthn.Enabled {
		writeJSONError(w, http.StatusNotFound, "WebAuthn is disabled.")
		return
	}
	userSession, ok := session.GetUserFromContext(r.Context())
	if !ok {
		writeJSONError(w, http.StatusUnauthorized, "Unauthorized")
		return
	}

	cCookie, err := r.Cookie(WebAuthnCeremonyCookieName)
	h.clearCeremonyCookie(w)
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, i18n.TR(r, h.cfg.DefaultLocale(), "auth.session_expired"))
		return
	}
	ceremony, ok := h.consumeCeremony(r.Context(), cCookie.Value, "step_up", userSession.UserID)
	if !ok {
		writeJSONError(w, http.StatusBadRequest, i18n.TR(r, h.cfg.DefaultLocale(), "auth.session_expired"))
		return
	}

	wa, err := newWebAuthnRP(h.cfg)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "WebAuthn configuration error.")
		return
	}

	waUser, err := h.loadWebAuthnUser(r, userSession.UserID, userSession.Email)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "Failed to load credentials.")
		return
	}

	cred, err := wa.FinishLogin(waUser, ceremony.data, r)
	if err != nil {
		log.Printf("FinishWebAuthnStepUp failed for user %d: %v", userSession.UserID, err)
		writeJSONError(w, http.StatusUnauthorized, i18n.TR(r, h.cfg.DefaultLocale(), "webauthn.js_failed"))
		return
	}

	if cred.Authenticator.CloneWarning {
		log.Printf("SECURITY WARNING: cloned WebAuthn authenticator during step-up for user %d", userSession.UserID)
		writeJSONError(w, http.StatusForbidden, i18n.TR(r, h.cfg.DefaultLocale(), "webauthn.js_failed"))
		return
	}

	if dbID, found := waUser.dbCredIDs[hex.EncodeToString(cred.ID)]; found {
		_ = h.store.UpdateWebAuthnCredentialSignCount(
			r.Context(),
			dbID,
			cred.Authenticator.SignCount,
			cred.Authenticator.CloneWarning,
			cred.Flags.BackupState,
			uint8(cred.Flags.ProtocolValue()),
		)
	}

	if cookie, err := r.Cookie(session.CookieName); err == nil && cookie.Value != "" {
		_ = session.MarkStepUp(cookie.Value, []string{"hwk", "user"})
	}
	h.logger.Log(r.Context(), "step_up_auth", "user", userSession.UserID, struct{}{}, map[string]any{
		"method": "webauthn_uv",
	})
	view.SetFlash(w, "success", trMsg(r, h.cfg, "security.flash_step_up_ok"))
	writeJSONResponse(w, http.StatusOK, map[string]any{
		"ok":       true,
		"redirect": "/security",
	})
}
