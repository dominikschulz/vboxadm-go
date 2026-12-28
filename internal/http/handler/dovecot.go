package handler

import (
	"crypto/subtle"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"math"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/dominikschulz/vboxadm-go/internal/config"
	"github.com/dominikschulz/vboxadm-go/internal/crypto/argon2id"
	"github.com/dominikschulz/vboxadm-go/internal/http/middleware"
	"github.com/dominikschulz/vboxadm-go/internal/model"
	"github.com/dominikschulz/vboxadm-go/internal/ratelimit"
	"github.com/dominikschulz/vboxadm-go/internal/store"
)

const (
	dovecotFailureDedupTTL        = 5 * time.Second
	dovecotFailureDedupMaxEntries = 1024
)

type recentAuthFailureEntry struct {
	count     int
	expiresAt time.Time
}

// DovecotHandler serves internal Dovecot HTTP authentication, Master User lookup,
// and auth_policy endpoints on server.auth_addr (strictly localhost-only).
type DovecotHandler struct {
	cfg     *config.Config
	store   store.Store
	tracker *ratelimit.Tracker

	dedupMu            sync.Mutex
	recentAuthFailures map[string]recentAuthFailureEntry
	nowFn              func() time.Time
}

// NewDovecotHandler constructs a DovecotHandler sharing tracker with the web auth stack.
func NewDovecotHandler(cfg *config.Config, st store.Store, tracker *ratelimit.Tracker) *DovecotHandler {
	if tracker == nil {
		tracker = defaultAuthTracker
	}
	return &DovecotHandler{
		cfg:                cfg,
		store:              st,
		tracker:            tracker,
		recentAuthFailures: make(map[string]recentAuthFailureEntry),
		nowFn:              time.Now,
	}
}

func (h *DovecotHandler) now() time.Time {
	if h.nowFn != nil {
		return h.nowFn()
	}
	return time.Now()
}

func dovecotDedupKey(rawIP, account string) string {
	return ratelimit.NormalizeIPKey(rawIP) + "\x00" + ratelimit.NormalizeAccountKey(account)
}

// recordAuthFailure records a failure in the shared rate-limit tracker and marks it
// so the immediately following Dovecot auth_policy ?command=report callback does not
// double-count the same failed authentication attempt.
func (h *DovecotHandler) recordAuthFailure(rawIP, account, service, reason string) {
	h.tracker.RecordFailure(rawIP, account, service, reason)

	now := h.now()
	key := dovecotDedupKey(rawIP, account)

	h.dedupMu.Lock()
	defer h.dedupMu.Unlock()
	if h.recentAuthFailures == nil {
		h.recentAuthFailures = make(map[string]recentAuthFailureEntry)
	}
	if len(h.recentAuthFailures) >= dovecotFailureDedupMaxEntries {
		for k, v := range h.recentAuthFailures {
			if !now.Before(v.expiresAt) {
				delete(h.recentAuthFailures, k)
			}
		}
		// Hard cap if still full (e.g., auth_policy disabled under high load).
		if len(h.recentAuthFailures) >= dovecotFailureDedupMaxEntries {
			clear(h.recentAuthFailures)
		}
	}
	entry := h.recentAuthFailures[key]
	if !now.Before(entry.expiresAt) {
		entry.count = 0
	}
	entry.count++
	entry.expiresAt = now.Add(dovecotFailureDedupTTL)
	h.recentAuthFailures[key] = entry
}

// consumeRecentAuthFailure returns true (and consumes one pending mark) if
// DovecotHandler.Auth already recorded a failure for (rawIP, account) within dovecotFailureDedupTTL.
func (h *DovecotHandler) consumeRecentAuthFailure(rawIP, account string) bool {
	now := h.now()
	key := dovecotDedupKey(rawIP, account)

	h.dedupMu.Lock()
	defer h.dedupMu.Unlock()
	entry, ok := h.recentAuthFailures[key]
	if !ok {
		return false
	}
	if !now.Before(entry.expiresAt) || entry.count <= 0 {
		delete(h.recentAuthFailures, key)
		return false
	}
	entry.count--
	if entry.count == 0 {
		delete(h.recentAuthFailures, key)
	} else {
		h.recentAuthFailures[key] = entry
	}
	return true
}

func (h *DovecotHandler) authenticateBearer(w http.ResponseWriter, r *http.Request) bool {
	if h.cfg == nil || !h.cfg.Dovecot.Enabled {
		writeJSONError(w, http.StatusNotFound, "Dovecot internal auth is disabled.")
		return false
	}
	expected := strings.TrimSpace(h.cfg.Dovecot.AuthToken)
	if expected == "" {
		writeJSONError(w, http.StatusUnauthorized, "Unauthorized")
		return false
	}
	authHdr := strings.TrimSpace(r.Header.Get("Authorization"))
	const prefix = "Bearer "
	if len(authHdr) <= len(prefix) || !strings.EqualFold(authHdr[:len(prefix)], prefix) {
		writeJSONError(w, http.StatusUnauthorized, "Unauthorized")
		return false
	}
	provided := strings.TrimSpace(authHdr[len(prefix):])
	if subtle.ConstantTimeCompare([]byte(provided), []byte(expected)) != 1 {
		writeJSONError(w, http.StatusUnauthorized, "Unauthorized")
		return false
	}
	return true
}

func (h *DovecotHandler) buildUserDBAttrs(mb store.DovecotAuthMailbox) (home string, uid, gid int, quotaRule string, err error) {
	if err := model.ValidateDomainName(mb.DomainName); err != nil {
		return "", 0, 0, "", fmt.Errorf("invalid domain for mail_home: %w", err)
	}
	if err := model.ValidateLocalPart(mb.LocalPart); err != nil {
		return "", 0, 0, "", fmt.Errorf("invalid local_part for mail_home: %w", err)
	}
	homeFmt := "/srv/vmail/%d/%n"
	uid = 150
	gid = 150
	if h.cfg != nil {
		if strings.TrimSpace(h.cfg.Dovecot.MailHomeFormat) != "" {
			homeFmt = strings.TrimSpace(h.cfg.Dovecot.MailHomeFormat)
		}
		if h.cfg.Dovecot.MailUID > 0 {
			uid = h.cfg.Dovecot.MailUID
		}
		if h.cfg.Dovecot.MailGID > 0 {
			gid = h.cfg.Dovecot.MailGID
		}
	}
	home = strings.NewReplacer(
		"%d", mb.DomainName,
		"%n", mb.LocalPart,
		"%u", mb.LocalPart+"@"+mb.DomainName,
	).Replace(homeFmt)
	quotaRule = fmt.Sprintf("*:bytes=%d", mb.Quota)
	return home, uid, gid, quotaRule, nil
}

type dovecotAuthRequest struct {
	User     string `json:"user"`
	Password string `json:"password"`
	RIP      string `json:"rip"`
	Service  string `json:"service"`
}

type dovecotAuthResponse struct {
	Authenticated   bool   `json:"authenticated"`
	Reason          string `json:"reason,omitempty"`
	BlockedBy       string `json:"blocked_by,omitempty"`
	LimitType       string `json:"limit_type,omitempty"`
	RetryAfterSec   int    `json:"retry_after_sec,omitempty"`
	Failures        int    `json:"failures,omitempty"`
	User            string `json:"user,omitempty"`
	AuthMethod      string `json:"auth_method,omitempty"`
	UserDBHome      string `json:"userdb_home,omitempty"`
	UserDBUID       int    `json:"userdb_uid,omitempty"`
	UserDBGID       int    `json:"userdb_gid,omitempty"`
	UserDBQuotaRule string `json:"userdb_quota_rule,omitempty"`
}

// Auth handles POST /internal/dovecot/auth for Dovecot passdb lua (auth_password_verify).
// Enforces:
//   - shared dual-axis IP + account brute-force limits
//   - Application Password verification (O(1) prefix lookup, scope, CIDR, expiry, Argon2id)
//   - Strict Stalwart-style policy: rejects main account password whenever 2FA (TOTP or WebAuthn) is active
//   - Transparent Argon2id rehash for legacy hashes on successful main-password auth
func (h *DovecotHandler) Auth(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
		return
	}
	if !h.authenticateBearer(w, r) {
		return
	}

	r.Body = http.MaxBytesReader(w, r.Body, 64*1024)
	var req dovecotAuthRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSONResponse(w, http.StatusBadRequest, dovecotAuthResponse{Authenticated: false, Reason: "invalid_json"})
		return
	}

	userEmail := strings.ToLower(strings.TrimSpace(req.User))
	service := store.NormalizeDovecotService(req.Service)
	if service == "" {
		service = "imap"
	}

	if dec := h.tracker.Check(req.RIP, userEmail, service); !dec.Allowed {
		retrySec := int(math.Ceil(dec.RetryAfter.Seconds()))
		if retrySec > 0 {
			w.Header().Set("Retry-After", strconv.Itoa(retrySec))
		}
		writeJSONResponse(w, http.StatusTooManyRequests, dovecotAuthResponse{
			Authenticated: false,
			Reason:        "rate_limited",
			BlockedBy:     dec.BlockedBy,
			LimitType:     dec.LimitType,
			RetryAfterSec: retrySec,
			Failures:      dec.Failures,
		})
		return
	}

	parts := strings.SplitN(userEmail, "@", 2)
	if len(parts) != 2 || parts[0] == "" || parts[1] == "" || req.Password == "" {
		middleware.VerifyDummyPassword(req.Password)
		h.recordAuthFailure(req.RIP, userEmail, service, "invalid_request")
		writeJSONResponse(w, http.StatusUnauthorized, dovecotAuthResponse{Authenticated: false, Reason: "invalid_credentials"})
		return
	}
	localPart, domainName := parts[0], parts[1]

	mb, err := h.store.GetDovecotAuthMailbox(r.Context(), localPart, domainName)
	if err != nil {
		middleware.VerifyDummyPassword(req.Password)
		if errors.Is(err, sql.ErrNoRows) {
			h.recordAuthFailure(req.RIP, userEmail, service, "user_not_found")
			writeJSONResponse(w, http.StatusNotFound, dovecotAuthResponse{Authenticated: false, Reason: "user_not_found"})
			return
		}
		log.Printf("ERROR: Dovecot auth DB error for %s: %v", userEmail, err)
		writeJSONResponse(w, http.StatusInternalServerError, dovecotAuthResponse{Authenticated: false, Reason: "internal_error"})
		return
	}

	if !mb.IsActive || !mb.DomainIsActive {
		middleware.VerifyDummyPassword(req.Password)
		h.recordAuthFailure(req.RIP, userEmail, service, "account_inactive")
		writeJSONResponse(w, http.StatusNotFound, dovecotAuthResponse{Authenticated: false, Reason: "account_inactive"})
		return
	}

	canonicalUser := mb.LocalPart + "@" + mb.DomainName
	home, uid, gid, quotaRule, attrErr := h.buildUserDBAttrs(mb)
	if attrErr != nil {
		log.Printf("SECURITY WARNING: Refusing Dovecot auth with unsafe mail_home components for mailbox %d: %v", mb.MailboxID, attrErr)
		writeJSONResponse(w, http.StatusForbidden, dovecotAuthResponse{Authenticated: false, Reason: "invalid_mailbox_path"})
		return
	}

	// Path 1: Application Password (starts with "app_")
	if strings.HasPrefix(req.Password, "app_") {
		prefix, ok := store.ExtractAppPasswordPrefix(req.Password)
		if !ok {
			middleware.VerifyDummyPassword(req.Password)
			h.recordAuthFailure(req.RIP, userEmail, service, "invalid_app_password_format")
			writeJSONResponse(w, http.StatusUnauthorized, dovecotAuthResponse{Authenticated: false, Reason: "invalid_credentials"})
			return
		}

		ap, err := h.store.GetAppPasswordByPrefix(r.Context(), mb.MailboxID, prefix)
		if err != nil {
			middleware.VerifyDummyPassword(req.Password)
			h.recordAuthFailure(req.RIP, userEmail, service, "app_password_not_found")
			writeJSONResponse(w, http.StatusUnauthorized, dovecotAuthResponse{Authenticated: false, Reason: "invalid_credentials"})
			return
		}

		if !store.AppPasswordAllowsScope(ap.Scopes, service) {
			middleware.VerifyDummyPassword(req.Password)
			h.recordAuthFailure(req.RIP, userEmail, service, "app_password_scope_denied")
			writeJSONResponse(w, http.StatusUnauthorized, dovecotAuthResponse{Authenticated: false, Reason: "scope_denied"})
			return
		}

		if !store.AppPasswordAllowsIP(ap.AllowedCIDRs, req.RIP) {
			middleware.VerifyDummyPassword(req.Password)
			h.recordAuthFailure(req.RIP, userEmail, service, "app_password_cidr_denied")
			writeJSONResponse(w, http.StatusUnauthorized, dovecotAuthResponse{Authenticated: false, Reason: "ip_not_allowed"})
			return
		}

		valid, valErr := argon2id.Validate(req.Password, ap.PasswordHash)
		if valErr != nil || !valid {
			h.recordAuthFailure(req.RIP, userEmail, service, "invalid_app_password")
			writeJSONResponse(w, http.StatusUnauthorized, dovecotAuthResponse{Authenticated: false, Reason: "invalid_credentials"})
			return
		}

		h.tracker.RecordSuccess(req.RIP, userEmail)
		if err := h.store.TouchAppPasswordUsage(r.Context(), ap.ID, req.RIP); err != nil {
			log.Printf("WARNING: Failed to update app_password last_used for id=%d: %v", ap.ID, err)
		}

		writeJSONResponse(w, http.StatusOK, dovecotAuthResponse{
			Authenticated:   true,
			User:            canonicalUser,
			AuthMethod:      "app_password",
			UserDBHome:      home,
			UserDBUID:       uid,
			UserDBGID:       gid,
			UserDBQuotaRule: quotaRule,
		})
		return
	}

	// Path 2: Main account password — STRICTLY FORBIDDEN whenever 2FA (TOTP or WebAuthn) is active!
	if mb.HasActiveTOTP || mb.WebAuthnCount > 0 {
		middleware.VerifyDummyPassword(req.Password)
		h.recordAuthFailure(req.RIP, userEmail, service, "2fa_requires_app_password")
		writeJSONResponse(w, http.StatusUnauthorized, dovecotAuthResponse{
			Authenticated: false,
			Reason:        "2fa_requires_app_password",
		})
		return
	}

	if !middleware.IsPasswordValidConstantTime(req.Password, mb.PasswordHash) {
		h.recordAuthFailure(req.RIP, userEmail, service, "invalid_password")
		writeJSONResponse(w, http.StatusUnauthorized, dovecotAuthResponse{Authenticated: false, Reason: "invalid_credentials"})
		return
	}

	h.tracker.RecordSuccess(req.RIP, userEmail)

	// Transparently upgrade legacy password hashes to {ARGON2ID}.
	if middleware.NeedsPasswordRehash(mb.PasswordHash) {
		if upgraded, err := argon2id.Generate(req.Password, 0); err == nil {
			if upErr := h.store.UpdateMailboxPasswordHash(r.Context(), mb.MailboxID, upgraded); upErr != nil {
				log.Printf("WARNING: Failed to transparently upgrade password hash for mailbox %d via Dovecot auth: %v", mb.MailboxID, upErr)
			} else {
				log.Printf("INFO: Transparently upgraded legacy password hash to Argon2id for mailbox %d via Dovecot auth", mb.MailboxID)
			}
		}
	}

	writeJSONResponse(w, http.StatusOK, dovecotAuthResponse{
		Authenticated:   true,
		User:            canonicalUser,
		AuthMethod:      "password",
		UserDBHome:      home,
		UserDBUID:       uid,
		UserDBGID:       gid,
		UserDBQuotaRule: quotaRule,
	})
}

type dovecotUserCheckRequest struct {
	User    string `json:"user"`
	RIP     string `json:"rip"`
	Service string `json:"service"`
}

type dovecotUserCheckResponse struct {
	Exists          bool   `json:"exists"`
	Active          bool   `json:"active"`
	User            string `json:"user,omitempty"`
	UserDBHome      string `json:"userdb_home,omitempty"`
	UserDBUID       int    `json:"userdb_uid,omitempty"`
	UserDBGID       int    `json:"userdb_gid,omitempty"`
	UserDBQuotaRule string `json:"userdb_quota_rule,omitempty"`
}

// UserCheck handles POST /internal/dovecot/user-check for Dovecot Master User (pass = yes)
// auth_passdb_lookup calls. Verifies target mailbox & domain are active without checking a password.
func (h *DovecotHandler) UserCheck(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
		return
	}
	if !h.authenticateBearer(w, r) {
		return
	}

	r.Body = http.MaxBytesReader(w, r.Body, 32*1024)
	var req dovecotUserCheckRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSONResponse(w, http.StatusBadRequest, dovecotUserCheckResponse{Exists: false})
		return
	}

	userEmail := strings.ToLower(strings.TrimSpace(req.User))
	parts := strings.SplitN(userEmail, "@", 2)
	if len(parts) != 2 || parts[0] == "" || parts[1] == "" {
		writeJSONResponse(w, http.StatusNotFound, dovecotUserCheckResponse{Exists: false})
		return
	}

	mb, err := h.store.GetDovecotAuthMailbox(r.Context(), parts[0], parts[1])
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			writeJSONResponse(w, http.StatusNotFound, dovecotUserCheckResponse{Exists: false})
			return
		}
		log.Printf("ERROR: Dovecot user-check DB error for %s: %v", userEmail, err)
		writeJSONResponse(w, http.StatusInternalServerError, dovecotUserCheckResponse{Exists: false})
		return
	}

	if !mb.IsActive || !mb.DomainIsActive {
		writeJSONResponse(w, http.StatusNotFound, dovecotUserCheckResponse{Exists: false, Active: false})
		return
	}

	home, uid, gid, quotaRule, attrErr := h.buildUserDBAttrs(mb)
	if attrErr != nil {
		log.Printf("SECURITY WARNING: Refusing Dovecot user-check with unsafe mail_home components for mailbox %d: %v", mb.MailboxID, attrErr)
		writeJSONResponse(w, http.StatusForbidden, dovecotUserCheckResponse{Exists: false, Active: false})
		return
	}
	writeJSONResponse(w, http.StatusOK, dovecotUserCheckResponse{
		Exists:          true,
		Active:          true,
		User:            mb.LocalPart + "@" + mb.DomainName,
		UserDBHome:      home,
		UserDBUID:       uid,
		UserDBGID:       gid,
		UserDBQuotaRule: quotaRule,
	})
}

type dovecotAuthPolicyRequest struct {
	Login        string `json:"login"`
	Remote       string `json:"remote"`
	Service      string `json:"service"`
	Protocol     string `json:"protocol"`
	Success      bool   `json:"success"`
	PolicyReject bool   `json:"policy_reject"`
}

type dovecotAuthPolicyResponse struct {
	Status int    `json:"status"`
	Msg    string `json:"msg,omitempty"`
}

// AuthPolicy implements Dovecot's native auth_policy HTTP protocol (?command=allow and ?command=report)
// sharing the dual-axis IP + account brute-force tracker across IMAP, POP3, SMTP, and web login.
func (h *DovecotHandler) AuthPolicy(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
		return
	}
	if !h.authenticateBearer(w, r) {
		return
	}

	r.Body = http.MaxBytesReader(w, r.Body, 64*1024)
	var req dovecotAuthPolicyRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSONResponse(w, http.StatusBadRequest, dovecotAuthPolicyResponse{Status: 0, Msg: "invalid_json"})
		return
	}

	service := req.Service
	if service == "" {
		service = req.Protocol
	}
	service = store.NormalizeDovecotService(service)
	if service == "" {
		service = "dovecot"
	}

	cmd := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("command")))
	switch cmd {
	case "allow":
		dec := h.tracker.PeekStatus(req.Remote, req.Login, service)
		if !dec.Allowed {
			retrySec := int(math.Ceil(dec.RetryAfter.Seconds()))
			msg := "temporarily blocked due to repeated authentication failures"
			if dec.BlockedBy != "" {
				msg = fmt.Sprintf("temporarily blocked by %s rate limit (%ds remaining)", dec.BlockedBy, retrySec)
			}
			writeJSONResponse(w, http.StatusOK, dovecotAuthPolicyResponse{
				Status: -1,
				Msg:    msg,
			})
			return
		}
		writeJSONResponse(w, http.StatusOK, dovecotAuthPolicyResponse{
			Status: int(dec.Tarpit.Seconds()),
			Msg:    "ok",
		})
	case "report":
		if req.Success {
			h.tracker.RecordSuccess(req.Remote, req.Login)
		} else if !req.PolicyReject {
			if h.consumeRecentAuthFailure(req.Remote, req.Login) {
				writeJSONResponse(w, http.StatusOK, dovecotAuthPolicyResponse{Status: 0, Msg: "already_recorded"})
				return
			}
			h.tracker.RecordFailure(req.Remote, req.Login, service, "dovecot_auth_failed")
		}
		writeJSONResponse(w, http.StatusOK, dovecotAuthPolicyResponse{Status: 0, Msg: "recorded"})
	default:
		writeJSONResponse(w, http.StatusBadRequest, dovecotAuthPolicyResponse{Status: 0, Msg: "unknown command"})
	}
}

type dovecotRateLimitStatusRequest struct {
	Account string `json:"account,omitempty"`
	IP      string `json:"ip,omitempty"`
}

// RateLimitStatus handles POST /internal/dovecot/ratelimit-status on server.auth_addr
// (Bearer-authenticated), returning a read-only diagnostic snapshot of rate-limit state
// across IP, account, and known-good axes without consuming tokens or mutating counters.
func (h *DovecotHandler) RateLimitStatus(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
		return
	}
	if !h.authenticateBearer(w, r) {
		return
	}

	r.Body = http.MaxBytesReader(w, r.Body, 16*1024)
	var req dovecotRateLimitStatusRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid_json")
		return
	}

	snap := h.tracker.Inspect(strings.TrimSpace(req.IP), strings.TrimSpace(req.Account))
	writeJSONResponse(w, http.StatusOK, snap)
}

type dovecotRateLimitResetRequest struct {
	Account string `json:"account,omitempty"`
	IP      string `json:"ip,omitempty"`
	All     bool   `json:"all,omitempty"`
}

type dovecotRateLimitResetResponse struct {
	OK             bool   `json:"ok"`
	ClearedAll     bool   `json:"cleared_all,omitempty"`
	ClearedAccount bool   `json:"cleared_account,omitempty"`
	ClearedIP      bool   `json:"cleared_ip,omitempty"`
	Error          string `json:"error,omitempty"`
}

// RateLimitReset handles POST /internal/dovecot/ratelimit-reset on server.auth_addr
// (Bearer-authenticated), allowing operators via vboxadm-cli to clear rate-limit lockouts
// for a specific account, IP, or the entire in-memory tracker without restarting vboxadm.
func (h *DovecotHandler) RateLimitReset(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
		return
	}
	if !h.authenticateBearer(w, r) {
		return
	}

	r.Body = http.MaxBytesReader(w, r.Body, 16*1024)
	var req dovecotRateLimitResetRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSONResponse(w, http.StatusBadRequest, dovecotRateLimitResetResponse{OK: false, Error: "invalid_json"})
		return
	}

	req.Account = strings.TrimSpace(req.Account)
	req.IP = strings.TrimSpace(req.IP)
	if !req.All && req.Account == "" && req.IP == "" {
		writeJSONResponse(w, http.StatusBadRequest, dovecotRateLimitResetResponse{
			OK:    false,
			Error: "specify at least one of: all, account, or ip",
		})
		return
	}

	if req.All {
		h.tracker.Reset()
		h.dedupMu.Lock()
		clear(h.recentAuthFailures)
		h.dedupMu.Unlock()
		log.Printf("INFO: Rate limit tracker reset (all) via management endpoint")
		writeJSONResponse(w, http.StatusOK, dovecotRateLimitResetResponse{
			OK:         true,
			ClearedAll: true,
		})
		return
	}

	var clearedAcct, clearedIP bool
	if req.Account != "" {
		clearedAcct = h.tracker.ClearAccount(req.Account)
	}
	if req.IP != "" {
		clearedIP = h.tracker.ClearIP(req.IP)
	}
	log.Printf("INFO: Rate limit reset via management endpoint (account_cleared=%v, ip_cleared=%v)", clearedAcct, clearedIP)
	writeJSONResponse(w, http.StatusOK, dovecotRateLimitResetResponse{
		OK:             true,
		ClearedAccount: clearedAcct,
		ClearedIP:      clearedIP,
	})
}
