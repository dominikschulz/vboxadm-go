package handler

import (
	"database/sql"
	"errors"
	"fmt"
	"log"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/dominikschulz/vboxadm-go/internal/auditlog"
	"github.com/dominikschulz/vboxadm-go/internal/config"
	"github.com/dominikschulz/vboxadm-go/internal/iputil"
	"github.com/dominikschulz/vboxadm-go/internal/model"
	"github.com/dominikschulz/vboxadm-go/internal/oidc"
	"github.com/dominikschulz/vboxadm-go/internal/ratelimit"
	"github.com/dominikschulz/vboxadm-go/internal/session"
	"github.com/dominikschulz/vboxadm-go/internal/store"
	"github.com/dominikschulz/vboxadm-go/internal/view"
)

const (
	oidcAuthCodeTTL    = 60 * time.Second
	oidcAccessTokenTTL = 5 * time.Minute
	oidcIDTokenTTL     = 5 * time.Minute
)

// OIDCHandler implements the lightweight ES256 + PKCE OpenID Connect Provider endpoints.
type OIDCHandler struct {
	cfg     *config.Config
	store   store.Store
	signer  *oidc.Signer
	render  *view.TemplateRenderer
	logger  *auditlog.Logger
	limiter *ratelimit.Tracker
}

// NewOIDCHandler constructs an OIDCHandler with an initialized ES256 Signer.
func NewOIDCHandler(cfg *config.Config, st store.Store, signer *oidc.Signer, render *view.TemplateRenderer, logger *auditlog.Logger) *OIDCHandler {
	return &OIDCHandler{
		cfg:    cfg,
		store:  st,
		signer: signer,
		render: render,
		logger: logger,
		limiter: ratelimit.New(ratelimit.Options{
			MaxIPEntries:      5000,
			MaxAccountEntries: 1000,
			IPRateEvery:       2 * time.Second,
			IPBurst:           30,
			AccountRateEvery:  2 * time.Second,
			AccountBurst:      30,
		}),
	}
}

func (h *OIDCHandler) isEnabled() bool {
	return h.cfg != nil && h.cfg.OIDC.Enabled && h.signer != nil
}

func (h *OIDCHandler) issuer() string {
	if h.cfg == nil {
		return ""
	}
	return strings.TrimRight(strings.TrimSpace(h.cfg.OIDC.Issuer), "/")
}

func (h *OIDCHandler) findClient(clientID string) (config.OIDCClientConfig, bool) {
	if h.cfg == nil || clientID == "" {
		return config.OIDCClientConfig{}, false
	}
	for _, c := range h.cfg.OIDC.Clients {
		if c.ID == clientID {
			return c, true
		}
	}
	return config.OIDCClientConfig{}, false
}

func clientAllowsRedirectURI(c config.OIDCClientConfig, redirectURI string) bool {
	if redirectURI == "" {
		return false
	}
	return slices.Contains(c.RedirectURIs, redirectURI)
}

func clientAllowedScopes(c config.OIDCClientConfig) map[string]bool {
	allowed := map[string]bool{"openid": true, "email": true, "profile": true}
	if len(c.AllowedScopes) > 0 {
		allowed = make(map[string]bool, len(c.AllowedScopes))
		for _, s := range c.AllowedScopes {
			s = strings.TrimSpace(s)
			if s != "" {
				allowed[s] = true
			}
		}
	}
	return allowed
}

func parseAndValidateScopes(c config.OIDCClientConfig, rawScope string) (string, []string, bool) {
	allowed := clientAllowedScopes(c)
	fields := strings.Fields(rawScope)
	seen := make(map[string]bool, len(fields))
	var out []string
	hasOpenID := false
	for _, f := range fields {
		if !allowed[f] {
			return "", nil, false
		}
		if f == "openid" {
			hasOpenID = true
		}
		if !seen[f] {
			seen[f] = true
			out = append(out, f)
		}
	}
	if !hasOpenID {
		return "", nil, false
	}
	return strings.Join(out, " "), out, true
}

func hasScope(scopeStr, target string) bool {
	return slices.Contains(strings.Fields(scopeStr), target)
}

func writeOAuthError(w http.ResponseWriter, status int, code, desc string) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")
	writeJSONResponse(w, status, map[string]string{
		"error":             code,
		"error_description": desc,
	})
}

func redirectOAuthError(w http.ResponseWriter, r *http.Request, redirectURI, errCode, errDesc, state string) {
	u, err := url.Parse(redirectURI)
	if err != nil {
		http.Error(w, errCode+": "+errDesc, http.StatusBadRequest)
		return
	}
	q := u.Query()
	q.Set("error", errCode)
	if errDesc != "" {
		q.Set("error_description", errDesc)
	}
	if state != "" {
		q.Set("state", state)
	}
	u.RawQuery = q.Encode()
	http.Redirect(w, r, u.String(), http.StatusFound)
}

// Discovery handles GET /.well-known/openid-configuration.
func (h *OIDCHandler) Discovery(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
		return
	}
	if !h.isEnabled() {
		http.NotFound(w, r)
		return
	}

	iss := h.issuer()
	writeJSONResponse(w, http.StatusOK, map[string]any{
		"issuer":                                iss,
		"authorization_endpoint":                iss + "/oauth/authorize",
		"token_endpoint":                        iss + "/oauth/token",
		"userinfo_endpoint":                     iss + "/oauth/userinfo",
		"jwks_uri":                              iss + "/oauth/jwks.json",
		"end_session_endpoint":                  iss + "/oauth/logout",
		"response_types_supported":              []string{"code"},
		"subject_types_supported":               []string{"public"},
		"id_token_signing_alg_values_supported": []string{"ES256"},
		"code_challenge_methods_supported":      []string{"S256"},
		"scopes_supported":                      []string{"openid", "email", "profile"},
		"token_endpoint_auth_methods_supported": []string{"client_secret_basic", "client_secret_post", "none"},
		"claims_supported": []string{
			"sub", "iss", "aud", "exp", "iat", "nonce",
			"email", "email_verified", "preferred_username", "name", "amr",
		},
	})
}

// JWKS handles GET /oauth/jwks.json.
func (h *OIDCHandler) JWKS(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
		return
	}
	if !h.isEnabled() {
		http.NotFound(w, r)
		return
	}
	writeJSONResponse(w, http.StatusOK, h.signer.JWKS())
}

// Authorize handles GET and POST /oauth/authorize (Authorization Code + PKCE S256).
func (h *OIDCHandler) Authorize(w http.ResponseWriter, r *http.Request) {
	if !h.isEnabled() {
		http.NotFound(w, r)
		return
	}
	if r.Method != http.MethodGet && r.Method != http.MethodPost {
		http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
		return
	}

	var params url.Values
	if r.Method == http.MethodPost {
		if err := r.ParseForm(); err != nil {
			http.Error(w, "Invalid form submission", http.StatusBadRequest)
			return
		}
		params = r.PostForm
	} else {
		params = r.URL.Query()
	}

	clientID := strings.TrimSpace(params.Get("client_id"))
	redirectURI := strings.TrimSpace(params.Get("redirect_uri"))
	responseType := strings.TrimSpace(params.Get("response_type"))
	rawScope := strings.TrimSpace(params.Get("scope"))
	state := params.Get("state")
	nonce := params.Get("nonce")
	codeChallenge := strings.TrimSpace(params.Get("code_challenge"))
	codeChallengeMethod := strings.TrimSpace(params.Get("code_challenge_method"))

	// Validate client_id and exact redirect_uri BEFORE redirecting anywhere.
	client, ok := h.findClient(clientID)
	if !ok || !clientAllowsRedirectURI(client, redirectURI) {
		http.Error(w, "Invalid client_id or redirect_uri", http.StatusBadRequest)
		return
	}

	if responseType != "code" {
		redirectOAuthError(w, r, redirectURI, "unsupported_response_type", "Only response_type=code is supported.", state)
		return
	}
	scopeStr, scopesList, scopeOK := parseAndValidateScopes(client, rawScope)
	if !scopeOK {
		redirectOAuthError(w, r, redirectURI, "invalid_scope", "Scope must include openid and only allowed scopes.", state)
		return
	}
	if codeChallenge == "" || codeChallengeMethod != "S256" {
		redirectOAuthError(w, r, redirectURI, "invalid_request", "PKCE with code_challenge_method=S256 is required.", state)
		return
	}

	// Authenticate user session. If unauthenticated, redirect to /login preserving return_to.
	cookie, err := r.Cookie(session.CookieName)
	if err != nil {
		h.redirectToLogin(w, r)
		return
	}
	sess, ok := session.Get(cookie.Value)
	if !ok {
		session.ClearCookie(w, session.CookieName)
		h.redirectToLogin(w, r)
		return
	}

	// Verify live mailbox & domain active status.
	liveState, err := h.store.GetSessionAuthState(r.Context(), sess.UserID)
	if err != nil || !liveState.IsActive || (!liveState.DomainIsActive && !liveState.IsSiteAdmin) {
		session.Delete(cookie.Value)
		session.ClearCookie(w, session.CookieName)
		h.redirectToLogin(w, r)
		return
	}

	// Enforce mandatory 2FA gate before issuing any OIDC authorization code!
	if sess.Requires2FASetup {
		http.Redirect(w, r, "/security", http.StatusSeeOther)
		return
	}

	if r.Method == http.MethodGet && !client.SkipConsent {
		h.renderConsentScreen(w, r, sess, client, redirectURI, responseType, scopeStr, scopesList, state, nonce, codeChallenge, codeChallengeMethod)
		return
	}

	if r.Method == http.MethodPost {
		if strings.ToLower(strings.TrimSpace(params.Get("decision"))) != "approve" {
			redirectOAuthError(w, r, redirectURI, "access_denied", "The user denied the authorization request.", state)
			return
		}
	}

	rawCode, err := oidc.GenerateOpaqueToken()
	if err != nil {
		log.Printf("ERROR: Failed to generate OAuth authorization code: %v", err)
		redirectOAuthError(w, r, redirectURI, "server_error", "Failed to issue authorization code.", state)
		return
	}

	codeRec := model.OAuthAuthorizationCode{
		CodeHash:      session.HashToken(rawCode),
		ClientID:      client.ID,
		MailboxID:     sess.UserID,
		RedirectURI:   redirectURI,
		Scope:         scopeStr,
		CodeChallenge: codeChallenge,
		Nonce:         nonce,
		AMR:           session.FormatAuthMethods(sess.AuthMethods),
		ExpiresAt:     time.Now().UTC().Add(oidcAuthCodeTTL),
	}
	if err := h.store.CreateOAuthAuthorizationCode(r.Context(), codeRec); err != nil {
		log.Printf("ERROR: Failed to persist OAuth authorization code: %v", err)
		redirectOAuthError(w, r, redirectURI, "server_error", "Failed to issue authorization code.", state)
		return
	}

	if h.logger != nil {
		h.logger.Log(session.ContextWithSession(r.Context(), sess), "oidc_authorize", "oidc_client", sess.UserID, struct{}{}, map[string]any{
			"client_id": client.ID,
			"scope":     scopeStr,
		})
	}

	u, _ := url.Parse(redirectURI)
	q := u.Query()
	q.Set("code", rawCode)
	if state != "" {
		q.Set("state", state)
	}
	u.RawQuery = q.Encode()
	http.Redirect(w, r, u.String(), http.StatusFound)
}

func (h *OIDCHandler) redirectToLogin(w http.ResponseWriter, r *http.Request) {
	returnURI := r.URL.RequestURI()
	if !isSafeReturnTo(returnURI) {
		returnURI = "/security"
	}
	http.Redirect(w, r, "/login?return_to="+url.QueryEscape(returnURI), http.StatusSeeOther)
}

// Token handles POST /oauth/token (authorization_code + PKCE S256 + client auth).
func (h *OIDCHandler) Token(w http.ResponseWriter, r *http.Request) {
	if !h.isEnabled() {
		http.NotFound(w, r)
		return
	}
	if r.Method != http.MethodPost {
		http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
		return
	}
	clientIP := iputil.GetClientIP(r)
	if h.limiter != nil {
		if dec := h.limiter.Check(clientIP, "", "oidc_token"); !dec.Allowed {
			writeOAuthError(w, http.StatusTooManyRequests, "temporarily_unavailable", "Too many token requests.")
			return
		}
	}
	if err := r.ParseForm(); err != nil {
		writeOAuthError(w, http.StatusBadRequest, "invalid_request", "Unable to parse form body.")
		return
	}

	grantType := strings.TrimSpace(r.PostFormValue("grant_type"))
	if grantType != "authorization_code" {
		writeOAuthError(w, http.StatusBadRequest, "unsupported_grant_type", "Only grant_type=authorization_code is supported.")
		return
	}

	// Authenticate client: client_secret_basic, client_secret_post, or none (public PKCE client).
	basicID, basicSecret, hasBasic := r.BasicAuth()
	postID := strings.TrimSpace(r.PostFormValue("client_id"))
	postSecret := r.PostFormValue("client_secret")

	clientID := postID
	clientSecret := postSecret
	if hasBasic {
		if postID != "" && postID != basicID {
			writeOAuthError(w, http.StatusUnauthorized, "invalid_client", "Conflicting client_id in Basic header and form body.")
			return
		}
		clientID = basicID
		clientSecret = basicSecret
	}

	client, ok := h.findClient(clientID)
	if !ok {
		writeOAuthError(w, http.StatusUnauthorized, "invalid_client", "Unknown client_id.")
		return
	}

	if strings.TrimSpace(client.SecretHash) != "" {
		if !oidc.VerifyClientSecret(clientSecret, client.SecretHash) {
			if h.limiter != nil {
				h.limiter.RecordFailure(clientIP, "oidc_client:"+client.ID, "oidc_token", "invalid_client_secret")
			}
			writeOAuthError(w, http.StatusUnauthorized, "invalid_client", "Invalid client credentials.")
			return
		}
	}

	rawCode := strings.TrimSpace(r.PostFormValue("code"))
	redirectURI := strings.TrimSpace(r.PostFormValue("redirect_uri"))
	codeVerifier := strings.TrimSpace(r.PostFormValue("code_verifier"))
	if rawCode == "" || redirectURI == "" || codeVerifier == "" {
		writeOAuthError(w, http.StatusBadRequest, "invalid_request", "code, redirect_uri, and code_verifier are required.")
		return
	}

	codeRec, consumed, err := h.store.ConsumeOAuthAuthorizationCode(r.Context(), session.HashToken(rawCode))
	if err != nil {
		log.Printf("ERROR: Failed to consume OAuth authorization code: %v", err)
		writeOAuthError(w, http.StatusInternalServerError, "server_error", "Database error.")
		return
	}
	if !consumed {
		writeOAuthError(w, http.StatusBadRequest, "invalid_grant", "Authorization code is invalid, expired, or already used.")
		return
	}

	if codeRec.ClientID != client.ID || codeRec.RedirectURI != redirectURI {
		writeOAuthError(w, http.StatusBadRequest, "invalid_grant", "Authorization code mismatch.")
		return
	}
	if !oidc.VerifyPKCES256(codeVerifier, codeRec.CodeChallenge) {
		writeOAuthError(w, http.StatusBadRequest, "invalid_grant", "Invalid PKCE code_verifier.")
		return
	}

	userClaims, err := h.store.GetOIDCUserClaims(r.Context(), codeRec.MailboxID)
	if err != nil || !userClaims.IsActive || !userClaims.DomainIsActive {
		writeOAuthError(w, http.StatusBadRequest, "invalid_grant", "User account is inactive or unavailable.")
		return
	}

	now := time.Now().UTC()
	idClaims := oidc.IDTokenClaims{
		Iss:               h.issuer(),
		Sub:               fmt.Sprintf("mailbox:%d", userClaims.MailboxID),
		Aud:               client.ID,
		Iat:               now.Unix(),
		Exp:               now.Add(oidcIDTokenTTL).Unix(),
		Nonce:             codeRec.Nonce,
		Email:             userClaims.Email,
		EmailVerified:     true,
		PreferredUsername: userClaims.Email,
		AMR:               session.ParseAuthMethods(codeRec.AMR),
	}
	if hasScope(codeRec.Scope, "profile") && strings.TrimSpace(userClaims.Name) != "" {
		idClaims.Name = userClaims.Name
	}

	idToken, err := h.signer.SignIDToken(idClaims)
	if err != nil {
		log.Printf("ERROR: Failed to sign OIDC id_token: %v", err)
		writeOAuthError(w, http.StatusInternalServerError, "server_error", "Failed to sign ID token.")
		return
	}

	rawAccessToken, err := oidc.GenerateOpaqueToken()
	if err != nil {
		log.Printf("ERROR: Failed to generate OAuth access token: %v", err)
		writeOAuthError(w, http.StatusInternalServerError, "server_error", "Failed to generate access token.")
		return
	}

	if err := h.store.CreateOAuthAccessToken(r.Context(), model.OAuthAccessToken{
		TokenHash: session.HashToken(rawAccessToken),
		ClientID:  client.ID,
		MailboxID: userClaims.MailboxID,
		Scope:     codeRec.Scope,
		ExpiresAt: now.Add(oidcAccessTokenTTL),
	}); err != nil {
		log.Printf("ERROR: Failed to store OAuth access token: %v", err)
		writeOAuthError(w, http.StatusInternalServerError, "server_error", "Failed to persist access token.")
		return
	}

	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")
	writeJSONResponse(w, http.StatusOK, map[string]any{
		"access_token": rawAccessToken,
		"token_type":   "Bearer",
		"expires_in":   int(oidcAccessTokenTTL.Seconds()),
		"id_token":     idToken,
		"scope":        codeRec.Scope,
	})
}

// UserInfo handles GET /oauth/userinfo with Authorization: Bearer <access_token>.
func (h *OIDCHandler) UserInfo(w http.ResponseWriter, r *http.Request) {
	if !h.isEnabled() {
		http.NotFound(w, r)
		return
	}
	if r.Method != http.MethodGet && r.Method != http.MethodPost {
		http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
		return
	}

	authHdr := strings.TrimSpace(r.Header.Get("Authorization"))
	const prefix = "Bearer "
	if len(authHdr) <= len(prefix) || !strings.EqualFold(authHdr[:len(prefix)], prefix) {
		w.Header().Set("WWW-Authenticate", `Bearer error="invalid_token"`)
		writeOAuthError(w, http.StatusUnauthorized, "invalid_token", "Missing Bearer access token.")
		return
	}
	rawToken := strings.TrimSpace(authHdr[len(prefix):])
	tokRec, err := h.store.GetOAuthAccessToken(r.Context(), session.HashToken(rawToken))
	if err != nil {
		w.Header().Set("WWW-Authenticate", `Bearer error="invalid_token"`)
		if errors.Is(err, sql.ErrNoRows) {
			writeOAuthError(w, http.StatusUnauthorized, "invalid_token", "Access token is invalid or expired.")
			return
		}
		writeOAuthError(w, http.StatusInternalServerError, "server_error", "Database error.")
		return
	}

	userClaims, err := h.store.GetOIDCUserClaims(r.Context(), tokRec.MailboxID)
	if err != nil || !userClaims.IsActive || !userClaims.DomainIsActive {
		w.Header().Set("WWW-Authenticate", `Bearer error="invalid_token"`)
		writeOAuthError(w, http.StatusUnauthorized, "invalid_token", "User account is inactive.")
		return
	}

	resp := map[string]any{
		"sub": fmt.Sprintf("mailbox:%d", userClaims.MailboxID),
	}
	if hasScope(tokRec.Scope, "email") {
		resp["email"] = userClaims.Email
		resp["email_verified"] = true
		resp["preferred_username"] = userClaims.Email
	}
	if hasScope(tokRec.Scope, "profile") {
		resp["preferred_username"] = userClaims.Email
		if strings.TrimSpace(userClaims.Name) != "" {
			resp["name"] = userClaims.Name
		}
	}

	w.Header().Set("Cache-Control", "no-store")
	writeJSONResponse(w, http.StatusOK, resp)
}

func (h *OIDCHandler) renderConsentScreen(
	w http.ResponseWriter,
	r *http.Request,
	sess session.SessionData,
	client config.OIDCClientConfig,
	redirectURI, responseType, scopeStr string,
	scopesList []string,
	state, nonce, codeChallenge, codeChallengeMethod string,
) {
	clientName := strings.TrimSpace(client.Name)
	if clientName == "" {
		clientName = client.ID
	}
	if parsedRU, err := url.Parse(redirectURI); err == nil && parsedRU.Scheme != "" && parsedRU.Host != "" {
		origin := parsedRU.Scheme + "://" + parsedRU.Host
		if curCSP := w.Header().Get("Content-Security-Policy"); strings.Contains(curCSP, "form-action 'self'") {
			w.Header().Set("Content-Security-Policy", strings.Replace(curCSP, "form-action 'self'", "form-action 'self' "+origin, 1))
		}
	}
	h.render.Render(w, r.WithContext(session.ContextWithSession(r.Context(), sess)), "oauth_consent.html", map[string]any{
		"Title":               trMsg(r, h.cfg, "oidc.consent_title"),
		"ClientID":            client.ID,
		"ClientName":          clientName,
		"RedirectURI":         redirectURI,
		"ResponseType":        responseType,
		"Scope":               scopeStr,
		"Scopes":              scopesList,
		"State":               state,
		"Nonce":               nonce,
		"CodeChallenge":       codeChallenge,
		"CodeChallengeMethod": codeChallengeMethod,
	})
}

func (h *OIDCHandler) isAllowedPostLogoutRedirect(uri string) bool {
	uri = strings.TrimSpace(uri)
	if uri == "" || h.cfg == nil {
		return false
	}
	for _, c := range h.cfg.OIDC.Clients {
		if slices.Contains(c.PostLogoutRedirectURIs, uri) {
			return true
		}
	}
	return false
}

// Logout handles GET and POST /oauth/logout (end_session_endpoint).
func (h *OIDCHandler) Logout(w http.ResponseWriter, r *http.Request) {
	if !h.isEnabled() {
		http.NotFound(w, r)
		return
	}
	if r.Method != http.MethodGet && r.Method != http.MethodPost {
		http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
		return
	}

	var postLogoutURI, state, idTokenHint string
	if r.Method == http.MethodPost {
		_ = r.ParseForm()
		postLogoutURI = strings.TrimSpace(r.FormValue("post_logout_redirect_uri"))
		state = r.FormValue("state")
		idTokenHint = strings.TrimSpace(r.FormValue("id_token_hint"))
	} else {
		postLogoutURI = strings.TrimSpace(r.URL.Query().Get("post_logout_redirect_uri"))
		state = r.URL.Query().Get("state")
		idTokenHint = strings.TrimSpace(r.URL.Query().Get("id_token_hint"))
	}

	// Guard against GET-based Logout CSRF: when an active session exists on GET,
	// require a valid id_token_hint signed by this IdP for the same subject.
	// Otherwise require POST (protected by CrossOriginProtection).
	if r.Method == http.MethodGet {
		if cookie, err := r.Cookie(session.CookieName); err == nil {
			if sess, ok := session.Get(cookie.Value); ok {
				validHint := false
				if idTokenHint != "" {
					if claims, err := h.signer.VerifyIDToken(idTokenHint, time.Time{}); err == nil &&
						claims.Sub == fmt.Sprintf("mailbox:%d", sess.UserID) {
						validHint = true
					}
				}
				if !validHint {
					http.Error(w, "Logout via GET requires a valid id_token_hint; use POST /oauth/logout instead.", http.StatusBadRequest)
					return
				}
			}
		}
	}

	if cookie, err := r.Cookie(session.CookieName); err == nil {
		if sess, ok := session.Get(cookie.Value); ok {
			if h.logger != nil {
				h.logger.Log(session.ContextWithSession(r.Context(), sess), "oidc_logout", "user", sess.UserID, struct{}{}, struct{}{})
			}
			_ = h.store.DeleteOAuthTokensByMailbox(r.Context(), sess.UserID)
		}
		session.Delete(cookie.Value)
	}
	if preCookie, err := r.Cookie(Pre2FACookieName); err == nil {
		session.Delete(preCookie.Value)
	}
	session.ClearCookie(w, session.CookieName)
	session.ClearCookie(w, Pre2FACookieName)

	if h.isAllowedPostLogoutRedirect(postLogoutURI) {
		u, err := url.Parse(postLogoutURI)
		if err == nil {
			if state != "" {
				q := u.Query()
				q.Set("state", state)
				u.RawQuery = q.Encode()
			}
			http.Redirect(w, r, u.String(), http.StatusFound)
			return
		}
	}

	view.SetFlash(w, "success", trMsg(r, h.cfg, "oidc.flash_logged_out"))
	http.Redirect(w, r, "/login", http.StatusSeeOther)
}
