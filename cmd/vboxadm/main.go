package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"time"

	"github.com/prometheus/client_golang/prometheus/promhttp"
	"github.com/dominikschulz/vboxadm-go/internal/auditlog"
	"github.com/dominikschulz/vboxadm-go/internal/authz"
	"github.com/dominikschulz/vboxadm-go/internal/config"
	"github.com/dominikschulz/vboxadm-go/internal/database"
	"github.com/dominikschulz/vboxadm-go/internal/http/handler"
	"github.com/dominikschulz/vboxadm-go/internal/http/middleware"
	"github.com/dominikschulz/vboxadm-go/internal/iputil"
	"github.com/dominikschulz/vboxadm-go/internal/oidc"
	"github.com/dominikschulz/vboxadm-go/internal/ratelimit"
	"github.com/dominikschulz/vboxadm-go/internal/session"
	"github.com/dominikschulz/vboxadm-go/internal/store"
	"github.com/dominikschulz/vboxadm-go/internal/view"
	"golang.org/x/crypto/acme/autocert"
)

func newHTTPServer(addr string, h http.Handler) *http.Server {
	return &http.Server{
		Addr:              addr,
		Handler:           h,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       60 * time.Second,
	}
}

func newManagementMux() *http.ServeMux {
	mgmtMux := http.NewServeMux()
	mgmtMux.Handle("/metrics", promhttp.Handler())
	mgmtMux.HandleFunc("/internal/dovecot/", func(w http.ResponseWriter, r *http.Request) {
		//nolint:gosec // %q quotes control characters and newlines safely
		log.Printf("WARNING: Received %q %q on server.management_addr (metrics-only); update Dovecot config (auth_policy_server_url / auth-vboxadm.lua) to use server.auth_addr", r.Method, r.URL.Path)
		http.NotFound(w, r)
	})
	return mgmtMux
}

func newAuthMux(dovecotHandler *handler.DovecotHandler) *http.ServeMux {
	authMux := http.NewServeMux()
	authMux.HandleFunc("/internal/dovecot/auth", dovecotHandler.Auth)
	authMux.HandleFunc("/internal/dovecot/user-check", dovecotHandler.UserCheck)
	authMux.HandleFunc("/internal/dovecot/auth-policy", dovecotHandler.AuthPolicy)
	authMux.HandleFunc("/internal/dovecot/auth-policy/", dovecotHandler.AuthPolicy)
	authMux.HandleFunc("/internal/dovecot/ratelimit-status", dovecotHandler.RateLimitStatus)
	authMux.HandleFunc("/internal/dovecot/ratelimit-reset", dovecotHandler.RateLimitReset)
	authMux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		//nolint:gosec // %q quotes control characters and newlines safely
		log.Printf("WARNING: Dovecot auth listener 404: method=%q path=%q", r.Method, r.URL.Path)
		http.NotFound(w, r)
	})
	return authMux
}

func checkNotRoot(uid, euid int) error {
	if uid == 0 || euid == 0 {
		//nolint:dupword // command example shows both the service user and binary name (vboxadm)
		return fmt.Errorf("refusing to start vboxadm as root (uid=%d, euid=%d); run as an unprivileged user (e.g. 'sudo -u vboxadm vboxadm ...' or via systemd)", uid, euid)
	}
	return nil
}

func main() {
	if err := run(); err != nil {
		log.Fatal(err)
	}
}

func run() error {
	noAuth := flag.Bool("no-auth", false, "Disable authentication middleware for development")
	configPath := flag.String("config", "", "Path to configuration file")
	flag.Parse()

	if err := checkNotRoot(os.Getuid(), os.Geteuid()); err != nil {
		return fmt.Errorf("SECURITY ERROR: %w", err)
	}

	cfg, err := config.FindAndLoad(*configPath)
	if err != nil {
		return fmt.Errorf("loading configuration: %w", err)
	}
	if err := cfg.IsValid(); err != nil {
		return fmt.Errorf("invalid configuration: %w", err)
	}

	az, err := authz.New(cfg)
	if err != nil {
		return fmt.Errorf("invalid CEL authorization configuration: %w", err)
	}

	session.SetCookieSecure(cfg.CookieSecure())
	session.SetEncryptionKey(cfg.Totp.EncryptionKey)
	view.SetFlashSigningKey(cfg.Totp.EncryptionKey)
	if cfg.Server.TrustedProxies != nil {
		if err := iputil.SetTrustedProxies(cfg.Server.TrustedProxies); err != nil {
			return fmt.Errorf("invalid server.trusted_proxies configuration: %w", err)
		}
	}

	csrfMiddleware, err := middleware.NewCSRFProtection(cfg.Server.TrustedOrigins)
	if err != nil {
		return fmt.Errorf("invalid server.trusted_origins configuration: %w", err)
	}

	db, err := database.InitDB(cfg)
	if err != nil {
		return fmt.Errorf("initializing database: %w", err)
	}
	defer db.Close()

	sqlStore, sqlStop := session.NewSQLStore(db)
	defer sqlStop()
	session.UseStore(sqlStore)

	dbmStop := database.StartDBMetrics(db, time.Hour)
	defer dbmStop()

	st := store.New(db)
	renderer, err := view.New(cfg)
	if err != nil {
		return fmt.Errorf("initializing template renderer: %w", err)
	}
	renderer.WithAuthorizer(az)
	logger := auditlog.NewWithStore(st)

	var oidcHandler *handler.OIDCHandler
	if cfg.OIDC.Enabled {
		signer, err := oidc.LoadOrGenerateSigner(cfg.OIDC.SigningKeyFile)
		if err != nil {
			return fmt.Errorf("initializing OIDC ES256 signing key: %w", err)
		}
		log.Printf("OIDC Identity Provider enabled (issuer=%s, kid=%s)", cfg.OIDC.Issuer, signer.KeyID())
		oidcHandler = handler.NewOIDCHandler(cfg, st, signer, renderer, logger)
	}

	// Periodic cleanup of short-lived WebAuthn ceremonies and OIDC codes/tokens.
	ephemeralStop := make(chan struct{})
	defer close(ephemeralStop)
	startEphemeralCleanup(st, ephemeralStop)

	authTracker := ratelimit.New(ratelimit.Options{})
	if err := startAuxServers(cfg, st, authTracker); err != nil {
		return err
	}

	mux := buildMainMux(cfg, st, renderer, logger, az, authTracker, oidcHandler, *noAuth)

	// Cookie-authenticated routes are wrapped in CrossOriginProtection; token-authenticated
	// OAuth back-channel endpoints (/oauth/token, /oauth/userinfo) do not use cookies.
	csrfProtected := csrfMiddleware(mux)
	csrfAware := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/oauth/token" || r.URL.Path == "/oauth/userinfo" {
			mux.ServeHTTP(w, r)
			return
		}
		csrfProtected.ServeHTTP(w, r)
	})
	protectedMux := middleware.SecurityHeadersWithConfig(cfg)(middleware.MaxBodyBytes(middleware.DefaultMaxBodyBytes)(csrfAware))
	instrumentedMux := middleware.Metrics(protectedMux)

	if cfg.TLS.Enabled {
		if cfg.TLS.Domain == "" {
			return errors.New("TLS is enabled but no domain is specified")
		}
		if cfg.TLS.CacheDir == "" {
			return errors.New("TLS is enabled but no TLS cache directory is specified")
		}
		log.Printf("Starting server on %s with TLS for domain %s", cfg.Server.Addr, cfg.TLS.Domain)
		m := &autocert.Manager{
			Cache:      autocert.DirCache(cfg.TLS.CacheDir),
			Prompt:     autocert.AcceptTOS,
			Email:      cfg.TLS.Email,
			HostPolicy: autocert.HostWhitelist(cfg.TLS.Domain),
		}
		server := newHTTPServer(cfg.Server.Addr, instrumentedMux)
		server.TLSConfig = m.TLSConfig()
		if err := server.ListenAndServeTLS("", ""); err != nil {
			return fmt.Errorf("starting TLS server: %w", err)
		}
		return nil
	}

	log.Printf("Starting server on %s", cfg.Server.Addr)
	server := newHTTPServer(cfg.Server.Addr, instrumentedMux)
	if err := server.ListenAndServe(); err != nil {
		return fmt.Errorf("starting server: %w", err)
	}
	return nil
}

func startEphemeralCleanup(st *store.SQLStore, stop <-chan struct{}) {
	go func() {
		ticker := time.NewTicker(15 * time.Minute)
		defer ticker.Stop()
		for {
			select {
			case <-ticker.C:
				ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
				_, _ = st.PurgeExpiredWebAuthnCeremonies(ctx)
				_, _ = st.PurgeExpiredOAuthRecords(ctx)
				cancel()
			case <-stop:
				return
			}
		}
	}()
}

func startAuxServers(cfg *config.Config, st *store.SQLStore, authTracker *ratelimit.Tracker) error {
	mgmtMux := newManagementMux()
	log.Printf("Starting management server on %s", cfg.Server.ManagementAddr)
	go func() {
		mgmtServer := newHTTPServer(cfg.Server.ManagementAddr, mgmtMux)
		if err := mgmtServer.ListenAndServe(); err != nil {
			log.Fatalf("Management server failed to start: %v", err)
		}
	}()

	dovecotHandler := handler.NewDovecotHandler(cfg, st, authTracker)
	authMux := newAuthMux(dovecotHandler)
	authAddr := cfg.AuthListenAddr()
	if err := config.ValidateLoopbackAddr(authAddr); err != nil {
		return fmt.Errorf("SECURITY ERROR: refusing to start internal auth server on non-loopback address: %w", err)
	}
	log.Printf("Starting internal auth server on %s", authAddr)
	go func() {
		authServer := newHTTPServer(authAddr, authMux)
		if err := authServer.ListenAndServe(); err != nil {
			log.Fatalf("Internal auth server failed to start: %v", err)
		}
	}()
	return nil
}

func buildMainMux(
	cfg *config.Config,
	st *store.SQLStore,
	renderer *view.TemplateRenderer,
	logger *auditlog.Logger,
	az *authz.Engine,
	authTracker *ratelimit.Tracker,
	oidcHandler *handler.OIDCHandler,
	noAuth bool,
) *http.ServeMux {
	domainsHandler := handler.NewDomainsHandler(cfg, st, renderer, logger).WithAuthorizer(az)
	mailboxesHandler := handler.NewMailboxesHandler(cfg, st, renderer, logger).WithAuthorizer(az)
	aliasesHandler := handler.NewAliasesHandler(cfg, st, renderer, logger).WithAuthorizer(az)
	domainAliasesHandler := handler.NewDomainAliasesHandler(cfg, st, renderer, logger).WithAuthorizer(az)
	tlsPoliciesHandler := handler.NewTLSPolicyHandler(st, renderer, logger).WithConfig(cfg).WithAuthorizer(az)
	trashHandler := handler.NewTrashHandler(st, renderer, logger).WithConfig(cfg).WithAuthorizer(az)
	authHandler := handler.NewAuthHandler(cfg, st, renderer, logger).WithAuthorizer(az).WithRateLimiter(authTracker)
	logHandler := handler.NewLogHandler(cfg, st, renderer).WithAuthorizer(az)
	langHandler := handler.NewLangHandler(cfg)
	vacationAssistantHandler := handler.NewVacationAssistantHandler(cfg)

	mux := http.NewServeMux()

	staticPath := filepath.Join(cfg.Web.StaticPrefix, "web", "static")
	staticFs := http.FileServer(http.Dir(staticPath))
	mux.Handle("/static/", http.StripPrefix("/static/", staticFs))

	authMiddleware := middleware.NewSessionAuth(st, cfg)
	if noAuth {
		log.Println("WARNING: Authentication is disabled via the -no-auth flag. Binding to localhost only.")
		authMiddleware = func(next http.HandlerFunc) http.HandlerFunc {
			return next
		}
		cfg.Server.Addr = "localhost:8080"
	}

	// --- Public Routes ---
	mux.HandleFunc("/lang", langHandler.SwitchLanguage)

	if oidcHandler != nil {
		mux.HandleFunc("/.well-known/openid-configuration", oidcHandler.Discovery)
		mux.HandleFunc("/oauth/jwks.json", oidcHandler.JWKS)
		mux.HandleFunc("/oauth/authorize", oidcHandler.Authorize)
		mux.HandleFunc("/oauth/token", oidcHandler.Token)
		mux.HandleFunc("/oauth/userinfo", oidcHandler.UserInfo)
		mux.HandleFunc("/oauth/logout", oidcHandler.Logout)
	}

	mux.HandleFunc("/login", func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			authHandler.LoginPost(w, r)
		} else {
			authHandler.LoginGet(w, r)
		}
	})
	mux.HandleFunc("/login/2fa", func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			authHandler.Verify2FAPost(w, r)
		} else {
			authHandler.Verify2FAGet(w, r)
		}
	})
	mux.HandleFunc("/login/2fa/webauthn/begin", authHandler.BeginWebAuthn2FALogin)
	mux.HandleFunc("/login/2fa/webauthn/finish", authHandler.FinishWebAuthn2FALogin)
	mux.HandleFunc("/login/passkey/begin", authHandler.BeginPasskeyLogin)
	mux.HandleFunc("/login/passkey/finish", authHandler.FinishPasskeyLogin)

	mux.HandleFunc("/logout", func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			authHandler.LogoutPost(w, r)
		} else {
			http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
		}
	})

	// --- Protected Routes ---
	mux.HandleFunc("/2fa/enroll", authMiddleware(authHandler.Enroll2FA))
	mux.HandleFunc("/security", authMiddleware(authHandler.Enroll2FA))
	mux.HandleFunc("/security/step-up", authMiddleware(authHandler.StepUpPost))
	mux.HandleFunc("/security/step-up/webauthn/begin", authMiddleware(authHandler.BeginWebAuthnStepUp))
	mux.HandleFunc("/security/step-up/webauthn/finish", authMiddleware(authHandler.FinishWebAuthnStepUp))
	mux.HandleFunc("/security/password", authMiddleware(authHandler.ChangePasswordPost))
	mux.HandleFunc("/security/recovery-codes/generate", authMiddleware(authHandler.GenerateRecoveryCodesPost))
	mux.HandleFunc("/security/app-passwords/new", authMiddleware(authHandler.CreateAppPasswordPost))
	mux.HandleFunc("/security/app-passwords/revoke/{id}", authMiddleware(authHandler.RevokeAppPasswordPost))
	mux.HandleFunc("/security/sessions/revoke/{hash}", authMiddleware(authHandler.RevokeSessionPost))
	mux.HandleFunc("/security/sessions/revoke-others", authMiddleware(authHandler.RevokeOtherSessionsPost))
	mux.HandleFunc("/webauthn/register/begin", authMiddleware(authHandler.BeginWebAuthnRegistration))
	mux.HandleFunc("/webauthn/register/finish", authMiddleware(authHandler.FinishWebAuthnRegistration))
	mux.HandleFunc("/webauthn/credentials/delete/{id}", authMiddleware(authHandler.DeleteWebAuthnCredential))
	mux.HandleFunc("/api/vacation/draft", authMiddleware(vacationAssistantHandler.Draft))

	mux.HandleFunc("/changelog", authMiddleware(logHandler.ViewLog))

	mux.HandleFunc("/domains", authMiddleware(domainsHandler.Domains))
	mux.HandleFunc("/domains/new", authMiddleware(domainsHandler.CreateDomain))
	mux.HandleFunc("/domains/edit/{id}", authMiddleware(domainsHandler.EditDomain))
	mux.HandleFunc("/domains/delete/{id}", authMiddleware(domainsHandler.DeleteDomain))
	mux.HandleFunc("/domains/dns-check/{id}", authMiddleware(domainsHandler.CheckDomainDNS))

	mux.HandleFunc("/mailboxes", authMiddleware(mailboxesHandler.Mailboxes))
	mux.HandleFunc("/mailboxes/new", authMiddleware(mailboxesHandler.CreateMailbox))
	mux.HandleFunc("/mailboxes/edit/{id}", authMiddleware(mailboxesHandler.EditMailbox))
	mux.HandleFunc("/mailboxes/delete/{id}", authMiddleware(mailboxesHandler.DeleteMailbox))
	mux.HandleFunc("/mailboxes/reset-2fa/{id}", authMiddleware(mailboxesHandler.Reset2FA))
	mux.HandleFunc("/mailboxes/revoke-app-passwords/{id}", authMiddleware(mailboxesHandler.RevokeAppPasswords))

	mux.HandleFunc("/aliases", authMiddleware(aliasesHandler.Aliases))
	mux.HandleFunc("/aliases/new", authMiddleware(aliasesHandler.CreateAlias))
	mux.HandleFunc("/aliases/edit/{id}", authMiddleware(aliasesHandler.EditAlias))
	mux.HandleFunc("/aliases/delete/{id}", authMiddleware(aliasesHandler.DeleteAlias))

	mux.HandleFunc("/domain-aliases", authMiddleware(domainAliasesHandler.List))
	mux.HandleFunc("/domain-aliases/new", authMiddleware(domainAliasesHandler.Create))
	mux.HandleFunc("/domain-aliases/edit/{id}", authMiddleware(domainAliasesHandler.Edit))
	mux.HandleFunc("/domain-aliases/delete/{id}", authMiddleware(domainAliasesHandler.Delete))

	mux.HandleFunc("/tlspolicies", authMiddleware(tlsPoliciesHandler.Policies))
	mux.HandleFunc("/tlspolicies/new", authMiddleware(tlsPoliciesHandler.CreatePolicy))
	mux.HandleFunc("/tlspolicies/edit/{domain}", authMiddleware(tlsPoliciesHandler.EditPolicy))
	mux.HandleFunc("/tlspolicies/delete/{domain}", authMiddleware(tlsPoliciesHandler.DeletePolicy))

	mux.HandleFunc("/trash", authMiddleware(trashHandler.Trash))
	mux.HandleFunc("/trash/domains/restore/{id}", authMiddleware(trashHandler.RestoreDomain))
	mux.HandleFunc("/trash/domains/purge/{id}", authMiddleware(trashHandler.PurgeDomain))
	mux.HandleFunc("/trash/mailboxes/restore/{id}", authMiddleware(trashHandler.RestoreMailbox))
	mux.HandleFunc("/trash/mailboxes/purge/{id}", authMiddleware(trashHandler.PurgeMailbox))

	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/" {
			if c, err := r.Cookie(session.CookieName); err == nil {
				if sess, ok := session.Get(c.Value); ok {
					http.Redirect(w, r, az.LandingURL(sess), http.StatusFound)
					return
				}
			}
			http.Redirect(w, r, "/domains", http.StatusFound)
		} else {
			http.NotFound(w, r)
		}
	})
	return mux
}
