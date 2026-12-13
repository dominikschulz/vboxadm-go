# AGENTS.md: `vboxadm-go` Project Context

This document outlines the architecture, conventions, security invariants, and testing requirements for `vboxadm-go`.

## 1. Project Overview

* **Project Name:** `vboxadm-go`
* **Purpose:** A modern Go rewrite of the legacy Perl 5 `VBoxAdm` mail server administration tool.
* **Scope:** Manages virtual mail domains, domain aliases, mailboxes, aliases, TLS policies, vacation auto-responders, soft-delete trash/cleanup, audit logs, 2FA (TOTP + WebAuthn/Passkeys), Application Passwords, Dovecot HTTP authentication/auth_policy, and a lightweight ES256 + PKCE OIDC Identity Provider.

## 2. Core Principles & Constraints

* **Backend:** Go (`go.mod` specifies Go 1.27), prioritizing the standard library.
* **Frontend:** Server-Side Rendered (SSR) HTML5 (`html/template`, `.html` suffix in `web/templates/`), pure CSS3 (`web/static/css/`), and vanilla ES6+ JavaScript (`web/static/js/`).
  * **No third-party JS or CSS frameworks** (no React, Vue, jQuery, HTMX, Bootstrap, Tailwind).
  * **Strict CSP:** No inline `<script>`, no inline event handlers (`onclick=`, etc.), and no inline `style=` attributes.
* **Database:** MariaDB / MySQL only via `database/sql` + `github.com/go-sql-driver/mysql`. **No ORM** — all queries live in `internal/store/` using parameterized `?` placeholders and UTC timestamps.
* **Configuration:** Single YAML file (`config.yml`, template in `config.example.yml`).

## 3. Binaries & Directory Structure

```text
vboxadm-go/
├── cmd/
│   ├── vboxadm/          # Main web UI, OIDC IdP, and management/Dovecot HTTP server
│   ├── cli/              # Admin CLI: bootstrap, migrate, migrate-from-legacy, recover-password, import, generate-key, ensure-key
│   ├── vacation/         # Postfix pipe binary for RFC 3834 vacation auto-replies
│   ├── cleanup/          # Cron/systemd timer binary for orphaned maildir & DB retention cleanup
│   ├── autodiscovery/    # Standalone Mozilla Autoconfig & Microsoft Autodiscover XML server
│   └── query-tester/     # Integration test runner validating Postfix/Dovecot SQL queries against MariaDB
├── internal/
│   ├── auditlog/         # Structured DB audit logging with JSON diffs
│   ├── authz/            # CEL-based RBAC/ABAC policy engine
│   ├── cleanup/          # Orphaned maildir & soft-delete/log/vacation retention cleaner
│   ├── config/           # YAML config loader, validation, and MySQL DSN builder
│   ├── crypto/           # AES-256-GCM encryption (TOTP secrets) and Argon2id hashing
│   ├── database/         # DB pool setup and golang-migrate schema verification/execution
│   ├── dnshealth/        # On-demand MX, SPF, DMARC, MTA-STS, TLS-RPT, DANE/TLSA checker
│   ├── http/handler/     # HTTP handlers (CRUDL, auth, 2FA, WebAuthn, security portal, OIDC, Dovecot, vacation AI)
│   ├── http/middleware/  # Session auth, security headers/CSP, MaxBodyBytes, CrossOriginProtection CSRF, Prometheus metrics
│   ├── i18n/             # English & German localization
│   ├── iputil/           # Trusted-proxy-aware client IP extraction
│   ├── model/            # Core structs and domain/local_part validators
│   ├── oidc/             # ES256 JWT signer/verifier, JWKS, PKCE S256, client secret verification
│   ├── passwordpolicy/   # Configurable password strength validation
│   ├── ratelimit/        # Dual-axis (IP + account) brute-force tracker with progressive backoff & tarpit
│   ├── session/          # SQL-backed & in-memory session stores (SHA-256 hashed tokens, step-up, pre-2FA)
│   ├── store/            # Parameterized SQL data access layer
│   └── view/             # html/template renderer, buffered responses, HMAC-signed flash cookies
├── sql/migrations/       # Numbered golang-migrate .up.sql / .down.sql pairs
├── docs/                 # Example Postfix, Dovecot (Lua & SQL), Nginx, Systemd, and Debian packaging files
└── web/                  # Static assets and HTML templates
```

## 4. Security Architecture & Invariants

* **Authentication:** SQL-backed session cookies (SHA-256 hashed tokens in DB, `HttpOnly`, `Secure`, `SameSite=Lax`), Argon2id password hashing (with transparent rehash from legacy schemes), TOTP 2FA with replay protection (`last_used_step`) and single-use recovery codes, FIDO2/WebAuthn Passkeys, configurable mandatory 2FA policies, and 5-minute step-up re-authentication for sensitive actions.
* **Authorization:** CEL policy engine (`internal/authz/`) supporting `is_site_admin`, `is_domain_admin`, multi-domain admins, custom role bindings, and custom allow/deny rules.
* **CSRF & Headers:** Go stdlib `http.NewCrossOriginProtection()` wraps all cookie-authenticated routes; strict `Content-Security-Policy`, `X-Frame-Options: DENY`, `Referrer-Policy: same-origin`, `Cache-Control: no-store`, and HSTS when TLS or `cookie_secure` is enabled.
* **Dovecot Integration:** Isolated localhost-only `server.auth_addr` (default `127.0.0.1:9091`, loopback enforced at startup) serves Bearer-authenticated `/internal/dovecot/{auth,user-check,auth-policy,ratelimit-reset}` endpoints, separated from `server.management_addr` (Prometheus `/metrics`), enforcing Application Passwords whenever 2FA is active and sharing the dual-axis rate limiter with web logins.
* **OIDC Identity Provider:** Embedded ES256 + mandatory PKCE `S256` OIDC IdP (`/.well-known/openid-configuration`, `/oauth/{jwks.json,authorize,token,userinfo,logout}`) with SHA-256 hashed codes/tokens.
* **Sensitive Data:** Password hashes, TOTP secrets, recovery code hashes, WebAuthn keys, and OAuth tokens are tagged `json:"-"` and must never be rendered in HTML, APIs, or logs.

## 5. Database Migrations

* Managed via `github.com/golang-migrate/migrate/v4` using paired `NNNN_description.{up,down}.sql` files in `sql/migrations/`.
* Migrations can be applied via `vboxadm-cli migrate` (recommended before startup) or via `database.auto_migrate: true`. When `auto_migrate: false`, `vboxadm` verifies the DB schema version matches the latest migration file and aborts on mismatch or dirty state.

## 6. Testing & Verification

* After Go code changes, run:
  ```sh
  go vet ./...
  go test ./...
  ```
* After SQL query or migration changes, run (requires Docker):
  ```sh
  go run cmd/query-tester/main.go
  ```
* After documentation changes, run:
  ```sh
  ./scripts/check-docs.sh
  ```
