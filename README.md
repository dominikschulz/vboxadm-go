# VBoxAdm-Go

A modern, secure, and performant rewrite of the classic VBoxAdm mail server administration tool in Go.

[![Go Reference](https://pkg.go.dev/badge/github.com/dominikschulz/vboxadm-go.svg)](https://pkg.go.dev/github.com/dominikschulz/vboxadm-go)

VBoxAdm-Go is a web-based administration tool for mail servers, designed to manage mailboxes, domains, aliases, and vacation auto-responders. It is a complete rewrite of the original Perl application, built with modern technologies and best practices.

## Features

* **Clean and Simple:** A clean database schema and a simple, server-rendered HTML5 interface with no bloated frameworks.
* **Performant and Efficient:** Written in Go for low resource usage and high performance.
* **Secure:** Developed with security in mind: Argon2id password hashing, SHA-256 hashed sessions with real-time revocation, step-up re-authentication, TOTP 2FA (with replay protection & single-use recovery codes), FIDO2/WebAuthn Passkeys, configurable mandatory 2FA policies, dual-axis IP + account brute-force protection, and scoped mail-client Application Passwords.
* **Built-in OIDC SSO Provider:** Lightweight stdlib ES256 + PKCE S256 OpenID Connect Identity Provider (`/.well-known/openid-configuration`, `/oauth/*`) for companion webmail deployments alongside a unified self-service `/security` portal.
* **Domain DNS Health Checker:** Admin-only on-demand DNS security inspection for MX, SPF, DMARC, MTA-STS, TLS-RPT, and DANE/TLSA records.
* **Easy to Deploy:** Deploy with Docker or Systemd. The application is designed for multi-instance capabilities, allowing for zero-downtime updates.
* **Observable:** Includes Prometheus metrics for monitoring and audit logging for security.
* **Modern Technologies:** Utilizes HTML5, CSS3, and minimal JavaScript, avoiding complex frameworks.

## Getting Started

At its core VBoxAdm is an SQL schema with a set of supplied queries for Dovecot and Postfix to manage mailboxes in a relational database.
Due to the relative simplicity of deploying a MariaDB instance we are avoiding the overhead of supporting different RDBMS, but we might support popular RDBMS like PostgreSQL in the future.

On top of this core, this application implements a web frontend to allow admins to manage their users and users to change their passwords and vacation auto-responders. Users can also use the companion Webmail app (such as Roundcube) to access their mailboxes from the browser.

Using this application properly requires setting up the application and database, and then correctly configuring Postfix and Dovecot to use the database.

### Prerequisites

* Go 1.27 or later
* MariaDB 10.0 or later
* Docker (for containerized deployment)
* Postfix
* Dovecot 2.x
* Debian, Ubuntu or derivatives (for systemd deployment)
* Rspamd (optional, recommended for spam filtering)

There is no reason this application would not work on other distributions, but the only documented and tested setup is on Debian-based systems.

### Installation

We recommend using our `deb` packages which contain all binaries. You can deploy the web application in Docker (or any other container runtime as well as Kubernetes), but you will still need the other binaries on your mailserver host. This guide will cover the `deb` setup.

**Important:** This guide assumes that the mailserver is currently not serving live traffic. A live migration will require more careful planning.

1. **Clone the repository:**

    ```sh
    git clone https://github.com/dominikschulz/vboxadm-go.git
    cd vboxadm-go
    ```

2. **Build the package:**

    ```sh
    goreleaser release --snapshot --clean
    ```

3. **Install the package on your mailserver:**

    ```sh
    dpkg -i /path/to/vboxadm.deb
    ```

4. **Install other components:**

    Feel free to install only what you need, but a typical setup will need these packages as well:

    ```sh
    apt install postfix dovecot-imapd mariadb-server nginx rspamd
    ```

### Setup

1. **Initialize the database and create an admin user:**

    ```sh
    mariadb -h127.0.0.1 -uroot -e "CREATE DATABASE vboxadm;"
    mariadb -h127.0.0.1 -uroot -e "GRANT ALL ON vboxadm.* TO 'vboxadm'@'localhost' IDENTIFIED BY 'CHANGEME';"
    ```

    Note: If all components run on the same system / containers you should use `@'localhost'`. Otherwise you might need to change that.

    Then make the necessary changes to `/etc/vboxadm/config.yml`. At least make sure that the settings in the database section are correct.

    Once that is done run `bootstrap` to initialize the Database and create your first site admin.

    ```sh
    vboxadm-cli bootstrap
    ```

    Now we should set up access for the applications following the principle of least access.

    ```sh
    mariadb -h127.0.0.1 -uroot -e "GRANT SELECT ON vboxadm.* TO 'postfix'@'localhost' IDENTIFIED BY 'CHANGEME';"
    mariadb -h127.0.0.1 -uroot -e "GRANT SELECT ON vboxadm.mailboxes TO 'dovecot'@'localhost' IDENTIFIED BY 'CHANGEME';"
    mariadb -h127.0.0.1 -uroot -e "GRANT SELECT ON vboxadm.domains TO 'dovecot'@'localhost' IDENTIFIED BY 'CHANGEME';"
    mariadb -h127.0.0.1 -uroot -e "GRANT SELECT, INSERT, UPDATE, DELETE ON vboxadm.mailbox_quota_usage TO 'dovecot'@'localhost';"
    ```

2. **Prepare filesystem and users**

    The mailboxes will be stored under a "virtual" home directory owned by a dedicated user and group.

    *Note: The `deb` package automatically creates the `vboxadm` user and group for the web application.*

    You need to create the user for mail storage (e.g., `vmail`).

    ```sh
    mkdir -p /srv/vmail
    adduser --system --group --no-create-home --home /srv/vmail --gecos "VBoxAdm Mailbox owner" --disabled-password --disabled-login vmail
    chown -R vmail:vmail /srv/vmail
    ```

    Please note the GID and UID of this new user. You will need them below.

3. **Setup Dovecot (Step-by-Step)**

    VBoxAdm-Go supports two Dovecot authentication modes:

    * **Option A (Recommended): Lua HTTP Auth + Master User + `auth_policy`** — Delegates authentication over loopback HTTP to `vboxadm`'s isolated localhost-only `server.auth_addr` listener (`/internal/dovecot/auth`, `/internal/dovecot/user-check`, `/internal/dovecot/auth-policy`). Strictly blocks main passwords on IMAP/POP3/SMTP whenever a mailbox has active 2FA (TOTP or Passkeys), enforces Application Password protocol scopes and IP/CIDR allowlists, records `last_used_at`/`last_used_ip`, transparently upgrades legacy password hashes to Argon2id, supports Dovecot Master Users for OIDC Webmail SSO, and shares the dual-axis brute-force rate limiter between web login and mail protocols.
    * **Option B (Low-Dependency Alternative): Pure SQL Chained `passdb`** — Uses two SQL `passdb` queries directly against MariaDB without HTTP calls or Lua. Enforces App Passwords and 2FA blocking, with documented trade-offs below.

    #### Option A: Lua HTTP Auth + Master User + `auth_policy` (Recommended)

    **Step 3.1 — Install Dovecot packages**

    `auth-vboxadm.lua` uses Dovecot's built-in `dovecot.http.client` and requires **no external Lua HTTP or JSON libraries** — only Dovecot's Lua plugin package:

    ```sh
    apt install dovecot-imapd dovecot-lmtpd dovecot-lua
    ```

    **Step 3.2 — Generate secrets and enable the Dovecot API in `/etc/vboxadm/config.yml`**

    Generate two independent 256-bit random secrets (one for the Bearer token, one for Dovecot's `auth_policy_hash_nonce`):

    ```sh
    openssl rand -hex 32   # -> dovecot.auth_token
    openssl rand -hex 32   # -> auth_policy_hash_nonce
    ```

    Check the UID/GID of your `vmail` user (`id vmail`, e.g. `150`), then configure `server.auth_addr` (strictly localhost-only, enforced at startup; separate from `server.management_addr` which serves `/metrics`) and `dovecot:` in `/etc/vboxadm/config.yml`:

    ```yaml
    server:
      addr: "127.0.0.1:8080"
      management_addr: "127.0.0.1:9090"
      auth_addr: "127.0.0.1:9091"

    dovecot:
      enabled: true
      auth_token: "<DOVECOT_AUTH_TOKEN>"
      mail_home_format: "/srv/vmail/mailboxes/%d/%n"
      mail_uid: 150
      mail_gid: 150
    ```

    Restart `vboxadm` after updating `config.yml` (`systemctl restart vboxadm`). Note that `mail_home_format` should match your Dovecot `mail_home` path.

    **Step 3.3 — Install `/etc/dovecot/auth-vboxadm.lua`**

    Copy [docs/dovecot/auth-vboxadm.lua](docs/dovecot/auth-vboxadm.lua) into `/etc/dovecot/`, replace `VBOXADM_BASE_URL` (if not `http://127.0.0.1:9091`) and `VBOXADM_AUTH_TOKEN`, and restrict permissions so only Dovecot can read the token:

    ```sh
    install -o dovecot -g dovecot -m 0600 docs/dovecot/auth-vboxadm.lua /etc/dovecot/auth-vboxadm.lua
    # Edit /etc/dovecot/auth-vboxadm.lua and set VBOXADM_AUTH_TOKEN to match config.yml
    ```

    **Step 3.4 — Configure a Dovecot Master User (optional, required for OIDC Webmail SSO)**

    If a companion webmail app authenticates users via VBoxAdm OIDC SSO and connects to IMAP on their behalf without ever seeing their mailbox password, create a dedicated Master User file:

    ```sh
    MASTER_HASH="$(doveadm pw -s ARGON2ID)"
    printf 'webmail_master:%s\n' "$MASTER_HASH" | install -o dovecot -g dovecot -m 0600 /dev/stdin /etc/dovecot/master-users
    ```

    With `auth_master_user_separator = *`, Webmail logs in as `user@example.com*webmail_master` using the master password. Dovecot verifies the master password against `/etc/dovecot/master-users` and then calls `auth_passdb_lookup` (`POST /internal/dovecot/user-check`) in `auth-vboxadm.lua` to confirm `user@example.com` exists and is active.

    **Step 3.5 — Configure Dovecot (`passdb`, `userdb`, `auth_policy`)**

    Choose the snippet matching your Dovecot version:

    * **Dovecot 2.3** (full reference: [docs/dovecot/dovecot.conf](docs/dovecot/dovecot.conf)):

      ```conf
      disable_plaintext_auth = yes
      auth_mechanisms = plain login

      # Master User logins (username format: user@example.com*webmail_master)
      auth_master_user_separator = *

      passdb {
          driver = passwd-file
          master = yes
          pass = yes
          args = /etc/dovecot/master-users
      }

      passdb {
          driver = lua
          args = file=/etc/dovecot/auth-vboxadm.lua blocking=yes
      }

      auth_policy_server_url = http://127.0.0.1:9091/internal/dovecot/auth-policy
      auth_policy_server_api_header = Authorization: Bearer <DOVECOT_AUTH_TOKEN>
      auth_policy_server_timeout_msecs = 2000
      auth_policy_hash_nonce = <AUTH_POLICY_HASH_NONCE>
      auth_policy_request_attributes = login=%{requested_username} remote=%{rip} service=%{service}
      auth_policy_reject_on_fail = no

      userdb {
          driver = prefetch
      }
      userdb {
          driver = static
          args = uid=vmail gid=vmail home=/srv/vmail/mailboxes/%d/%n
      }

      first_valid_uid = 150
      mail_uid = vmail
      mail_gid = vmail
      mail_privileged_group = vmail
      mail_home = /srv/vmail/mailboxes/%d/%n
      mail_location = maildir:~/Maildir
      ```

    * **Dovecot 2.4** (full reference: [docs/dovecot/dovecot-2.4.conf](docs/dovecot/dovecot-2.4.conf)):

      ```conf
      dovecot_config_version = 2.4.0
      dovecot_storage_version = 2.4.0

      auth_allow_cleartext = no
      auth_mechanisms = plain login
      auth_master_user_separator = *

      passdb master-users {
          driver = passwd-file
          master = yes
          passwd_file_path = /etc/dovecot/master-users
          result_success = continue
      }

      passdb vboxadm-lua {
          driver = lua
          lua_file = /etc/dovecot/auth-vboxadm.lua
          blocking = yes
      }

      auth_policy_server_url = http://127.0.0.1:9091/internal/dovecot/auth-policy
      auth_policy_server_api_header = Authorization: Bearer <DOVECOT_AUTH_TOKEN>
      auth_policy_server_timeout = 2s
      auth_policy_hash_nonce = <AUTH_POLICY_HASH_NONCE>
      auth_policy_request_attributes = login=%{user} remote=%{remote_ip} service=%{protocol}
      auth_policy_reject_on_fail = no

      userdb prefetch {
          driver = prefetch
      }
      userdb static-fallback {
          driver = static
          fields {
              uid = vmail
              gid = vmail
              home = /srv/vmail/mailboxes/%{user | domain}/%{user | username}
          }
      }

      first_valid_uid = 150
      mail_uid = vmail
      mail_gid = vmail
      mail_privileged_group = vmail
      mail_driver = maildir
      mail_home = /srv/vmail/mailboxes/%{user | domain}/%{user | username}
      mail_path = ~/Maildir
      ```

    Ensure `first_valid_uid` matches the UID of `vmail` (or lower). If Postfix uses Dovecot SASL (`smtpd_sasl_type = dovecot`, `smtpd_sasl_path = private/auth`), SMTP submission automatically goes through `auth-vboxadm.lua` with `service = "smtp"` and enforces `smtp` Application Password scopes and 2FA blocking as well.

    **Step 3.6 — Verify Dovecot integration**

    ```sh
    # 1. Validate Dovecot syntax and reload
    doveconf -n >/dev/null && systemctl reload dovecot

    # 2. Verify vboxadm internal auth endpoints directly
    curl -sS -X POST http://127.0.0.1:9091/internal/dovecot/auth \
      -H "Authorization: Bearer <DOVECOT_AUTH_TOKEN>" \
      -H "Content-Type: application/json" \
      -d '{"user":"user@example.com","password":"<PASSWORD_OR_APP_PASSWORD>","service":"imap","rip":"127.0.0.1"}'

    curl -sS -X POST http://127.0.0.1:9091/internal/dovecot/user-check \
      -H "Authorization: Bearer <DOVECOT_AUTH_TOKEN>" \
      -H "Content-Type: application/json" \
      -d '{"user":"user@example.com","service":"imap"}'

    # 3. Test authentication through Dovecot
    doveadm auth test -x service=imap user@example.com  # main password (or app_... once 2FA is active)
    doveadm auth test 'user@example.com*webmail_master' # Master User login
    ```

    Once `user@example.com` enables TOTP or a Passkey in `/security`, confirm that `doveadm auth test -x service=imap user@example.com` **rejects** the main account password and **accepts** an Application Password (`app_...`) scoped to `imap`. Note that `-x service=imap` (or `smtp`/`pop3`) is required when testing Application Passwords because `doveadm auth test` defaults to `service=doveadm`, which scoped Application Passwords intentionally reject (if the App Password also restricts Allowed CIDRs, pass `-x rip=<allowed-ip>` as well).

    **Step 3.7 — Real-Time Mailbox Quota Usage (`quota_clone`, optional)**

    To display real-time storage usage and progress bars in the VBoxAdm UI (mailboxes list and mailbox edit/self-service form), enable Dovecot's built-in `quota_clone` plugin so Dovecot mirrors each user's current bytes and message count into `vboxadm.mailbox_quota_usage` on every delivery or expunge. Dovecot continues enforcing quota locally via `count` (fast and resilient even if MariaDB is temporarily unavailable).

    1. Ensure `dovecot-mysql` is installed and grant the `dovecot` SQL user write access to `mailbox_quota_usage` only:
       ```sh
       apt install dovecot-mysql
       mariadb -h127.0.0.1 -uroot -e "GRANT SELECT, INSERT, UPDATE, DELETE ON vboxadm.mailbox_quota_usage TO 'dovecot'@'localhost';"
       ```
    2. Configure `quota_clone` for your Dovecot version:
       * **Dovecot 2.3:** Install [docs/dovecot/dovecot-dict-sql.conf](docs/dovecot/dovecot-dict-sql.conf) to `/etc/dovecot/dovecot-dict-sql.conf` (`0600 dovecot:dovecot`, with your `dovecot` DB credentials) and enable `quota` + `quota_clone` in `dovecot.conf` (see [docs/dovecot/dovecot.conf](docs/dovecot/dovecot.conf)):
         ```ini
         mail_plugins = $mail_plugins quota quota_clone

         dict {
             quotaclone = mysql:/etc/dovecot/dovecot-dict-sql.conf
         }

         plugin {
             quota = count:User quota
             quota_vsizes = yes
             quota_clone_dict = proxy::quotaclone
             quota_exceeded_message = User %u has exhausted allowed storage space.
         }
         ```
       * **Dovecot 2.4:** Use the native `quota`, `dict_server`, and `quota_clone_dict = proxy::quotaclone` blocks in [docs/dovecot/dovecot-2.4.conf](docs/dovecot/dovecot-2.4.conf).
    3. Reload Dovecot and backfill existing mailboxes once:
       ```sh
       doveconf -n >/dev/null && systemctl reload dovecot
       doveadm quota recalc -A
       ```
    4. Verify rows are populated in `mailbox_quota_usage`:
       ```sh
       mariadb -h127.0.0.1 -uroot vboxadm -e "SELECT username, bytes, messages, updated_at FROM mailbox_quota_usage LIMIT 10;"
       ```
       Mailboxes without a row yet continue to render their configured quota limit normally until Dovecot reports usage.

    #### Option B: Pure SQL Chained `passdb` (Low-Dependency Alternative)

    Use this only if you cannot install `dovecot-lua` or reach `vboxadm`'s management port from Dovecot. See [docs/dovecot/dovecot-sql-app-passwords.conf](docs/dovecot/dovecot-sql-app-passwords.conf) (or [docs/dovecot/dovecot-sql.conf](docs/dovecot/dovecot-sql.conf) for legacy setups without 2FA/App Passwords).

    1. Grant the `dovecot` SQL user `SELECT` on the extra tables:
       ```sh
       mariadb -h127.0.0.1 -uroot -e "
         GRANT SELECT ON vboxadm.app_passwords TO 'dovecot'@'localhost';
         GRANT SELECT ON vboxadm.totp_secrets TO 'dovecot'@'localhost';
         GRANT SELECT ON vboxadm.webauthn_credentials TO 'dovecot'@'localhost';
       "
       ```
    2. Split the two queries in [docs/dovecot/dovecot-sql-app-passwords.conf](docs/dovecot/dovecot-sql-app-passwords.conf) into `/etc/dovecot/dovecot-sql-app-passwords.conf` (`password_query`) and `/etc/dovecot/dovecot-sql-main-no-2fa.conf` (using `fallback_password_query` renamed to `password_query`), both `0600 dovecot:dovecot`, and chain them in `dovecot.conf`:
       ```conf
       passdb {
           driver = sql
           args = /etc/dovecot/dovecot-sql-app-passwords.conf
           result_success = return-ok
           result_failure = continue
       }
       passdb {
           driver = sql
           args = /etc/dovecot/dovecot-sql-main-no-2fa.conf
       }
       ```
    3. **Important trade-offs:** Pure SQL interpolates `LEFT('%w', 12)` into SQL (ensure MariaDB `general_log`, `slow_query_log`, and SQL audit logging are disabled so candidate passwords are never logged), does not update `last_used_at`/`last_used_ip`, does not check `allowed_cidrs`, and does not transparently upgrade legacy password hashes to Argon2id.

4. **Setup Postfix**

    First create `/etc/postfix/sql`, restrict it to root and copy our SQL query maps over.

    ```sh
    mkdir /etc/postfix/sql
    chown root:root /etc/postfix/sql
    chmod 0700 /etc/postfix/sql
    cp docs/postfix/sql/*.cf /etc/postfix/sql/
    ```

    Then adjust `/etc/postfix/master.cf`. Include the `submission` transport, `submission-header-cleanup`, `dovecot` transport, and the `vacation` transport. You can copy these snippets from the [example config](docs/postfix/master.cf).

    Ensure other necessary maps exist:

    ```sh
    cp docs/postfix/{postscreen_access,submission_header_cleanup,transport,without_ptr} /etc/postfix/
    ```

    **Important:** To enable the vacation auto-responder, you must add the transport mapping for the autoreply domain to `/etc/postfix/transport`:

    ```text
    autoreply.domain.tld vacation:
    ```

    Then run `postmap /etc/postfix/transport`.

    Lastly, adjust settings in `main.cf`. Below is the minimal list of settings to check and adjust.

    ```conf
    myhostname = CHANGEMYHOSTNAME.EXAMPLE.COM
    smtpd_tls_cert_file=/etc/letsencrypt/certificates/HOSTNAME.crt
    smtpd_tls_key_file=/etc/letsencrypt/certificates/HOSTNAME.key
    smtpd_tls_dh1024_param_file = /path/to/dhparam
    virtual_transport = lmtp:unix:private/dovecot-lmtp
    virtual_uid_maps = static:150
    virtual_gid_maps = static:150
    
    # Access restrictions (Ensure valid recipients and security)
    smtpd_recipient_restrictions = 
            check_recipient_access proxy:mysql:/etc/postfix/sql/recipient-access.cf,
            reject_unauth_destination
            
    postscreen_access_list = permit_mynetworks,
                             cidr:/etc/postfix/postscreen_access
                             
    virtual_alias_maps =
            proxy:mysql:/etc/postfix/sql/virtual_alias_maps_combined.cf,
            proxy:mysql:/etc/postfix/sql/virtual_alias_maps.cf,
            proxy:mysql:/etc/postfix/sql/virtual_alias_domain_maps.cf,
            proxy:mysql:/etc/postfix/sql/virtual_alias_domain_mailbox_maps.cf,
            proxy:mysql:/etc/postfix/sql/virtual_vacation_alias_maps.cf
            
    virtual_mailbox_maps =
            proxy:mysql:/etc/postfix/sql/virtual_mailbox_maps.cf
            
    virtual_mailbox_domains = 
            proxy:mysql:/etc/postfix/sql/virtual_domain_maps.cf,
            proxy:mysql:/etc/postfix/sql/virtual_domain_alias_maps.cf
            
    local_recipient_maps = $virtual_mailbox_maps
    transport_maps = btree:/etc/postfix/transport
    proxy_read_maps =
        $local_recipient_maps
        $mydestination
        $virtual_alias_maps
        $virtual_alias_domains
        $virtual_mailbox_maps
        $virtual_mailbox_domains
        $relay_recipient_maps
        $relay_domains
        $canonical_maps
        $sender_canonical_maps
        $recipient_canonical_maps
        $relocated_maps
        $transport_maps
        $mynetworks
        $smtpd_sender_login_maps
        proxy:mysql:/etc/postfix/sql/sender-login-maps.cf
        proxy:mysql:/etc/postfix/sql/recipient-access.cf
        proxy:mysql:/etc/postfix/sql/tls-policy.cf
    ```

    We highly recommend setting `soft_bounce = yes` during validation. Remember to change it to `no` once confident.

5. **Setup nginx (Reverse Proxy)**

    Most setups put a TLS-terminating reverse proxy in front of `vboxadm`. We provide an example [nginx config snippet](docs/nginx/vboxadm.conf) (installed at `/etc/nginx/sites-available/vboxadm.conf` by the `deb` package). Adjust `server_name` and TLS certificate paths, and ensure your proxy forwards the client IP and protocol headers:

    ```nginx
    proxy_set_header Host $host;
    proxy_set_header X-Real-IP $remote_addr;
    proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
    proxy_set_header X-Forwarded-Proto $scheme;
    ```

    In `/etc/vboxadm/config.yml`, keep `server.trusted_proxies` restricted to your reverse proxy IP/CIDR (defaults to `127.0.0.0/8` and `::1/128`), keep `auth.cookie_secure: true`, and **never** proxy `server.management_addr` (`:9090`, `/metrics`) or `server.auth_addr` (`127.0.0.1:9091`, `/internal/dovecot/*`) to the public internet.

6. **Setup OIDC Identity Provider (SSO for Webmail) & Security Portal (Step-by-Step)**

    VBoxAdm-Go embeds a lightweight OpenID Connect (OIDC) / OAuth 2.0 Identity Provider signed with **ES256** (ECDSA P-256) and requiring **PKCE (`S256`)**, plus a unified self-service security portal at `/security` (`/2fa/enroll` is kept as an alias) where mailbox users manage passwords, TOTP + recovery codes, Passkeys, Application Passwords, and active sessions.

    **Step 6.1 — Enable self-service auth, Passkeys, and 2FA policy in `/etc/vboxadm/config.yml`**

    ```yaml
    auth:
      enable_regular_users: true
      enable_totp: true
      cookie_secure: true
      # "off", "site_admins", "admins", or "all" (can also be toggled per-domain in /domains or via require_2fa_cel)
      require_2fa: "admins"
      password_policy:
        min_length: 12
        require_mixed_classes: false
        disallow_email_match: true

    webauthn:
      enabled: true
      rp_display_name: "Mail Account"
      rp_id: "vboxadm.example.com"
      rp_origins:
        - "https://vboxadm.example.com"
      enable_passwordless: true
    ```

    **Step 6.2 — Prepare the ES256 signing key**

    On first startup with `oidc.enabled: true`, `vboxadm` automatically generates an ECDSA P-256 private key at `oidc.signing_key_file` with `0600` permissions if the file does not exist. If `/etc/vboxadm` is read-only to the `vboxadm` service user (recommended in hardened deployments), pre-generate the key once and back it up securely:

    ```sh
    openssl ecparam -name prime256v1 -genkey -noout -out /etc/vboxadm/oidc-es256.pem
    chown vboxadm:vboxadm /etc/vboxadm/oidc-es256.pem
    chmod 0600 /etc/vboxadm/oidc-es256.pem
    ```

    *Key rotation:* Replacing `oidc-es256.pem` and restarting `vboxadm` publishes a new RFC 7638 `kid` in `/oauth/jwks.json`. Previously issued ID tokens remain valid only until their expiry (or until clients refresh JWKS).

    **Step 6.3 — Generate an optional client secret hash**

    VBoxAdm supports both **public PKCE clients** (`token_endpoint_auth_method: "none"`, omit `secret_hash`) and **confidential clients** (`client_secret_basic` / `client_secret_post`). For a confidential client such as a server-side Webmail backend, generate a strong secret and store **only its hash** (`sha256:<hex>` or `{ARGON2ID}...`) in `config.yml`:

    ```sh
    OIDC_CLIENT_SECRET="$(openssl rand -base64 32 | tr -d '=\n')"
    echo "Client secret (configure in Webmail): $OIDC_CLIENT_SECRET"
    printf '%s' "$OIDC_CLIENT_SECRET" | sha256sum | awk '{print "secret_hash (for vboxadm config.yml): sha256:" $1}'
    ```

    **Step 6.4 — Configure `oidc:` in `/etc/vboxadm/config.yml`**

    ```yaml
    oidc:
      enabled: true
      # Must exactly match the external HTTPS origin (no trailing slash)
      issuer: "https://vboxadm.example.com"
      signing_key_file: "/etc/vboxadm/oidc-es256.pem"
      clients:
        - id: "webmail"
          name: "Webmail"
          # Omit secret_hash for public PKCE clients ("none")
          secret_hash: "sha256:<HEX_DIGEST_FROM_STEP_6_3>"
          redirect_uris:
            - "https://webmail.example.com/auth/callback"
          post_logout_redirect_uris:
            - "https://webmail.example.com/"
          # Set true for trusted first-party apps (skips the consent screen)
          skip_consent: true
          allowed_scopes:
            - "openid"
            - "email"
            - "profile"
    ```

    Restart `vboxadm` (`systemctl restart vboxadm`) and verify the startup log prints:
    `OIDC Identity Provider enabled (issuer=https://vboxadm.example.com, kid=...)`.

    **Step 6.5 — Configure the Relying Party (e.g., Companion Webmail)**

    Point your OIDC client at the discovery endpoint `https://vboxadm.example.com/.well-known/openid-configuration`.

    | Setting | Value |
    |---|---|
    | Issuer / Discovery URL | `https://vboxadm.example.com` (`/.well-known/openid-configuration`) |
    | Authorization Endpoint | `https://vboxadm.example.com/oauth/authorize` |
    | Token Endpoint | `https://vboxadm.example.com/oauth/token` |
    | UserInfo Endpoint | `https://vboxadm.example.com/oauth/userinfo` |
    | JWKS URI | `https://vboxadm.example.com/oauth/jwks.json` |
    | End-Session (Logout) | `https://vboxadm.example.com/oauth/logout` |
    | Signing Algorithm & PKCE | `ES256`, PKCE `S256` (mandatory) |
    | Scopes | `openid email profile` |
    | ID Token Claims | `iss`, `sub` (`"mailbox:<id>"`), `aud`, `exp`, `iat`, `nonce`, `email` (lowercase), `email_verified: true`, `preferred_username`, `name`, `amr` |
    | Self-Service Security Portal | `https://vboxadm.example.com/security` |

    When paired with **Step 3.4 (Dovecot Master User)**, Webmail authenticates the user via OIDC (inheriting TOTP, Passkeys, mandatory 2FA, and rate limiting from VBoxAdm), validates the `ES256` ID token, extracts the verified `email` claim, and opens the IMAP/SMTP session as `<email>*webmail_master` using the Dovecot master password.

    **Step 6.6 — Verify OIDC endpoints**

    ```sh
    # Discovery metadata
    curl -sSf https://vboxadm.example.com/.well-known/openid-configuration | jq .

    # Public ES256 JWK Set
    curl -sSf https://vboxadm.example.com/oauth/jwks.json | jq .
    ```

    Confirm `id_token_signing_alg_values_supported` is `["ES256"]`, `code_challenge_methods_supported` is `["S256"]`, and `/oauth/jwks.json` returns a single `EC` / `P-256` / `ES256` key with a `kid` matching the startup log.

### Automating Mailserver Configuration (Config Management Prompt)

If you manage your mailserver with a configuration management repository (Ansible, Puppet, Salt, Chef, NixOS, etc.), you can run the prompt below with an AI coding agent inside your config-management repository to generate or update all managed templates, secrets wiring, and handlers against this repository's exact contracts:

```text
Inspect this configuration management repository and update the mailserver configuration to deploy and integrate the current `vboxadm-go` release (Phase 5: Lua HTTP Dovecot auth, Master User SSO, auth_policy, Application Passwords, OIDC Identity Provider, WebAuthn/Passkeys, and mandatory 2FA).

Use the `vboxadm-go` repository (adjust the local path or git URL if needed, e.g. `../vboxadm-go` or `https://github.com/dominikschulz/vboxadm-go`) as the authoritative reference for:
- `config.example.yml` (all YAML keys and defaults)
- `docs/dovecot/auth-vboxadm.lua` (Lua HTTP passdb script using Dovecot's built-in `dovecot.http.client`)
- `docs/dovecot/dovecot.conf` (Dovecot 2.3) and `docs/dovecot/dovecot-2.4.conf` (Dovecot 2.4)
- `docs/dovecot/dovecot-sql-app-passwords.conf` (fallback reference only)
- `docs/postfix/sql/*.cf`, `docs/postfix/main.cf`, `docs/postfix/master.cf`
- `docs/nginx/vboxadm.conf`
- `sql/migrations/` (note: migrations 0005–0008 must be applied before starting `vboxadm`)

Follow the conventions, templating engine, directory layout, and secrets management mechanism already used in this config management repo (e.g., Ansible Vault, SOPS, Hieradata, Nix/agenix). Do NOT hardcode real secrets; define secret variables/placeholders cleanly.

Implement or update the following managed components:

1. **vboxadm-go Service & `/etc/vboxadm/config.yml`**:
   - Ensure DB migrations run via `vboxadm-cli migrate` (or controlled startup ordering) before restarting `vboxadm`.
   - Bind `server.addr` to loopback (e.g. `127.0.0.1:8080`) behind the reverse proxy, bind `server.auth_addr` strictly to loopback (e.g. `127.0.0.1:9091`, enforced at startup), and bind `server.management_addr` (`/metrics`, e.g. `127.0.0.1:9090` or a private monitoring interface, never publicly exposed).
   - Configure `server.trusted_proxies` to match the reverse proxy IPs.
   - Configure `database` pool settings (`max_open_conns`, `max_idle_conns`, `conn_max_lifetime_minutes`) and `tls` if remote.
   - Configure `auth`: `enable_regular_users: true`, `enable_totp: true`, `cookie_secure: true`, `require_2fa` (configurable per environment/role), and `password_policy` (`min_length: 12`, `disallow_email_match: true`).
   - Configure `webauthn`: `enabled: true`, `rp_display_name`, `rp_id`, `rp_origins` matching the public HTTPS origin, and `enable_passwordless: true`.
   - Configure `dovecot`: `enabled: true`, `auth_token` (from vault/secrets), `mail_home_format`, `mail_uid`, and `mail_gid` matching the host's `vmail` user/group and Dovecot `mail_home`.
   - Configure `oidc`: `enabled: true`, canonical HTTPS `issuer` (no trailing slash), `signing_key_file: /etc/vboxadm/oidc-es256.pem` (ensure directory/file ownership `vboxadm:vboxadm`, mode `0600`, and persist across deploys/rebuilds), and register OIDC clients (e.g. `webmail` with `secret_hash: "sha256:..."` or public PKCE `"none"`, exact `redirect_uris`, `post_logout_redirect_uris`, `skip_consent: true`, `allowed_scopes: ["openid", "email", "profile"]`).

2. **Dovecot (detect whether our mailserver runs Dovecot 2.3 or 2.4 and use the matching syntax)**:
   - Ensure `dovecot-lua` is installed (no external Lua HTTP/JSON packages are needed).
   - Deploy `/etc/dovecot/auth-vboxadm.lua` templated with `VBOXADM_BASE_URL` and `VBOXADM_AUTH_TOKEN`, owned by `dovecot:dovecot`, mode `0600`, notifying a Dovecot reload.
   - Deploy `/etc/dovecot/master-users` (mode `0600`, `dovecot:dovecot`) containing `webmail_master:{ARGON2ID}...` from vault/secrets for OIDC Webmail IMAP SSO.
   - Configure `auth_master_user_separator = *`, the Master User `passwd-file` passdb (`master = yes` + `pass = yes` on 2.3 / `result_success = continue` on 2.4), followed by the `lua` passdb (`blocking = yes`), and `prefetch` + `static` userdb fallback.
   - Configure Dovecot `auth_policy` pointing at `http://127.0.0.1:9091/internal/dovecot/auth-policy` with `Authorization: Bearer <auth_token>`, a vault-managed `auth_policy_hash_nonce`, timeout 2s, and `auth_policy_reject_on_fail = no`.
   - Ensure Postfix SASL (`private/auth`) continues authenticating through Dovecot so SMTP submission automatically enforces `smtp`-scoped Application Passwords and 2FA blocking.
   - Ensure `dovecot` reloads/starts cleanly without breaking existing TLS, LMTP, Sieve, or quota settings.

3. **Reverse Proxy (nginx / Caddy / Traefik — match what this repo uses)**:
   - Proxy public HTTPS traffic for `vboxadm` to `server.addr` with `Host`, `X-Real-IP`, `X-Forwarded-For`, and `X-Forwarded-Proto` headers.
   - Ensure `server.management_addr` (`:9090`) and `server.auth_addr` (`127.0.0.1:9091`) are NOT exposed via the reverse proxy or public firewall.

4. **Companion Webmail (if managed in this repo)**:
   - Wire Webmail OIDC settings to `https://<vboxadm-host>/.well-known/openid-configuration` (ES256, PKCE S256, scopes `openid email profile`), matching the `client_id` and raw client secret whose `sha256:` hash is in `vboxadm`'s `config.yml`.
   - Wire Webmail IMAP authentication to use the Dovecot Master User (`<email>*webmail_master` + master password) and link users' account security settings to `https://<vboxadm-host>/security`.

5. **Validation & Idempotency**:
   - Run the repo's syntax/lint checks (e.g. `ansible-lint`, `ansible-playbook --syntax-check`, `puppet parser validate`, etc.).
   - Provide a short post-deploy verification checklist (`doveconf -n`, `curl /.well-known/openid-configuration`, `curl /oauth/jwks.json`, `curl /internal/dovecot/auth`, `doveadm auth test` with regular user, App Password, and `user@domain*webmail_master`).
```

### Migrate from VBoxAdm (Perl)

To migrate from the legacy Perl version:

* Create a new DB, copy the old DB to the new one.
* Create a user for the new VBoxAdm frontend (different from the old one) to ensure it does not modify the live Database.
* Install the VBoxAdm package and adjust `/etc/vboxadm/config.yml` to point to the new Database.
* Run the migration tool:

    ```sh
    vboxadm-cli migrate-from-legacy
    ```

* Update the Postfix SQL maps to use the new credentials and test them with [postmap -q](https://www.postfix.org/DATABASE_README.html).
* Restart Postfix.
* Update the Dovecot SQL config with the new credentials and test it.

```sh
mariadb -e "CREATE DATABASE vboxadm_ng;"
mariadb -e "GRANT ALL ON \`vboxadm_ng\`.* TO \`vboxadm_ng\`@\`localhost\` IDENTIFIED BY 'PASSWORD';"
dpkg -i vboxadm.deb
apt -f install
vboxadm-cli migrate-from-legacy
```

## Releasing

```bash
git tag -s vX.Y.Z
goreleaser release --clean --skip publish
```

## Contributing

Contributions are welcome. Please feel free to submit a pull request or open an issue.

## License

This project is licensed under the MIT License - see the [LICENSE](LICENSE) file for details.
