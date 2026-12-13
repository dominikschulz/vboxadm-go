-- Phase 5.5: Lightweight OIDC / OAuth2 authorization codes & short-lived access tokens.
-- Raw codes and tokens are NEVER stored; primary keys are SHA-256 hex digests.

CREATE TABLE IF NOT EXISTS oauth_authorization_codes (
    code_hash      VARCHAR(64) PRIMARY KEY,
    client_id      VARCHAR(255) NOT NULL,
    mailbox_id     INT NOT NULL,
    redirect_uri   TEXT NOT NULL,
    scope          VARCHAR(255) NOT NULL,
    code_challenge VARCHAR(255) NOT NULL,
    nonce          VARCHAR(255) NOT NULL DEFAULT '',
    amr            VARCHAR(128) NOT NULL DEFAULT '',
    expires_at     DATETIME NOT NULL,
    used_at        DATETIME NULL,
    created_at     DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    INDEX idx_oauth_codes_expires (expires_at),
    INDEX idx_oauth_codes_mailbox (mailbox_id),
    CONSTRAINT fk_oauth_codes_mailbox_id
        FOREIGN KEY (mailbox_id) REFERENCES mailboxes(id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

CREATE TABLE IF NOT EXISTS oauth_access_tokens (
    token_hash  VARCHAR(64) PRIMARY KEY,
    client_id   VARCHAR(255) NOT NULL,
    mailbox_id  INT NOT NULL,
    scope       VARCHAR(255) NOT NULL,
    expires_at  DATETIME NOT NULL,
    created_at  DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    INDEX idx_oauth_tokens_expires (expires_at),
    INDEX idx_oauth_tokens_mailbox (mailbox_id),
    CONSTRAINT fk_oauth_tokens_mailbox_id
        FOREIGN KEY (mailbox_id) REFERENCES mailboxes(id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;
