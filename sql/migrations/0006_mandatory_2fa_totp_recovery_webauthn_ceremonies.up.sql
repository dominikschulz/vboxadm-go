-- Phase 5.3: Mandatory 2FA per domain, TOTP replay protection, single-use recovery codes,
-- and SQL-backed WebAuthn ceremony storage for multi-instance deployments.

ALTER TABLE domains
    ADD COLUMN require_2fa BOOLEAN NOT NULL DEFAULT FALSE;

ALTER TABLE totp_secrets
    ADD COLUMN last_used_step BIGINT NULL;

CREATE TABLE IF NOT EXISTS totp_recovery_codes (
    id          INT PRIMARY KEY AUTO_INCREMENT,
    mailbox_id  INT NOT NULL,
    code_hash   VARCHAR(255) NOT NULL,
    used_at     DATETIME NULL,
    created_at  DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    INDEX idx_totp_recovery_mailbox (mailbox_id),
    CONSTRAINT fk_totp_recovery_mailbox_id
        FOREIGN KEY (mailbox_id) REFERENCES mailboxes(id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

CREATE TABLE IF NOT EXISTS webauthn_ceremonies (
    token_hash   VARCHAR(64) PRIMARY KEY,
    kind         VARCHAR(32) NOT NULL,
    user_id      INT NOT NULL DEFAULT 0,
    key_name     VARCHAR(255) NOT NULL DEFAULT '',
    session_json LONGTEXT NOT NULL,
    expires_at   DATETIME NOT NULL,
    created_at   DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    INDEX idx_webauthn_ceremonies_expires (expires_at)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;
