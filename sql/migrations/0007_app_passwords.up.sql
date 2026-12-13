-- Phase 5.4: Application Passwords for IMAP/POP3/SMTP mail clients when 2FA is active.
CREATE TABLE IF NOT EXISTS app_passwords (
    id            INT PRIMARY KEY AUTO_INCREMENT,
    mailbox_id    INT NOT NULL,
    name          VARCHAR(255) NOT NULL,
    prefix        VARCHAR(16) NOT NULL,
    password_hash VARCHAR(255) NOT NULL,
    scopes        VARCHAR(64) NOT NULL DEFAULT 'imap,pop3,smtp',
    allowed_cidrs TEXT NULL,
    expires_at    DATETIME NULL,
    last_used_at  DATETIME NULL,
    last_used_ip  VARCHAR(45) NULL,
    created_at    DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    revoked_at    DATETIME NULL,
    UNIQUE KEY uk_app_passwords_prefix (prefix),
    INDEX idx_app_passwords_mailbox_id (mailbox_id),
    CONSTRAINT fk_app_passwords_mailbox_id
        FOREIGN KEY (mailbox_id) REFERENCES mailboxes(id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;
