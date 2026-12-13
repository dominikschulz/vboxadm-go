-- WebAuthn / FIDO2 / Passkey credentials bound to mailboxes.
CREATE TABLE IF NOT EXISTS webauthn_credentials (
    id                  INT PRIMARY KEY AUTO_INCREMENT,
    mailbox_id          INT NOT NULL,
    rp_id               VARCHAR(255) NOT NULL,
    credential_id       VARBINARY(1024) NOT NULL,
    public_key          BLOB NOT NULL,
    attestation_type    VARCHAR(64) NOT NULL DEFAULT '',
    attestation_format  VARCHAR(64) NOT NULL DEFAULT '',
    aaguid              VARBINARY(16) NOT NULL,
    sign_count          INT UNSIGNED NOT NULL DEFAULT 0,
    clone_warning       BOOLEAN NOT NULL DEFAULT FALSE,
    attachment          VARCHAR(64) NOT NULL DEFAULT '',
    transports          VARCHAR(255) NOT NULL DEFAULT '',
    flags_raw           TINYINT UNSIGNED NOT NULL DEFAULT 0,
    backup_eligible     BOOLEAN NOT NULL DEFAULT FALSE,
    backup_state        BOOLEAN NOT NULL DEFAULT FALSE,
    name                VARCHAR(255) NOT NULL DEFAULT '',
    last_used_at        DATETIME NULL,
    created_at          DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at          DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    UNIQUE KEY uk_webauthn_rp_cred (rp_id, credential_id),
    INDEX idx_webauthn_mailbox_id (mailbox_id),
    CONSTRAINT fk_webauthn_credentials_mailbox_id
        FOREIGN KEY (mailbox_id) REFERENCES mailboxes(id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;
