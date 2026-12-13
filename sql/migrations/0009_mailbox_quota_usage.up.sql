-- Real-time mailbox quota usage mirrored by Dovecot's quota_clone plugin (dict-sql).
CREATE TABLE mailbox_quota_usage (
    username    VARCHAR(255) PRIMARY KEY,
    bytes       BIGINT NOT NULL DEFAULT 0,
    messages    BIGINT NOT NULL DEFAULT 0,
    updated_at  DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;
