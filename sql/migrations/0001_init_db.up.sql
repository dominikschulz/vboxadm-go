-- Domains table
CREATE TABLE domains (
    id                  INT PRIMARY KEY AUTO_INCREMENT,
    name                VARCHAR(255) NOT NULL UNIQUE,
    is_active           BOOLEAN NOT NULL DEFAULT TRUE,
    is_relay_domain     BOOLEAN NOT NULL DEFAULT FALSE,
    -- Use auto-updating timestamp for updated_at
    created_at          DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at          DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    deleted_at          DATETIME
    -- Use InnoDB for foreign keys and utf8mb4 for full unicode
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

-- Mailboxes table
CREATE TABLE mailboxes (
    id                  INT PRIMARY KEY AUTO_INCREMENT,
    domain_id           INT NOT NULL REFERENCES domains(id) ON DELETE CASCADE,
    local_part          VARCHAR(255) NOT NULL,
    password            VARCHAR(255) NOT NULL,
    name                VARCHAR(255) NOT NULL,
    is_active           BOOLEAN NOT NULL DEFAULT TRUE,
    quota               BIGINT NOT NULL DEFAULT 26214400,
    max_msg_size        BIGINT NOT NULL DEFAULT 26214400,
    is_domain_admin     BOOLEAN NOT NULL DEFAULT FALSE,
    is_site_admin       BOOLEAN NOT NULL DEFAULT FALSE,
    pw_ts               DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    pw_lock             BOOLEAN NOT NULL DEFAULT FALSE,
    vacation_is_on      BOOLEAN NOT NULL DEFAULT FALSE,
    vacation_subject    VARCHAR(255) NOT NULL DEFAULT '',
    vacation_body       TEXT NOT NULL DEFAULT '',
    vacation_start_date DATE,
    vacation_end_date   DATE,
    created_at          DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at          DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    deleted_at          DATETIME,
    UNIQUE (domain_id, local_part)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

-- Aliases table
CREATE TABLE aliases (
    id                  INT PRIMARY KEY AUTO_INCREMENT,
    domain_id           INT NOT NULL REFERENCES domains(id) ON DELETE CASCADE,
    local_part          VARCHAR(255) NOT NULL,
    goto                TEXT NOT NULL,
    is_active           BOOLEAN NOT NULL DEFAULT TRUE,
    created_at          DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at          DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    UNIQUE (domain_id, local_part)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

-- Domain aliases table
CREATE TABLE domain_aliases (
    id                  INT PRIMARY KEY AUTO_INCREMENT,
    name                VARCHAR(255) NOT NULL UNIQUE,
    domain_id           INT NOT NULL REFERENCES domains(id) ON DELETE CASCADE,
    is_active           BOOLEAN NOT NULL DEFAULT TRUE,
    created_at          DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at          DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

-- Log table for auditing changes
CREATE TABLE log (
    -- Use BIGINT for log tables, they grow large
    id                  BIGINT PRIMARY KEY AUTO_INCREMENT,
    -- This FK relationship might be problematic if the admin user is deleted.
    -- Consider making mailbox_id nullable or removing the FK.
    mailbox_id          INT REFERENCES mailboxes(id) ON DELETE SET NULL,
    action              VARCHAR(255) NOT NULL,
    target_type         VARCHAR(255) NOT NULL,
    target_id           INT NOT NULL,
    -- Use LONGTEXT instead of JSON for MariaDB 10.x
    state_before        LONGTEXT,
    state_after         LONGTEXT,
    created_at          DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    -- Add indexes for common search patterns
    INDEX idx_log_target (target_type, target_id),
    INDEX idx_log_mailbox_id (mailbox_id),
    INDEX idx_log_created_at (created_at)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

-- Vacation notify table
CREATE TABLE vacation_notify (
    on_vacation         VARCHAR(255) NOT NULL,
    notified            VARCHAR(255) NOT NULL,
    notified_at         DATETIME NOT NULL,
    PRIMARY KEY (on_vacation, notified),
    -- Add index for cleaning up old entries
    INDEX idx_vacation_notify_date (notified_at)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

-- TOTP secrets for 2FA
CREATE TABLE totp_secrets (
    id                  INT PRIMARY KEY AUTO_INCREMENT,
    mailbox_id          INT NOT NULL UNIQUE REFERENCES mailboxes(id) ON DELETE CASCADE,
    secret              TEXT NOT NULL,
    is_active           BOOLEAN NOT NULL DEFAULT FALSE,
    created_at          DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at          DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

-- TLS Policies table
CREATE TABLE tlspolicies (
    domain              VARCHAR(255) NOT NULL PRIMARY KEY,
    policy              ENUM('none','may','encrypt','dane','dane-only','fingerprint','verify','secure') NOT NULL,
    params              VARCHAR(255) NOT NULL,
    created_at          DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at          DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

-- SQL Session store. Required for multi-instance deployments. Optional for single instance.
CREATE TABLE sessions (
    session_id VARCHAR(64) PRIMARY KEY,
    user_id INT NOT NULL,
    email VARCHAR(255) NOT NULL,
    expires_at DATETIME NOT NULL,
    domain_id INT,
    is_domain_admin BOOLEAN NOT NULL DEFAULT FALSE,
    is_site_admin BOOLEAN NOT NULL DEFAULT FALSE,
    totp_enroll_secret TEXT,
    totp_enroll_secret_expires_at DATETIME,
    INDEX idx_sessions_user_id (user_id),
    INDEX idx_sessions_expires_at (expires_at)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;
