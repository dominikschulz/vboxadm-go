-- Enrich sessions table with security metadata, step-up timestamps, and mandatory 2FA gate.
-- Note: sessions.session_id now stores SHA-256(token) as a 64-character hex string.
ALTER TABLE sessions
    ADD COLUMN created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    ADD COLUMN last_seen_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    ADD COLUMN ip_address VARCHAR(45) NOT NULL DEFAULT '',
    ADD COLUMN user_agent VARCHAR(512) NOT NULL DEFAULT '',
    ADD COLUMN auth_methods VARCHAR(128) NOT NULL DEFAULT '',
    ADD COLUMN step_up_at DATETIME NULL,
    ADD COLUMN requires_2fa_setup BOOLEAN NOT NULL DEFAULT FALSE;
