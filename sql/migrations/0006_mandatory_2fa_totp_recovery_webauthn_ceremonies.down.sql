DROP TABLE IF EXISTS webauthn_ceremonies;
DROP TABLE IF EXISTS totp_recovery_codes;

ALTER TABLE totp_secrets
    DROP COLUMN last_used_step;

ALTER TABLE domains
    DROP COLUMN require_2fa;
