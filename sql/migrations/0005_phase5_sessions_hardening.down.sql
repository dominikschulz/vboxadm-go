ALTER TABLE sessions
    DROP COLUMN requires_2fa_setup,
    DROP COLUMN step_up_at,
    DROP COLUMN auth_methods,
    DROP COLUMN user_agent,
    DROP COLUMN ip_address,
    DROP COLUMN last_seen_at,
    DROP COLUMN created_at;
