-- Ensure explicit, named FOREIGN KEY constraints exist across MySQL 8.0+ and MariaDB 10.5+.
-- Note: MySQL 5.7/8.0 silently ignores inline column-level REFERENCES clauses in 0001_init_db,
-- whereas MariaDB 10.5+ creates auto-named *_ibfk_1 constraints from them. We normalize both
-- engines to a single set of explicit named constraints without creating duplicate FKs.

-- Nullify any dangling actor references in audit log before enforcing FK.
UPDATE log l
LEFT JOIN mailboxes m ON l.mailbox_id = m.id
SET l.mailbox_id = NULL
WHERE l.mailbox_id IS NOT NULL AND m.id IS NULL;

-- 1. mailboxes.domain_id -> domains(id) ON DELETE CASCADE
SET @sql = (
    SELECT IF(COUNT(*) > 0,
        'ALTER TABLE mailboxes DROP FOREIGN KEY mailboxes_ibfk_1',
        'DO 0')
    FROM information_schema.TABLE_CONSTRAINTS
    WHERE CONSTRAINT_SCHEMA = DATABASE()
      AND TABLE_NAME = 'mailboxes'
      AND CONSTRAINT_NAME = 'mailboxes_ibfk_1'
      AND CONSTRAINT_TYPE = 'FOREIGN KEY'
);
PREPARE stmt FROM @sql;
EXECUTE stmt;
DEALLOCATE PREPARE stmt;

SET @sql = (
    SELECT IF(COUNT(*) = 0,
        'ALTER TABLE mailboxes ADD CONSTRAINT fk_mailboxes_domain_id FOREIGN KEY (domain_id) REFERENCES domains(id) ON DELETE CASCADE',
        'DO 0')
    FROM information_schema.TABLE_CONSTRAINTS
    WHERE CONSTRAINT_SCHEMA = DATABASE()
      AND TABLE_NAME = 'mailboxes'
      AND CONSTRAINT_NAME = 'fk_mailboxes_domain_id'
      AND CONSTRAINT_TYPE = 'FOREIGN KEY'
);
PREPARE stmt FROM @sql;
EXECUTE stmt;
DEALLOCATE PREPARE stmt;

-- 2. aliases.domain_id -> domains(id) ON DELETE CASCADE
SET @sql = (
    SELECT IF(COUNT(*) > 0,
        'ALTER TABLE aliases DROP FOREIGN KEY aliases_ibfk_1',
        'DO 0')
    FROM information_schema.TABLE_CONSTRAINTS
    WHERE CONSTRAINT_SCHEMA = DATABASE()
      AND TABLE_NAME = 'aliases'
      AND CONSTRAINT_NAME = 'aliases_ibfk_1'
      AND CONSTRAINT_TYPE = 'FOREIGN KEY'
);
PREPARE stmt FROM @sql;
EXECUTE stmt;
DEALLOCATE PREPARE stmt;

SET @sql = (
    SELECT IF(COUNT(*) = 0,
        'ALTER TABLE aliases ADD CONSTRAINT fk_aliases_domain_id FOREIGN KEY (domain_id) REFERENCES domains(id) ON DELETE CASCADE',
        'DO 0')
    FROM information_schema.TABLE_CONSTRAINTS
    WHERE CONSTRAINT_SCHEMA = DATABASE()
      AND TABLE_NAME = 'aliases'
      AND CONSTRAINT_NAME = 'fk_aliases_domain_id'
      AND CONSTRAINT_TYPE = 'FOREIGN KEY'
);
PREPARE stmt FROM @sql;
EXECUTE stmt;
DEALLOCATE PREPARE stmt;

-- 3. domain_aliases.domain_id -> domains(id) ON DELETE CASCADE
SET @sql = (
    SELECT IF(COUNT(*) > 0,
        'ALTER TABLE domain_aliases DROP FOREIGN KEY domain_aliases_ibfk_1',
        'DO 0')
    FROM information_schema.TABLE_CONSTRAINTS
    WHERE CONSTRAINT_SCHEMA = DATABASE()
      AND TABLE_NAME = 'domain_aliases'
      AND CONSTRAINT_NAME = 'domain_aliases_ibfk_1'
      AND CONSTRAINT_TYPE = 'FOREIGN KEY'
);
PREPARE stmt FROM @sql;
EXECUTE stmt;
DEALLOCATE PREPARE stmt;

SET @sql = (
    SELECT IF(COUNT(*) = 0,
        'ALTER TABLE domain_aliases ADD CONSTRAINT fk_domain_aliases_domain_id FOREIGN KEY (domain_id) REFERENCES domains(id) ON DELETE CASCADE',
        'DO 0')
    FROM information_schema.TABLE_CONSTRAINTS
    WHERE CONSTRAINT_SCHEMA = DATABASE()
      AND TABLE_NAME = 'domain_aliases'
      AND CONSTRAINT_NAME = 'fk_domain_aliases_domain_id'
      AND CONSTRAINT_TYPE = 'FOREIGN KEY'
);
PREPARE stmt FROM @sql;
EXECUTE stmt;
DEALLOCATE PREPARE stmt;

-- 4. log.mailbox_id -> mailboxes(id) ON DELETE SET NULL
SET @sql = (
    SELECT IF(COUNT(*) > 0,
        'ALTER TABLE log DROP FOREIGN KEY log_ibfk_1',
        'DO 0')
    FROM information_schema.TABLE_CONSTRAINTS
    WHERE CONSTRAINT_SCHEMA = DATABASE()
      AND TABLE_NAME = 'log'
      AND CONSTRAINT_NAME = 'log_ibfk_1'
      AND CONSTRAINT_TYPE = 'FOREIGN KEY'
);
PREPARE stmt FROM @sql;
EXECUTE stmt;
DEALLOCATE PREPARE stmt;

SET @sql = (
    SELECT IF(COUNT(*) = 0,
        'ALTER TABLE log ADD CONSTRAINT fk_log_mailbox_id FOREIGN KEY (mailbox_id) REFERENCES mailboxes(id) ON DELETE SET NULL',
        'DO 0')
    FROM information_schema.TABLE_CONSTRAINTS
    WHERE CONSTRAINT_SCHEMA = DATABASE()
      AND TABLE_NAME = 'log'
      AND CONSTRAINT_NAME = 'fk_log_mailbox_id'
      AND CONSTRAINT_TYPE = 'FOREIGN KEY'
);
PREPARE stmt FROM @sql;
EXECUTE stmt;
DEALLOCATE PREPARE stmt;

-- 5. totp_secrets.mailbox_id -> mailboxes(id) ON DELETE CASCADE
SET @sql = (
    SELECT IF(COUNT(*) > 0,
        'ALTER TABLE totp_secrets DROP FOREIGN KEY totp_secrets_ibfk_1',
        'DO 0')
    FROM information_schema.TABLE_CONSTRAINTS
    WHERE CONSTRAINT_SCHEMA = DATABASE()
      AND TABLE_NAME = 'totp_secrets'
      AND CONSTRAINT_NAME = 'totp_secrets_ibfk_1'
      AND CONSTRAINT_TYPE = 'FOREIGN KEY'
);
PREPARE stmt FROM @sql;
EXECUTE stmt;
DEALLOCATE PREPARE stmt;

SET @sql = (
    SELECT IF(COUNT(*) = 0,
        'ALTER TABLE totp_secrets ADD CONSTRAINT fk_totp_secrets_mailbox_id FOREIGN KEY (mailbox_id) REFERENCES mailboxes(id) ON DELETE CASCADE',
        'DO 0')
    FROM information_schema.TABLE_CONSTRAINTS
    WHERE CONSTRAINT_SCHEMA = DATABASE()
      AND TABLE_NAME = 'totp_secrets'
      AND CONSTRAINT_NAME = 'fk_totp_secrets_mailbox_id'
      AND CONSTRAINT_TYPE = 'FOREIGN KEY'
);
PREPARE stmt FROM @sql;
EXECUTE stmt;
DEALLOCATE PREPARE stmt;
