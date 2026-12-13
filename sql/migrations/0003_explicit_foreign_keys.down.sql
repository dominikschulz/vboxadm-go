-- Revert explicit named foreign key constraints added in 0003_explicit_foreign_keys.up.sql.

SET @sql = (
    SELECT IF(COUNT(*) > 0,
        'ALTER TABLE totp_secrets DROP FOREIGN KEY fk_totp_secrets_mailbox_id',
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

SET @sql = (
    SELECT IF(COUNT(*) > 0,
        'ALTER TABLE log DROP FOREIGN KEY fk_log_mailbox_id',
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

SET @sql = (
    SELECT IF(COUNT(*) > 0,
        'ALTER TABLE domain_aliases DROP FOREIGN KEY fk_domain_aliases_domain_id',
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

SET @sql = (
    SELECT IF(COUNT(*) > 0,
        'ALTER TABLE aliases DROP FOREIGN KEY fk_aliases_domain_id',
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

SET @sql = (
    SELECT IF(COUNT(*) > 0,
        'ALTER TABLE mailboxes DROP FOREIGN KEY fk_mailboxes_domain_id',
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
