-- Apply this file to convert from the legacy vboxadm user management schema to the new schema.

DROP TABLE IF EXISTS `vacation_blacklist`;
DROP TABLE IF EXISTS `role_accounts`;
DROP TABLE IF EXISTS `awl`;
ALTER TABLE `domains` DROP KEY `name`;
ALTER TABLE `domains` DROP KEY `active`;
ALTER TABLE `domains` MODIFY COLUMN `id` int AUTO_INCREMENT;
ALTER TABLE `domains` MODIFY COLUMN `name` varchar(255) NOT NULL UNIQUE;
ALTER TABLE `domains` MODIFY COLUMN `is_active` tinyint(1) NOT NULL DEFAULT '1';
ALTER TABLE `domains` MODIFY COLUMN `is_relay_domain` tinyint(1) NOT NULL DEFAULT '0';
ALTER TABLE `domains` ADD COLUMN `created_at` datetime NOT NULL DEFAULT current_timestamp();
ALTER TABLE `domains` ADD COLUMN `updated_at` datetime NOT NULL DEFAULT current_timestamp() ON UPDATE current_timestamp();
ALTER TABLE `domains` ADD COLUMN `deleted_at` datetime;
ALTER TABLE `domains` CHARSET utf8mb4;
ALTER TABLE `aliases` DROP CONSTRAINT IF EXISTS `aliases_ibfk_1`;
ALTER TABLE `aliases` DROP KEY `active`, MODIFY COLUMN `id` int AUTO_INCREMENT;
ALTER TABLE `aliases` MODIFY COLUMN `domain_id` int NOT NULL;
ALTER TABLE `aliases` ADD CONSTRAINT `aliases_ibfk_1` FOREIGN KEY (`domain_id`) REFERENCES `domains` (`id`) ON DELETE CASCADE;
ALTER TABLE `aliases` MODIFY COLUMN `local_part` varchar(255) NOT NULL;
ALTER TABLE `aliases` MODIFY COLUMN `goto` text NOT NULL;
ALTER TABLE `aliases` MODIFY COLUMN `is_active` tinyint(1) NOT NULL DEFAULT '1';
ALTER TABLE `aliases` ADD COLUMN `created_at` datetime NOT NULL DEFAULT current_timestamp();
ALTER TABLE `aliases` ADD COLUMN `updated_at` datetime NOT NULL DEFAULT current_timestamp() ON UPDATE current_timestamp();
ALTER TABLE `aliases` CHARSET utf8mb4;
ALTER TABLE `domain_aliases` DROP FOREIGN KEY `domain_aliases_ibfk_1`;
ALTER TABLE `domain_aliases` DROP KEY `name`, DROP KEY `active`, DROP KEY `domain_id`;
ALTER TABLE `domain_aliases` MODIFY COLUMN `id` int AUTO_INCREMENT;
ALTER TABLE `domain_aliases` MODIFY COLUMN `name` varchar(255) NOT NULL UNIQUE;
ALTER TABLE `domain_aliases` MODIFY COLUMN `domain_id` int NOT NULL;
ALTER TABLE `domain_aliases` ADD CONSTRAINT `domain_aliases_ibfk_1` FOREIGN KEY (`domain_id`) REFERENCES `domains` (`id`) ON DELETE CASCADE;
ALTER TABLE `domain_aliases` MODIFY COLUMN `is_active` tinyint(1) NOT NULL DEFAULT '1';
ALTER TABLE `domain_aliases` ADD COLUMN `created_at` datetime NOT NULL DEFAULT current_timestamp();
ALTER TABLE `domain_aliases` ADD COLUMN `updated_at` datetime NOT NULL DEFAULT current_timestamp() ON UPDATE current_timestamp();
ALTER TABLE `domain_aliases` CHARSET utf8mb4;
RENAME TABLE `log` TO `log_old`;
CREATE TABLE log (
    id                  BIGINT PRIMARY KEY AUTO_INCREMENT,
    mailbox_id          INT REFERENCES mailboxes(id) ON DELETE SET NULL,
    action              VARCHAR(255) NOT NULL,
    target_type         VARCHAR(255) NOT NULL,
    target_id           INT NOT NULL,
    state_before        LONGTEXT,
    state_after         LONGTEXT,
    created_at          DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    INDEX idx_log_target (target_type, target_id),
    INDEX idx_log_mailbox_id (mailbox_id),
    INDEX idx_log_created_at (created_at)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;
ALTER TABLE `mailboxes` DROP FOREIGN KEY `mailboxes_ibfk_1`;
ALTER TABLE `mailboxes` DROP KEY `vacation_duration`;
ALTER TABLE `mailboxes` MODIFY COLUMN `id` int AUTO_INCREMENT;
ALTER TABLE `mailboxes` MODIFY COLUMN `domain_id` int NOT NULL;
ALTER TABLE `mailboxes` ADD CONSTRAINT `mailboxes_ibfk_1` FOREIGN KEY (`domain_id`) REFERENCES `domains` (`id`) ON DELETE CASCADE;
ALTER TABLE `mailboxes` MODIFY COLUMN `local_part` varchar(255) NOT NULL;
ALTER TABLE `mailboxes` MODIFY COLUMN `password` varchar(255) NOT NULL;
ALTER TABLE `mailboxes` MODIFY COLUMN `name` varchar(255) NOT NULL;
ALTER TABLE `mailboxes` MODIFY COLUMN `is_active` tinyint(1) NOT NULL DEFAULT '1';
ALTER TABLE `mailboxes` MODIFY COLUMN `quota` bigint NOT NULL DEFAULT 26214400 AFTER `is_active`;
ALTER TABLE `mailboxes` MODIFY COLUMN `max_msg_size` bigint NOT NULL DEFAULT 26214400;
ALTER TABLE `mailboxes` MODIFY COLUMN `pw_ts` datetime NOT NULL DEFAULT current_timestamp();
ALTER TABLE `mailboxes` MODIFY COLUMN `pw_lock` tinyint(1) NOT NULL DEFAULT '0';
ALTER TABLE `mailboxes` ADD COLUMN `is_domain_admin` tinyint(1) NOT NULL DEFAULT '0' AFTER `max_msg_size`;
UPDATE `mailboxes` SET `is_domain_admin` = 1 WHERE `is_domainadmin` = 1;
ALTER TABLE `mailboxes` ADD COLUMN `is_site_admin` tinyint(1) NOT NULL DEFAULT '0' AFTER `is_domain_admin`;
UPDATE `mailboxes` SET `is_site_admin` = 1 WHERE `is_siteadmin` = 1;
ALTER TABLE `mailboxes` ADD COLUMN `vacation_is_on` tinyint(1) NOT NULL DEFAULT '0';
UPDATE `mailboxes` SET `vacation_is_on` = 1 WHERE `is_on_vacation` = 1;
ALTER TABLE `mailboxes` ADD COLUMN `vacation_subject` varchar(255) NOT NULL DEFAULT '';
UPDATE `mailboxes` SET `vacation_subject` = `vacation_subj` WHERE `vacation_subj` <> '';
ALTER TABLE `mailboxes` ADD COLUMN `vacation_body` text NOT NULL DEFAULT '';
UPDATE `mailboxes` SET `vacation_body` = `vacation_msg` WHERE `vacation_msg` <> '';
ALTER TABLE `mailboxes` ADD COLUMN `vacation_start_date` date;
UPDATE `mailboxes` SET `vacation_start_date` = `vacation_start` WHERE `vacation_start` IS NOT NULL;
ALTER TABLE `mailboxes` ADD COLUMN `vacation_end_date` date;
UPDATE `mailboxes` SET `vacation_end_date` = `vacation_end` WHERE `vacation_end` IS NOT NULL;
ALTER TABLE `mailboxes` ADD COLUMN `created_at` datetime NOT NULL DEFAULT current_timestamp();
ALTER TABLE `mailboxes` ADD COLUMN `updated_at` datetime NOT NULL DEFAULT current_timestamp() ON UPDATE current_timestamp();
ALTER TABLE `mailboxes` ADD COLUMN `deleted_at` datetime;
ALTER TABLE `mailboxes` DROP COLUMN `is_on_vacation`;
ALTER TABLE `mailboxes` DROP COLUMN `vacation_subj`;
ALTER TABLE `mailboxes` DROP COLUMN `vacation_msg`;
ALTER TABLE `mailboxes` DROP COLUMN `vacation_start`;
ALTER TABLE `mailboxes` DROP COLUMN `vacation_end`;
ALTER TABLE `mailboxes` DROP COLUMN `is_domainadmin`;
ALTER TABLE `mailboxes` DROP COLUMN `is_siteadmin`;
ALTER TABLE `mailboxes` DROP COLUMN `sa_active`;
ALTER TABLE `mailboxes` DROP COLUMN `sa_kill_score`;
ALTER TABLE `mailboxes` CHARSET utf8mb4;
ALTER TABLE `tlspolicies` DROP PRIMARY KEY, DROP COLUMN `id`;
ALTER TABLE `tlspolicies` MODIFY COLUMN `domain` varchar(255) NOT NULL;
ALTER TABLE `tlspolicies` MODIFY COLUMN `policy` enum('none', 'may', 'encrypt', 'dane', 'dane-only', 'fingerprint', 'verify', 'secure') NOT NULL;
UPDATE `tlspolicies` SET `params` = '' WHERE `params` IS NULL;
ALTER TABLE `tlspolicies` MODIFY COLUMN `params` varchar(255) NOT NULL;
ALTER TABLE `tlspolicies` ADD COLUMN `created_at` datetime NOT NULL DEFAULT current_timestamp();
ALTER TABLE `tlspolicies` ADD COLUMN `updated_at` datetime NOT NULL DEFAULT current_timestamp() ON UPDATE current_timestamp();
ALTER TABLE `tlspolicies` ADD PRIMARY KEY (`domain`);
ALTER TABLE `tlspolicies` CHARSET utf8mb4;
ALTER TABLE `vacation_notify` DROP KEY `notified_at`;
ALTER TABLE `vacation_notify` MODIFY COLUMN `on_vacation` varchar(255) NOT NULL;
ALTER TABLE `vacation_notify` MODIFY COLUMN `notified` varchar(255) NOT NULL;
ALTER TABLE `vacation_notify` ADD KEY `idx_vacation_notify_date` (`notified_at`);
ALTER TABLE `vacation_notify` ENGINE InnoDB CHARSET utf8mb4;
CREATE TABLE `sessions` (
        `session_id` varchar(64),
        `user_id` int NOT NULL,
        `email` varchar(255) NOT NULL,
        `expires_at` datetime NOT NULL,
        `domain_id` int,
        `is_domain_admin` tinyint(1) NOT NULL DEFAULT '0',
        `is_site_admin` tinyint(1) NOT NULL DEFAULT '0',
        `totp_enroll_secret` text,
        `totp_enroll_secret_expires_at` datetime,
        PRIMARY KEY (`session_id`),
        KEY `idx_sessions_user_id` (`user_id`),
        KEY `idx_sessions_expires_at` (`expires_at`)
) ENGINE InnoDB,
  CHARSET utf8mb4;
CREATE TABLE `totp_secrets` (
        `id` int AUTO_INCREMENT,
        `mailbox_id` int NOT NULL UNIQUE REFERENCES `mailboxes` (`id`) ON DELETE CASCADE,
        `secret` text NOT NULL,
        `is_active` tinyint(1) NOT NULL DEFAULT '0',
        `created_at` datetime NOT NULL DEFAULT current_timestamp(),
        `updated_at` datetime NOT NULL DEFAULT current_timestamp() ON UPDATE current_timestamp(),
        PRIMARY KEY (`id`)
) ENGINE InnoDB,
  CHARSET utf8mb4;
CREATE TABLE IF NOT EXISTS `schema_migrations` (
  `version` bigint(20) NOT NULL,
  `dirty` tinyint(1) NOT NULL,
  PRIMARY KEY (`version`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_uca1400_ai_ci;
-- At this point, the database is in a consistent state matching version 1
INSERT INTO schema_migrations (`version`, `dirty`) VALUES(1,0);
