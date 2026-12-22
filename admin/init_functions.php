<?php
	require_once(dirname(__FILE__) . '/../functions.php');

	use shanemcc\phpdb\DBChange;
	use shanemcc\phpdb\DBChanger;
	use shanemcc\phpdb\Search;

	function initDataServer($db) {
		return $db->runChanges(new DataServerChanges());
	}

	class DataServerChanges implements DBChanger {

		public function getVersionField() {
			return 'dataVersion';
		}

		public function getChanges() {
			// -------------------------------------------------------------------------
			// Data Changes
			// -------------------------------------------------------------------------
			$dataChanges = array();

			// -------------------------------------------------------------------------
			// Create metadata table in DB.
			// -------------------------------------------------------------------------
			$dataChanges[1] = new DBChange(<<<MYSQLQUERY
CREATE TABLE IF NOT EXISTS `__MetaData` (
  `key` varchar(255) COLLATE utf8_unicode_ci NOT NULL,
  `value` varchar(255) COLLATE utf8_unicode_ci NOT NULL
,  PRIMARY KEY (`key`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8 COLLATE=utf8_unicode_ci;
MYSQLQUERY
);

			// ------------------------------------------------------------------------
			// Initial Schema
			// ------------------------------------------------------------------------
			$dataChanges[2] = new DBChange(<<<MYSQLQUERY
CREATE TABLE `users` (
  `id` int(11) NOT NULL AUTO_INCREMENT,
  `email` VARCHAR(250) NOT NULL,
  `password` VARCHAR(250) NOT NULL,
  `realname` VARCHAR(250) NOT NULL,
  `admin` ENUM('false', 'true') NOT NULL DEFAULT 'false',
  PRIMARY KEY (`id`),
  UNIQUE INDEX `users_email_unique` (`email` ASC)
) ENGINE=InnoDB DEFAULT CHARSET=utf8;


CREATE TABLE `domains` (
  `id` int(11) NOT NULL AUTO_INCREMENT,
  `domain` varchar(255) NOT NULL,
  `disabled` ENUM('false', 'true') NOT NULL DEFAULT 'false',
  PRIMARY KEY (`id`),
  UNIQUE INDEX `domains_domain_unique` (`domain`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8;


CREATE TABLE `records` (
  `id` int(11) NOT NULL AUTO_INCREMENT,
  `domain_id` int(11) NOT NULL,
  `name` varchar(255) NOT NULL,
  `type` varchar(10) NOT NULL,
  `content` varchar(8192) NOT NULL,
  `ttl` int(11) NOT NULL,
  `priority` int(11),
  `changed_at` int(11) NOT NULL,
  `changed_by` int(11),
  `disabled` ENUM('false', 'true') NOT NULL DEFAULT 'false',
  PRIMARY KEY (`id`),
  CONSTRAINT `records_domain_id` FOREIGN KEY (`domain_id`) REFERENCES `domains` (`id`) ON DELETE CASCADE ON UPDATE CASCADE,
  CONSTRAINT `records_changed_by` FOREIGN KEY (`changed_by`) REFERENCES `users` (`id`) ON DELETE SET NULL ON UPDATE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8;


CREATE TABLE `domain_access` (
  `user_id` int(11) NOT NULL,
  `domain_id` int(11) NOT NULL,
  `level` ENUM('read', 'write', 'admin', 'owner') NOT NULL DEFAULT 'read',
  PRIMARY KEY (`user_id`,`domain_id`),
  CONSTRAINT `domain_access_user_id` FOREIGN KEY (`user_id`) REFERENCES `users` (`id`) ON DELETE CASCADE ON UPDATE CASCADE,
  CONSTRAINT `domain_access_domain_id` FOREIGN KEY (`domain_id`) REFERENCES `domains` (`id`) ON DELETE CASCADE ON UPDATE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8;
MYSQLQUERY
);

			// ------------------------------------------------------------------------
			// API Keys
			// ------------------------------------------------------------------------
			$dataChanges[3] = new DBChange(<<<MYSQLQUERY
CREATE TABLE `apikeys` (
  `id` int(11) NOT NULL AUTO_INCREMENT,
  `apikey` VARCHAR(250) NOT NULL,
  `user_id` int(11) NOT NULL,
  `description` VARCHAR(250) NOT NULL,
  `domains_read` ENUM('false', 'true') NOT NULL DEFAULT 'false',
  `domains_write` ENUM('false', 'true') NOT NULL DEFAULT 'false',
  `user_read` ENUM('false', 'true') NOT NULL DEFAULT 'false',
  `user_write` ENUM('false', 'true') NOT NULL DEFAULT 'false',
  PRIMARY KEY (`id`),
  CONSTRAINT `apikeys_user_id` FOREIGN KEY (`user_id`) REFERENCES `users` (`id`) ON DELETE CASCADE ON UPDATE CASCADE,
  UNIQUE INDEX `apikeys_apikey_user` (`apikey` ASC, `user_id` ASC)
) ENGINE=InnoDB DEFAULT CHARSET=utf8;
MYSQLQUERY
);

			// ------------------------------------------------------------------------
			// Suspendable Users
			// ------------------------------------------------------------------------
			$dataChanges[4] = new DBChange(<<<MYSQLQUERY
ALTER TABLE `users` ADD COLUMN `disabled` ENUM('false', 'true') NOT NULL DEFAULT 'false' AFTER `admin`;
MYSQLQUERY
);

			// ------------------------------------------------------------------------
			// Background Hooks
			// ------------------------------------------------------------------------
			$dataChanges[5] = new DBChange(<<<MYSQLQUERY
CREATE TABLE `hooks` (
  `id` int(11) NOT NULL AUTO_INCREMENT,
  `hook` varchar(64) NOT NULL,
  `args` varchar(8192) NOT NULL,
  PRIMARY KEY (`id`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8;
MYSQLQUERY
);

			// ------------------------------------------------------------------------
			// User Permissions - Part 1 - Add new permissions table
			// ------------------------------------------------------------------------
			$dataChanges[6] = new DBChange(<<<MYSQLQUERY
CREATE TABLE `permissions` (
  `user_id` int(11) NOT NULL,
  `permission` varchar(64) NOT NULL,
  PRIMARY KEY (`user_id`,`permission`),
  CONSTRAINT `permissions_user_id` FOREIGN KEY (`user_id`) REFERENCES `users` (`id`) ON DELETE CASCADE ON UPDATE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8;
MYSQLQUERY
);

			// ------------------------------------------------------------------------
			// User Permissions - Part 2 - Convert old admins
			// ------------------------------------------------------------------------
			$dataChanges[7] = new class(null) extends DBChange {
				public function run($pdo) {
					$this->result = TRUE;

					$failed = false;
					$setQuery = 'INSERT INTO permissions (`user_id`, `permission`) VALUES (:user, :permission)';
					$setStatement = $pdo->prepare($setQuery);

					$rows = (new Search($pdo, 'users', ['id', 'email']))->where('admin', 'true')->getRows();

					if (count($rows) > 0) {
						echo "\n";
						foreach ($rows as $row) {
							echo "\t", 'Setting admin permissions for: ', $row['email'], ' - ';
							foreach (['domains_stats', 'manage_domains', 'domains_create', 'manage_users', 'manage_permissions', 'impersonate_users'] as $permission) {
								echo $permission, ' ';
								$res = $setStatement->execute([':user' => $row['id'], ':permission' => $permission]);
								if (!$res) {
									$failed = true;
									$this->result = $setStatement->errorInfo()[2];
									break;
								}
							}
							if ($failed) {
								echo '- Failed.', "\n";
								break;
							} else {
								echo '- Done.', "\n";
							}
						}
					} else {
						echo 'success', "\n";
					}

					return $this->result === true;
				}
			};

			// ------------------------------------------------------------------------
			// User Permissions - Part 3 - Remove admin column
			// ------------------------------------------------------------------------
			$dataChanges[8] = new DBChange(<<<MYSQLQUERY
  ALTER TABLE `users` DROP COLUMN `admin`;
MYSQLQUERY
);

			// ------------------------------------------------------------------------
			// 2FA Keys
			// ------------------------------------------------------------------------
			$dataChanges[9] = new DBChange(<<<MYSQLQUERY
CREATE TABLE `twofactorkeys` (
  `id` int(11) NOT NULL AUTO_INCREMENT,
  `user_id` int(11) NOT NULL,
  `key` VARCHAR(250) NOT NULL,
  `description` VARCHAR(250) NOT NULL,
  `lastused` int(11) NOT NULL,
  PRIMARY KEY (`id`),
  CONSTRAINT `twofactorkeys_user_id` FOREIGN KEY (`user_id`) REFERENCES `users` (`id`) ON DELETE CASCADE ON UPDATE CASCADE,
  UNIQUE INDEX `twofactorkeys_apikey_user` (`key` ASC, `user_id` ASC)
) ENGINE=InnoDB DEFAULT CHARSET=utf8;
MYSQLQUERY
);

			// ------------------------------------------------------------------------
			// Improved 2FA Keys
			// ------------------------------------------------------------------------
			$dataChanges[10] = new DBChange(<<<MYSQLQUERY
ALTER TABLE `twofactorkeys`
  ADD COLUMN `created` int(11) NOT NULL AFTER `description`,
  ADD COLUMN `active` ENUM('false', 'true') NOT NULL DEFAULT 'false' AFTER `lastused`;
MYSQLQUERY
);

			// ------------------------------------------------------------------------
			// Default Record TTL
			// ------------------------------------------------------------------------
			$dataChanges[11] = new DBChange(<<<MYSQLQUERY
ALTER TABLE `domains` ADD COLUMN `defaultttl` int(11) NOT NULL DEFAULT '86400' AFTER `domain`;
MYSQLQUERY
);


			// ------------------------------------------------------------------------
			// Add times to API Keys
			// ------------------------------------------------------------------------
			$dataChanges[12] = new DBChange(<<<MYSQLQUERY
ALTER TABLE `apikeys`
  ADD COLUMN `lastused` int(11) NOT NULL AFTER `description`,
  ADD COLUMN `created` int(11) NOT NULL AFTER `description`;
MYSQLQUERY
);

			// ------------------------------------------------------------------------
			// Domain Keys
			// ------------------------------------------------------------------------
			$dataChanges[13] = new DBChange(<<<MYSQLQUERY
CREATE TABLE `domainkeys` (
  `id` int(11) NOT NULL AUTO_INCREMENT,
  `domainkey` VARCHAR(250) NOT NULL,
  `domain_id` int(11) NOT NULL,
  `description` VARCHAR(250) NOT NULL,
  `lastused` int(11) NOT NULL,
  `created` int(11) NOT NULL,
  `domains_write` ENUM('false', 'true') NOT NULL DEFAULT 'false',
  PRIMARY KEY (`id`),
  CONSTRAINT `domainkeys_user_id` FOREIGN KEY (`domain_id`) REFERENCES `domains` (`id`) ON DELETE CASCADE ON UPDATE CASCADE,
  UNIQUE INDEX `domainkeys_domainkey_domain` (`domainkey` ASC, `domain_id` ASC)
) ENGINE=InnoDB DEFAULT CHARSET=utf8;
MYSQLQUERY
);


			// ------------------------------------------------------------------------
			// User registration
			// ------------------------------------------------------------------------
			$dataChanges[14] = new DBChange(<<<MYSQLQUERY
	ALTER TABLE `users` ADD COLUMN `verifycode` VARCHAR(64) DEFAULT NULL AFTER `password`;
	ALTER TABLE `users` ADD COLUMN `disabledreason` VARCHAR(250) DEFAULT NULL AFTER `disabled`;
MYSQLQUERY
);

			// ------------------------------------------------------------------------
			// User Custom Data
			// ------------------------------------------------------------------------
			$dataChanges[15] = new DBChange(<<<MYSQLQUERY
CREATE TABLE `usercustomdata` (
  `id` int(11) NOT NULL AUTO_INCREMENT,
  `user_id` int(11) NOT NULL,
  `key` VARCHAR(250) NOT NULL,
  `value` TEXT,
  PRIMARY KEY (`id`),
  CONSTRAINT `usercustomdata_user_id` FOREIGN KEY (`user_id`) REFERENCES `users` (`id`) ON DELETE CASCADE ON UPDATE CASCADE,
  UNIQUE INDEX `usercustomdata_key_user` (`key` ASC, `user_id` ASC)
) ENGINE=InnoDB DEFAULT CHARSET=utf8;
MYSQLQUERY
);

			// ------------------------------------------------------------------------
			// Domain Hooks
			// ------------------------------------------------------------------------
			$dataChanges[16] = new DBChange(<<<MYSQLQUERY
CREATE TABLE `domainhooks` (
  `id` int(11) NOT NULL AUTO_INCREMENT,
  `domain_id` int(11) NOT NULL,
  `url` VARCHAR(250) NOT NULL,
  `password` VARCHAR(250) NOT NULL,
  `lastused` int(11) NOT NULL,
  `created` int(11) NOT NULL,
  `disabled` ENUM('false', 'true') NOT NULL DEFAULT 'false',
  PRIMARY KEY (`id`),
  CONSTRAINT `domainhooks_domain_id` FOREIGN KEY (`domain_id`) REFERENCES `domains` (`id`) ON DELETE CASCADE ON UPDATE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8;
MYSQLQUERY
);

			// ------------------------------------------------------------------------
			// 2FA Saved Devices
			// ------------------------------------------------------------------------
			$dataChanges[17] = new DBChange(<<<MYSQLQUERY
CREATE TABLE `twofactordevices` (
  `id` int(11) NOT NULL AUTO_INCREMENT,
  `user_id` int(11) NOT NULL,
  `deviceid` VARCHAR(250) NOT NULL,
  `description` VARCHAR(250) NOT NULL,
  `lastused` int(11) NOT NULL,
  `created` int(11) NOT NULL,
  PRIMARY KEY (`id`),
  CONSTRAINT `twofactordevices_user_id` FOREIGN KEY (`user_id`) REFERENCES `users` (`id`) ON DELETE CASCADE ON UPDATE CASCADE,
  UNIQUE INDEX `twofactordevices_deviceid_user` (`deviceid` ASC, `user_id` ASC)
) ENGINE=InnoDB DEFAULT CHARSET=utf8;
MYSQLQUERY
);

			// ------------------------------------------------------------------------
			// Accept Terms
			// ------------------------------------------------------------------------
			$dataChanges[18] = new DBChange(<<<MYSQLQUERY
	ALTER TABLE `users` ADD COLUMN `acceptterms` int(11) NOT NULL DEFAULT -1 AFTER `verifycode`;
MYSQLQUERY
);


			// ------------------------------------------------------------------------
			// Zone Keys
			// ------------------------------------------------------------------------
			$dataChanges[19] = new DBChange(<<<MYSQLQUERY
CREATE TABLE `zonekeys` (
  `id` int(11) NOT NULL AUTO_INCREMENT,
  `key_id` int(11) NOT NULL,
  `domain_id` int(11) NOT NULL,
  `flags` int(11) NOT NULL,
  `keyprivate` TEXT,
  `keypublic` TEXT,
  `created` int(11) NOT NULL,
  `publish` int(11) NOT NULL,
  `activate` int(11) NOT NULL,
  `revoke` int(11),
  `inactive` int(11),
  `delete` int(11),
  `syncPublish` int(11),
  `syncDelete` int(11),
  `comment` VARCHAR(250),
  PRIMARY KEY (`id`),
  CONSTRAINT `zonekeys_domain_id` FOREIGN KEY (`domain_id`) REFERENCES `domains` (`id`) ON DELETE CASCADE ON UPDATE CASCADE,
  UNIQUE INDEX `zonekeys_keyid_domainid` (`domain_id` ASC, `key_id` ASC)
) ENGINE=InnoDB DEFAULT CHARSET=utf8;
MYSQLQUERY
);

			// ------------------------------------------------------------------------
			// NSEC3PARAMS
			// ------------------------------------------------------------------------
			$dataChanges[20] = new DBChange(<<<MYSQLQUERY
ALTER TABLE `domains` ADD COLUMN `nsec3params` varchar(50) DEFAULT NULL AFTER `defaultttl`;
MYSQLQUERY
);

			// ------------------------------------------------------------------------
			// Additional 2FA Key Types
			// ------------------------------------------------------------------------
			$dataChanges[21] = new DBChange(<<<MYSQLQUERY
ALTER TABLE `twofactorkeys`
  ADD COLUMN `type` VARCHAR(32) NOT NULL DEFAULT 'rfc6238' AFTER `active`,
  ADD COLUMN `onetime` ENUM('false', 'true') NOT NULL DEFAULT 'false' AFTER `type`;
MYSQLQUERY
);

			// ------------------------------------------------------------------------
			// 2FA Key expiry times
			// ------------------------------------------------------------------------
			$dataChanges[22] = new DBChange(<<<MYSQLQUERY
ALTER TABLE `twofactorkeys` ADD COLUMN `expires` int(11) NOT NULL DEFAULT '0' AFTER `lastused`;
MYSQLQUERY
);

			// ------------------------------------------------------------------------
			// 2FA Key "internal" keys.
			// ------------------------------------------------------------------------
			$dataChanges[23] = new DBChange(<<<MYSQLQUERY
ALTER TABLE `twofactorkeys`
  ADD COLUMN `internal` ENUM('false', 'true') NOT NULL DEFAULT 'false' AFTER `onetime`,
  ADD COLUMN `internaldata` TEXT AFTER `internal`;
MYSQLQUERY
);

			// ------------------------------------------------------------------------
			// Articles
			// ------------------------------------------------------------------------
			$dataChanges[24] = new DBChange(<<<MYSQLQUERY
CREATE TABLE `articles` (
  `id` int(11) NOT NULL AUTO_INCREMENT,
  `title` TEXT NOT NULL,
  `content` TEXT NOT NULL,
  `contentfull` TEXT,
  `created` int(11) NOT NULL,
  `visiblefrom` int(11) NOT NULL,
  `visibleuntil` int(11) NOT NULL,
  PRIMARY KEY (`id`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8;

-- Sun Sep 10 22:05:34 2017 +0100
INSERT INTO articles (title, content, created, visiblefrom, visibleuntil) VALUES ('2017-09-10 - Domain Statistics.', 'Domain query statistics are now available from the API and from the zone details section.', 1505077534, 1505077534, -1);

-- Wed Sep 13 00:34:56 2017 +0100
INSERT INTO articles (title, content, created, visiblefrom, visibleuntil) VALUES ('2017-09-13 - DNSSEC Support is now live.', 'Zones are automatically signed, with DS records available in the zone details section.', 1505259296, 1505259296, -1);

-- Sun Sep 24 03:12:30 2017 +0100
INSERT INTO articles (title, content, created, visiblefrom, visibleuntil) VALUES ('2017-09-24 - Domain display default page.', 'A new setting has been added to the user-profile to change the default page displayed when viewing a domain to be either the "Records" or "Zone Details" page.', 1506219150, 1506219150, -1);

-- Sun Nov 26 18:39:30 2017 +0000
INSERT INTO articles (title, content, created, visiblefrom, visibleuntil) VALUES ('2017-11-26 - Domain Hooks, 2FA Changes, CNAME Validation.', 'Support has now been added for Domain Hooks which get called whenever records on a domain are changed. There has also been some minor changes to the 2FA login flow (2FA Code is now requested on a separate page, and devices can be saved to bypass the 2FA requirement in future), and CNAME-and-other-records validation has been added.', 1511721570, 1511721570, -1);

MYSQLQUERY
);

			// ------------------------------------------------------------------------
			// Avatar options
			// ------------------------------------------------------------------------
			$dataChanges[25] = new DBChange(<<<MYSQLQUERY
	ALTER TABLE `users` ADD COLUMN `avatar` varchar(255) NOT NULL DEFAULT 'gravatar' AFTER `acceptterms`;
MYSQLQUERY
);

			// ------------------------------------------------------------------------
			// 2FA Key "push-based" keys.
			// ------------------------------------------------------------------------
			$dataChanges[26] = new DBChange(<<<MYSQLQUERY
ALTER TABLE `twofactorkeys` ADD COLUMN `push` ENUM('false', 'true') NOT NULL DEFAULT 'false' AFTER `active`;
MYSQLQUERY
);

			// ------------------------------------------------------------------------
			// 2FA Key "code-based" keys.
			// ------------------------------------------------------------------------
			$dataChanges[27] = new DBChange(<<<MYSQLQUERY
ALTER TABLE `twofactorkeys` ADD COLUMN `code` ENUM('false', 'true') NOT NULL DEFAULT 'true' AFTER `active`;
MYSQLQUERY
);

			// ------------------------------------------------------------------------
			// Domain Aliases
			// ------------------------------------------------------------------------
			$dataChanges[28] = new DBChange(<<<MYSQLQUERY
ALTER TABLE `domains`
  ADD COLUMN `aliasof` int(11) DEFAULT NULL AFTER `nsec3params`,
  ADD CONSTRAINT `domains_aliasof_domain_id` FOREIGN KEY (`aliasof`) REFERENCES `domains` (`id`) ON DELETE CASCADE ON UPDATE CASCADE;
MYSQLQUERY
);

			// ------------------------------------------------------------------------
			// Domain Aliases - Fix Constraint.
			// ------------------------------------------------------------------------
			$dataChanges[29] = new DBChange(<<<MYSQLQUERY
ALTER TABLE `domains` DROP FOREIGN KEY `domains_aliasof_domain_id`;
ALTER TABLE `domains` DROP INDEX `domains_aliasof_domain_id`;
ALTER TABLE `domains` ADD CONSTRAINT `domains_aliasof_domain_id` FOREIGN KEY (`aliasof`) REFERENCES `domains` (`id`) ON DELETE SET NULL ON UPDATE CASCADE;
MYSQLQUERY
);

			// ------------------------------------------------------------------------
			// User Domain Custom Data
			// ------------------------------------------------------------------------
			$dataChanges[30] = new DBChange(<<<MYSQLQUERY
CREATE TABLE `userdomaincustomdata` (
  `id` int(11) NOT NULL AUTO_INCREMENT,
  `user_id` int(11) NOT NULL,
  `domain_id` int(11) NOT NULL,
  `key` VARCHAR(250) NOT NULL,
  `value` TEXT,
  PRIMARY KEY (`id`),
  CONSTRAINT `userdomaincustomdata_user_id` FOREIGN KEY (`user_id`) REFERENCES `users` (`id`) ON DELETE CASCADE ON UPDATE CASCADE,
  CONSTRAINT `userdomaincustomdata_domain_id` FOREIGN KEY (`domain_id`) REFERENCES `domains` (`id`) ON DELETE CASCADE ON UPDATE CASCADE,
  UNIQUE INDEX `userdomaincustomdata_key_user_domain` (`key` ASC, `user_id` ASC, `domain_id` ASC)
) ENGINE=InnoDB DEFAULT CHARSET=utf8;
MYSQLQUERY
);

			// ------------------------------------------------------------------------
			// User Domain Custom Data Indexes
			// ------------------------------------------------------------------------
			$dataChanges[31] = new DBChange(<<<MYSQLQUERY
ALTER TABLE `userdomaincustomdata` ADD INDEX `userdomaincustomdata_key_user` (`key` ASC, `user_id` ASC);
ALTER TABLE `userdomaincustomdata` ADD INDEX `userdomaincustomdata_user` (`user_id` ASC);
MYSQLQUERY
);

			// ------------------------------------------------------------------------
			// Drop old hooks table.
			// ------------------------------------------------------------------------
			$dataChanges[32] = new DBChange(<<<MYSQLQUERY
DROP TABLE `hooks`;
MYSQLQUERY
);

			// ------------------------------------------------------------------------
			// Jobs Table
			// ------------------------------------------------------------------------
			$dataChanges[33] = new DBChange(<<<MYSQLQUERY
CREATE TABLE `jobs` (
  `id` int(11) NOT NULL AUTO_INCREMENT,
  `name` varchar(64) NOT NULL,
  `data` TEXT,
  `created` int(11) NOT NULL,
  `started` int(11) NOT NULL,
  `finished` int(11) NOT NULL,
  `state` ENUM('created', 'started', 'finished', 'error') NOT NULL DEFAULT 'created',
  PRIMARY KEY (`id`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8;
MYSQLQUERY
);

			// ------------------------------------------------------------------------
			// Jobs Table - Fix not-null fields.
			// ------------------------------------------------------------------------
			$dataChanges[34] = new DBChange(<<<MYSQLQUERY
ALTER TABLE `jobs` MODIFY `started` int(11);
ALTER TABLE `jobs` MODIFY `finished` int(11);
MYSQLQUERY
);

			// ------------------------------------------------------------------------
			// Jobs Table - Add result column.
			// ------------------------------------------------------------------------
			$dataChanges[35] = new DBChange(<<<MYSQLQUERY
ALTER TABLE `jobs` ADD COLUMN `result` varchar(1024) DEFAULT NULL AFTER `state`;
MYSQLQUERY
);

			// ------------------------------------------------------------------------
			// Job Logs
			// ------------------------------------------------------------------------
			$dataChanges[36] = new DBChange(<<<MYSQLQUERY
CREATE TABLE `joblogs` (
  `id` int(11) NOT NULL AUTO_INCREMENT,
  `job_id` int(11) NOT NULL,
  `time` int(11) NOT NULL,
  `data` BLOB,
  PRIMARY KEY (`id`),
  CONSTRAINT `joblogs_job_id` FOREIGN KEY (`job_id`) REFERENCES `jobs` (`id`) ON DELETE CASCADE ON UPDATE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8;
MYSQLQUERY
);

			// ------------------------------------------------------------------------
			// Job Dependencies
			// ------------------------------------------------------------------------
			$dataChanges[37] = new DBChange(<<<MYSQLQUERY
CREATE TABLE `job_depends` (
  `parent_id` int(11) NOT NULL,
  `child_id` int(11) NOT NULL,
  PRIMARY KEY (`parent_id`,`child_id`),
  CONSTRAINT `job_depends_parent_id` FOREIGN KEY (`parent_id`) REFERENCES `jobs` (`id`) ON DELETE CASCADE ON UPDATE CASCADE,
  CONSTRAINT `job_depends_child_id` FOREIGN KEY (`child_id`) REFERENCES `jobs` (`id`) ON DELETE CASCADE ON UPDATE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8;

ALTER TABLE `jobs` MODIFY `state` ENUM('created', 'blocked', 'started', 'finished', 'error') NOT NULL DEFAULT 'created';
MYSQLQUERY
);

			// ------------------------------------------------------------------------
			// Cross-Domain RRCLONE records depend on a remote domain.
			// ------------------------------------------------------------------------
			$dataChanges[38] = new DBChange(<<<MYSQLQUERY
ALTER TABLE `records` ADD COLUMN `remote_domain_id` int(11) DEFAULT NULL AFTER `domain_id`;
ALTER TABLE `records` ADD CONSTRAINT `records_remote_domain_id` FOREIGN KEY (`remote_domain_id`) REFERENCES `domains` (`id`) ON DELETE SET NULL ON UPDATE CASCADE;
MYSQLQUERY
);

			// ------------------------------------------------------------------------
			// Block Regexes
			// ------------------------------------------------------------------------
			$dataChanges[39] = new DBChange(<<<MYSQLQUERY
CREATE TABLE `blockregexes` (
  `id` int(11) NOT NULL AUTO_INCREMENT,
  `regex` VARCHAR(250) NOT NULL,
  `comment` VARCHAR(250),
  `created` int(11) NOT NULL,
  `signup_name` ENUM('false', 'true') NOT NULL DEFAULT 'false',
  `signup_email` ENUM('false', 'true') NOT NULL DEFAULT 'false',
  `domain_name` ENUM('false', 'true') NOT NULL DEFAULT 'false',
  PRIMARY KEY (`id`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8;
MYSQLQUERY
);

			// ------------------------------------------------------------------------
			// API-KEY validation Regex
			// ------------------------------------------------------------------------
			$dataChanges[40] = new DBChange(<<<MYSQLQUERY
ALTER TABLE `apikeys` ADD COLUMN `recordregex` TEXT AFTER `domains_write`;
MYSQLQUERY
);

			// ------------------------------------------------------------------------
			// Domain-KEY validation Regex
			// ------------------------------------------------------------------------
			$dataChanges[41] = new DBChange(<<<MYSQLQUERY
ALTER TABLE `domainkeys` ADD COLUMN `recordregex` TEXT AFTER `domains_write`;
MYSQLQUERY
);

			// ------------------------------------------------------------------------
			// API-KEYs with admin feature access
			// ------------------------------------------------------------------------
			$dataChanges[42] = new DBChange(<<<MYSQLQUERY
ALTER TABLE `apikeys` ADD COLUMN `admin_features` ENUM('false', 'true') NOT NULL DEFAULT 'false' AFTER `user_write`;
MYSQLQUERY
);

			// ------------------------------------------------------------------------
			// Record Comments
			// ------------------------------------------------------------------------
			$dataChanges[43] = new DBChange(<<<MYSQLQUERY
ALTER TABLE `records` ADD COLUMN `comment` TEXT AFTER `changed_by`;
MYSQLQUERY
);

			// ------------------------------------------------------------------------
			// Domain State Verification
			// ------------------------------------------------------------------------
			$dataChanges[44] = new DBChange(<<<MYSQLQUERY
ALTER TABLE `domains` ADD COLUMN `verificationstate` varchar(255) NOT NULL DEFAULT 'unknown' AFTER `nsec3params`;
ALTER TABLE `domains` ADD COLUMN `verificationstatetime` int(11) NOT NULL DEFAULT '0' AFTER `verificationstate`;
ALTER TABLE `domains` ADD INDEX `domainverificationstate` (`verificationstate` ASC);
ALTER TABLE `domains` ADD INDEX `domainverificationtime` (`verificationstatetime` ASC);
ALTER TABLE `domains` ADD INDEX `domainverificationstatetime` (`verificationstate` ASC, `verificationstatetime` ASC);
MYSQLQUERY
);

			// ------------------------------------------------------------------------
			// Add cancelled state to jobs
			// ------------------------------------------------------------------------
			$dataChanges[45] = new DBChange(<<<MYSQLQUERY
ALTER TABLE `jobs` MODIFY `state` ENUM('created', 'blocked', 'started', 'finished', 'error', 'cancelled') NOT NULL DEFAULT 'created';
MYSQLQUERY
);

			// ------------------------------------------------------------------------
			// Job reason field
			// ------------------------------------------------------------------------
			$dataChanges[46] = new DBChange(<<<MYSQLQUERY
ALTER TABLE `jobs` ADD COLUMN `reason` varchar(255) DEFAULT NULL AFTER `data`;
MYSQLQUERY
);

			// ------------------------------------------------------------------------
			// Job provenance tracking
			// ------------------------------------------------------------------------
			$dataChanges[47] = new DBChange(<<<MYSQLQUERY
ALTER TABLE `jobs` ADD COLUMN `created_by_job` INT(11) NULL DEFAULT NULL AFTER `reason`;
ALTER TABLE `jobs` ADD CONSTRAINT `job_created_by` FOREIGN KEY (`created_by_job`) REFERENCES `jobs`(`id`) ON DELETE SET NULL ON UPDATE CASCADE;
MYSQLQUERY
);

			// ------------------------------------------------------------------------
			// RRCLONE hash tracking for cascade optimization
			// ------------------------------------------------------------------------
			$dataChanges[48] = new DBChange(<<<MYSQLQUERY
ALTER TABLE `records` ADD COLUMN `remote_value_hash` VARCHAR(64) DEFAULT NULL AFTER `remote_domain_id`;
MYSQLQUERY
);

			// ------------------------------------------------------------------------
			// DNSSEC verification state tracking
			// ------------------------------------------------------------------------
			$dataChanges[49] = new DBChange(<<<MYSQLQUERY
ALTER TABLE `zonekeys` ADD COLUMN `is_signing` ENUM('false','true') DEFAULT NULL AFTER `comment`;
ALTER TABLE `zonekeys` ADD COLUMN `at_parent` ENUM('false','true') DEFAULT NULL AFTER `is_signing`;
ALTER TABLE `zonekeys` ADD COLUMN `signing_check_time` int(11) NOT NULL DEFAULT 0 AFTER `at_parent`;
ALTER TABLE `domains` ADD COLUMN `dnssecstate` varchar(255) DEFAULT 'unknown' AFTER `verificationstatetime`;
MYSQLQUERY
);

			// ------------------------------------------------------------------------
			// Audit Log
			// ------------------------------------------------------------------------
			$dataChanges[50] = new DBChange(<<<MYSQLQUERY
CREATE TABLE `audit_log` (
  `id` BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  `time` INT UNSIGNED NOT NULL,
  `actor` VARCHAR(255) NOT NULL DEFAULT '',
  `type` VARCHAR(100) NOT NULL,
  `args` TEXT NOT NULL,
  `summary` TEXT NOT NULL,
  `extendedsummary` TEXT NOT NULL DEFAULT '',
  PRIMARY KEY (`id`),
  INDEX `idx_audit_time` (`time`),
  INDEX `idx_audit_type` (`type`),
  INDEX `idx_audit_actor` (`actor`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;
MYSQLQUERY
);

			// ------------------------------------------------------------------------
			// Expired jobs, and index for finding stuck jobs.
			// ------------------------------------------------------------------------
			$dataChanges[51] = new DBChange(<<<MYSQLQUERY
ALTER TABLE `jobs` MODIFY `state` ENUM('created', 'blocked', 'started', 'finished', 'error', 'cancelled', 'expired') NOT NULL DEFAULT 'created';
ALTER TABLE `jobs` ADD INDEX `jobstatecreated` (`state` ASC, `created` ASC);
MYSQLQUERY
);

			// ------------------------------------------------------------------------
			// Index for looking up records by name within a domain.
			// ------------------------------------------------------------------------
			$dataChanges[52] = new DBChange(<<<MYSQLQUERY
ALTER TABLE `records` ADD INDEX `records_domain_id_name` (`domain_id` ASC, `name` ASC);
MYSQLQUERY
);

			// ------------------------------------------------------------------------
			// Delegation state for zones with a hosted parent.
			// ------------------------------------------------------------------------
			$dataChanges[53] = new DBChange(<<<MYSQLQUERY
ALTER TABLE `domains` ADD COLUMN `delegationstate` varchar(255) DEFAULT 'unknown' AFTER `dnssecstate`;
MYSQLQUERY
);

			// ------------------------------------------------------------------------
			// A WebAuthn credential can only be registered once, by anyone.
			//
			// Other key types only need to be unique per user, and a key that
			// has not been verified yet holds its challenge not a credential.
			// ------------------------------------------------------------------------
			$dataChanges[54] = new DBChange(<<<MYSQLQUERY
ALTER TABLE `twofactorkeys`
  ADD COLUMN `webauthnkey` VARCHAR(250) GENERATED ALWAYS AS (IF(`type` IN ('webauthn', 'passkey') AND `active` = 'true', `key`, NULL)) VIRTUAL,
  ADD UNIQUE INDEX `twofactorkeys_webauthnkey` (`webauthnkey` ASC);
MYSQLQUERY
);

			// ------------------------------------------------------------------------
			// SSO Identities
			//
			// The subject is up to the provider, and is case-sensitive.
			// ------------------------------------------------------------------------
			$dataChanges[55] = new DBChange(<<<MYSQLQUERY
CREATE TABLE `user_identities` (
  `id` int(11) NOT NULL AUTO_INCREMENT,
  `user_id` int(11) NOT NULL,
  `provider` VARCHAR(64) NOT NULL,
  `subject` VARCHAR(255) CHARACTER SET utf8mb4 COLLATE utf8mb4_bin NOT NULL,
  `refresh_token` TEXT DEFAULT NULL,
  `refresh_lifetime` int(11) NOT NULL DEFAULT 0,
  `access_lifetime` int(11) NOT NULL DEFAULT 0,
  `lastrefresh` int(11) NOT NULL DEFAULT 0,
  `lastlogin` int(11) NOT NULL DEFAULT 0,
  `created` int(11) NOT NULL DEFAULT 0,
  `stale` ENUM('false', 'true') NOT NULL DEFAULT 'false',
  PRIMARY KEY (`id`),
  UNIQUE INDEX `user_identities_provider_subject` (`provider` ASC, `subject` ASC),
  UNIQUE INDEX `user_identities_user_id` (`user_id` ASC),
  CONSTRAINT `user_identities_user_id` FOREIGN KEY (`user_id`) REFERENCES `users` (`id`) ON DELETE CASCADE ON UPDATE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;
MYSQLQUERY
);

			// ------------------------------------------------------------------------
			// Domain access that is managed by an SSO provider.
			// ------------------------------------------------------------------------
			$dataChanges[56] = new DBChange(<<<MYSQLQUERY
ALTER TABLE `domain_access` ADD COLUMN `managed_by` VARCHAR(64) DEFAULT NULL AFTER `level`;
MYSQLQUERY
);

			return $dataChanges;
		}
	}
