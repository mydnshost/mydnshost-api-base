<?php
	// Database Details
	$database['server'] = getEnvOrDefault('DB_SERVER', 'localhost');
	$database['type'] = getEnvOrDefault('DB_SERVER_TYPE', 'mysql');
	$database['username'] = getEnvOrDefault('DB_SERVER_USERNAME', 'dnsapi');
	$database['password'] = getEnvOrDefault('DB_SERVER_PASSWORD', 'dnsapi');
	$database['database'] = getEnvOrDefault('DB_SERVER_DATABASE', 'dnsapi');

	// Secret for JWT Tokens
	// Must be at least 12 characters in length, contain upper and lower case
	// letters, a number, and a special character `*&!@%^#$``
	$config['jwtsecret'] = getEnvOrDefault('JWT_SECRET', 'S0M3SEcr3t!#');

	// Config for redis.
	//
	// This will be used for sessions and by job workers for locking.
	$config['redis'] = getEnvOrDefault('REDIS_HOST', '');
	$config['redisPort'] = getEnvOrDefault('REDIS_PORT', 6379);
	$config['redisSessionPrefix'] = getEnvOrDefault('REDIS_SESSION_PREFIX', 'MyDNSHost-API-Session');

	// Config for Site registration
	$config['register_enabled'] = parseBool(getEnvOrDefault('ALLOW_REGISTER', 'true'));
	$config['register_manual_verify'] = parseBool(getEnvOrDefault('REGISTER_MANUAL_VERIFY', 'false'));
	$config['register_permissions'] = explode(',', getEnvOrDefault('REGISTER_PERMISSIONS', 'domains_create'));
	$config['register_require_terms'] = parseBool(getEnvOrDefault('REGISTER_REQUIRE_TERMS', 'true'));

	// Allow users to log in with a password or passkey.
	//
	// If this is disabled then the only way to log in is with one of the SSO
	// providers below. It also disables registration and password resets.
	$config['local_login_enabled'] = parseBool(getEnvOrDefault('ALLOW_LOCAL_LOGIN', 'true'));

	// SSO (OpenID Connect) providers
	//
	// This is an array of `id => settings`, and can be loaded from a json file.
	// The ID is stored against users who are linked to the provider so can not
	// be changed later (users linked to a provider that is not listed here are
	// treated as suspended), and is also part of the redirect URI that the provider
	// needs to allow: `<SSO_FRONTEND_URL>/sso/<id>/callback`
	//
	// Settings:
	//   - name: Name to show to users.
	//   - issuer: Issuer URL.
	//   - client_id, client_secret (or client_secret_file)
	//   - scopes: Scopes to ask for. The default is `openid profile email
	//        offline_access`, and also `entitlements` if we are managing
	//        anything or using require_entitlement. offline_access gets us a
	//        refresh token, without one we can't tell when someone is no
	//        longer allowed to log in. Anyone that we've not been able to
	//        check for 7 days (because we have no refresh token for them, or
	//        the provider isn't answering) is treated as no longer allowed
	//        until they next log in or we manage to check again.
	//   - require_email_verified: Ignore the user's email address unless the
	//        provider says that it is verified. Set this to false to trust
	//        the provider's email addresses regardless, which includes using
	//        them to link existing users if `link` is auto. (Default: true)
	//   - link: How can existing users be linked to this provider?
	//        - auto: If the email address matches when they first log in with
	//             it.
	//        - manual: By the user, from their profile. This also works for
	//             providers that are set to auto.
	//        - none: They can't.
	//        (Default: auto if require_email_verified is true, else none)
	//   - allow_create: Create an account for anyone who logs in without
	//        already having one. (Default: false)
	//   - accept_terms: Users of this provider don't need to be asked to
	//        accept our terms. (Default: false)
	//   - manage_permissions: `all` if the provider is in charge of what
	//        permissions users have, or `none`. (Default: none)
	//   - manage_domains: Can the provider give users access to domains?
	//        (Default: false)
	//   - claim: Claim that contains a list of what the user should have.
	//        (Default: entitlements)
	//        - `<permission>`, eg `manage_domains`
	//        - `domain:<domain>:<owner|admin|write|read|none>`
	//   - require_entitlement: Only allow users that have this in `claim`, eg
	//        `login`. Without it they can't log in, and if they lose it then
	//        they are treated the same as if the provider had told us that
	//        they can't log in any more, except that this ends by itself if
	//        they get it back. (Default: not required)
	//        This is needed for authentik to notice users who are removed from
	//        the application, as it only checks that when they log in.
	//   - refresh_interval: How often (seconds) to check that users who are
	//        not logged in to the site are still allowed to be, if the provider
	//        doesn't say how long its refresh tokens last. (Default: 86400)
	//
	// Also requires redis.
	$config['sso_providers'] = json_decode(file_get_contents(getEnvOrDefault('SSO_PROVIDERS_FILE', '/dev/null')), true) ?: [];

	// URL of the frontend as seen by users, which is where SSO providers will
	// send them back to. Defaults to SITE_URL.
	$config['sso_frontend_url'] = getEnvOrDefault('SSO_FRONTEND_URL', '');

	// Configuration for YUBIKEY Authentication
	$config['twofactor']['yubikey']['clientid'] = '12345';
	$config['twofactor']['yubikey']['secret'] = 'FOOBAR=';
	$config['twofactor']['yubikey']['enabled'] = false;

	// Configuration for AUTHY Authentication
	$config['twofactor']['authy']['clientid'] = '12345';
	$config['twofactor']['authy']['secret'] = 'FOOBAR=';
	$config['twofactor']['authy']['enabled'] = false;

	// Minimum terms time required to be considered "accepted".
	//
	// If this is not met, /userdata responses will show `"acceptterms": false`
	// and the frontend will prompt the user to accept the terms before
	// continuing.
	$config['minimum_terms_time'] = (int)getEnvOrDefault('TERMS_TIME', 1528752008);

	// Minimum terms time required to be able to use all API functions.
	//
	// This should be earlier than `minimum_terms_time` to allow API functions
	// to still work for a limited time after a change of terms (Users who have
	// never accepted the terms have a time of -1)
	//
	// If the terms are not accepted after this time then only `user_read` and
	// `user_write` permissions will be granted to a user logging in.
	//
	// This does not impact DomainKeys
	$config['api_minimum_terms_time'] = (int)getEnvOrDefault('API_TERMS_TIME', -2);

	// Allow users to delete their own account.
	$config['self_delete'] = parseBool(getEnvOrDefault('ALLOW_SELF_DELETE', 'true'));

	// General details (used by emails)
	$config['sitename'] = getEnvOrDefault('SITE_NAME', 'MyDNSHost');
	$config['siteurl'] = getEnvOrDefault('SITE_URL', 'https://mydnshost.co.uk/');

	// Configuration for WebAuthn (security keys and passkeys)
	//
	// Browsers only ever talk to the frontend, so the RP ID must be the host
	// of the frontend (or a parent of it) and the origins are the frontend's
	// origins (comma-separated), not the API's. These default to SITE_URL.
	//
	// Also requires redis.
	$config['twofactor']['webauthn']['rpid'] = getEnvOrDefault('WEBAUTHN_RP_ID', parse_url($config['siteurl'], PHP_URL_HOST));
	$config['twofactor']['webauthn']['rpname'] = getEnvOrDefault('WEBAUTHN_RP_NAME', $config['sitename']);
	$config['twofactor']['webauthn']['origins'] = array_filter(array_map('trim', explode(',', getEnvOrDefault('WEBAUTHN_ORIGINS', preg_replace('#^([a-z]+://[^/]+).*$#i', '$1', $config['siteurl'])))));

	// Template details (used by emails)
	$config['templates']['dir'] = getEnvOrDefault('TEMPLATE_DIR', __DIR__ . '/templates');
	$config['templates']['theme'] = getEnvOrDefault('TEMPLATE_THEME', 'default');
	$config['templates']['cache'] = getEnvOrDefault('TEMPLATE_CACHE', __DIR__ . '/templates_c');

	// Config for email sending
	$config['email']['enabled'] = parseBool(getEnvOrDefault('EMAIL_ENABLED', 'false'));
	$config['email']['server'] = getEnvOrDefault('EMAIL_SERVER', '');
	$config['email']['username'] = getEnvOrDefault('EMAIL_USERNAME', '');
	$config['email']['password'] = getEnvOrDefault('EMAIL_PASSWORD', '');
	$config['email']['from'] = getEnvOrDefault('EMAIL_FROM', 'dns@example.org');
	$config['email']['from_name'] = getEnvOrDefault('EMAIL_FROM_NAME', $config['sitename']);

	// Config for RabbitMQ
	$config['rabbitmq']['host'] = getEnvOrDefault('RABBITMQ_HOST', '127.0.0.1');
	$config['rabbitmq']['port'] = getEnvOrDefault('RABBITMQ_PORT', 5672);
	$config['rabbitmq']['user'] = getEnvOrDefault('RABBITMQ_USER', 'guest');
	$config['rabbitmq']['pass'] = getEnvOrDefault('RABBITMQ_PASS', 'guest');
	// Heartbeat in seconds. Must be longer than any job runs for on workers,
	// as heartbeats are only sent between jobs.
	$config['rabbitmq']['heartbeat'] = getEnvOrDefault('RABBITMQ_HEARTBEAT', 30);

	// Config for VictoriaLogs (container logs)
	$config['victorialogs']['url'] = getEnvOrDefault('VICTORIALOGS_URL', 'http://127.0.0.1:9428');

	function getJobWorkerConfig($w) {
		$result = [];
		$result['processes'] = getEnvOrDefault('WORKER_' . $w . '_PROCESSES', getEnvOrDefault('WORKER_PROCESSES', 1));
		$result['maxJobs'] = getEnvOrDefault('WORKER_' . $w . '_MAXJOBS', getEnvOrDefault('WORKER_MAXJOBS', 250));

		return $result;
	}

	function getJobWorkers($workerList) {
		$result = [];

		foreach (explode(',', $workerList) as $w) {
			if (empty($w)) { continue; }

			$includeWorker = true;
			if ($w[0] == '-') { $w = substr($w, 1); $includeWorker = false; }

			if ($w == '*') {
				foreach (recursiveFindFiles(__DIR__ . '/workers/workers') as $file) {
					$w = pathinfo($file, PATHINFO_FILENAME);

					$result[$w] = getJobWorkerConfig($w);
					$result[$w]['include'] = $includeWorker;
				}
			} else {
				$result[$w] = getJobWorkerConfig($w);
				$result[$w]['include'] = $includeWorker;
			}
		}

		return $result;
	}

	$config['jobworkers'] = getJobWorkers(getEnvOrDefault('WORKER_WORKERS', ''));

	// Default DNS Records
	$config['defaultRecords'] = [];
	$config['defaultRecords'][] = ['name' => '', 'type' => 'NS', 'content' => 'ns1.example.com'];
	$config['defaultRecords'][] = ['name' => '', 'type' => 'NS', 'content' => 'ns2.example.com'];
	$config['defaultRecords'][] = ['name' => '', 'type' => 'NS', 'content' => 'ns3.example.com'];

	// Default SOA
	$config['defaultSOA'] = ['primaryNS' => 'ns1.example.com.'];

	// Highest TTL bind will load in a signed zone. Must match max-zone-ttl in the
	// bind image's dnssec-policy, zone files are written with TTLs clamped to it.
	$config['hooks']['bind']['maxZoneTTL'] = 345600;

	// Influx DB
	$config['influx']['host'] = getEnvOrDefault('INFLUX_HOST', 'localhost');
	$config['influx']['port'] = getEnvOrDefault('INFLUX_PORT', '8086');
	$config['influx']['user'] = getEnvOrDefault('INFLUX_USER', '');
	$config['influx']['pass'] = getEnvOrDefault('INFLUX_PASS', '');
	$config['influx']['db'] = getEnvOrDefault('INFLUX_DB', 'MyDNSHost');

	// Domain Logs Source
	// $config['domainlogs']['source'] = getEnvOrDefault('DOMAINLOGS_SOURCE', 'file:/var/log/bind.log');
	$config['domainlogs']['source'] = getEnvOrDefault('DOMAINLOGS_SOURCE', 'docker:bind');

	// Admin elevation feature
	// When enabled, admin write operations require a short-lived admin token
	// obtained by verifying identity (2FA code or password re-entry).
	$config['admin_elevation_enabled'] = parseBool(getEnvOrDefault('ADMIN_ELEVATION_ENABLED', 'false'));
	$config['admin_elevation_type'] = getEnvOrDefault('ADMIN_ELEVATION_TYPE', '2fa'); // '2fa' or 'password'
	$config['admin_elevation_ttl'] = (int)getEnvOrDefault('ADMIN_ELEVATION_TTL', 900);
	$config['admin_jwtsecret'] = getEnvOrDefault('ADMIN_JWT_SECRET', '');

	// Local configuration.
	if (file_exists(dirname(__FILE__) . '/config.local.php')) {
		include(dirname(__FILE__) . '/config.local.php');
	}
