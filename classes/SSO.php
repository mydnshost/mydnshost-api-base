<?php

/**
 * Something went wrong with an SSO login, with a message that can be shown to
 * the user.
 */
class SSOException extends Exception { }

/**
 * Logging in using an external OpenID Connect provider.
 *
 * Users are either local (with a password, and maybe 2FA keys) or are linked
 * to exactly one account at one provider, never both.
 *
 * See config.php for what can be configured for a provider.
 */
class SSO {
	/** How long (seconds) someone has to log in once we have sent them away. */
	const STATE_TTL = 900;

	/**
	 * How long (seconds) we assume that someone is still allowed to log in
	 * for, if the provider hasn't been able to tell us either way.
	 */
	const MAX_AGE = 604800;

	/** What we can send someone to a provider for. */
	const PURPOSES = ['login', 'link', 'reauth', 'elevate'];

	private static $providers = NULL;
	private static $clients = [];

	/**
	 * Get all of the providers that can be used.
	 *
	 * @return Array of id => settings, with defaults filled in.
	 */
	public static function getProviders() {
		global $config;

		if (self::$providers !== NULL) { return self::$providers; }

		$result = [];
		if (!RedisHelper::isAvailable()) { return $result; }

		foreach ($config['sso_providers'] ?? [] as $id => $settings) {
			if (!preg_match('/^[a-z][a-z0-9_-]{0,63}$/', $id) || !is_array($settings)) {
				error_log('Ignoring SSO provider with invalid config: ' . $id);
				continue;
			}

			$provider = array_merge(['name' => ucfirst($id),
			                         'issuer' => '',
			                         'client_id' => '',
			                         'client_secret' => '',
			                         'scopes' => NULL,
			                         'require_email_verified' => true,
			                         'link' => NULL,
			                         'allow_create' => false,
			                         'accept_terms' => false,
			                         'manage_permissions' => 'none',
			                         'manage_domains' => false,
			                         'claim' => 'entitlements',
			                         'require_entitlement' => NULL,
			                         'refresh_interval' => 86400,
			                        ], $settings);
			$provider['id'] = $id;

			foreach (['require_email_verified', 'allow_create', 'accept_terms', 'manage_domains'] as $k) {
				$provider[$k] = parseBool($provider[$k]);
			}

			if (!empty($provider['client_secret_file'])) {
				$provider['client_secret'] = trim(file_get_contents($provider['client_secret_file']));
			}
			unset($provider['client_secret_file']);

			if ($provider['link'] === NULL) {
				$provider['link'] = $provider['require_email_verified'] ? 'auto' : 'none';
			}

			if ($provider['scopes'] === NULL) {
				$provider['scopes'] = 'openid profile email offline_access';
				if ($provider['manage_permissions'] == 'all' || $provider['manage_domains'] || !empty($provider['require_entitlement'])) { $provider['scopes'] .= ' entitlements'; }
			}

			$invalid = empty($provider['issuer']) || empty($provider['client_id']) || empty($provider['client_secret']);
			$invalid = $invalid || !in_array($provider['link'], ['auto', 'manual', 'none']) || !in_array($provider['manage_permissions'], ['all', 'none']);
			if ($invalid) {
				error_log('Ignoring SSO provider with invalid config: ' . $id);
				continue;
			}

			$result[$id] = $provider;
		}

		self::$providers = $result;
		return $result;
	}

	/**
	 * Get a specific provider.
	 *
	 * @param $id ID of provider.
	 * @return Array of settings, or FALSE if there is no such provider.
	 */
	public static function getProvider($id) {
		return is_string($id) ? (self::getProviders()[$id] ?? FALSE) : FALSE;
	}

	/**
	 * Is a user allowed to do anything, as far as SSO is concerned?
	 *
	 * This is not the case if they are linked to a provider that has told us
	 * that they can't log in, or that we no longer have and so can't ask.
	 *
	 * @param $user User to check.
	 * @return True if they are allowed, or don't use SSO.
	 */
	public static function isUserAllowed($user) {
		if (!$user->isLinked()) { return TRUE; }
		$identity = $user->getIdentity();

		return !$identity->isStale() && self::getProvider($identity->getProvider()) !== FALSE;
	}

	/**
	 * Is an SSO provider in charge of what permissions a user has?
	 *
	 * @param $user User to check.
	 * @return Array of settings for the provider if so, else FALSE.
	 */
	public static function getPermissionManager($user) {
		$provider = $user->isLinked() ? self::getProvider($user->getIdentity()->getProvider()) : FALSE;

		return ($provider !== FALSE && $provider['manage_permissions'] == 'all') ? $provider : FALSE;
	}

	/**
	 * Is an SSO provider in charge of what access a user has to a domain?
	 *
	 * @param $managedBy Provider that gave them their access, from the domain.
	 * @return Array of settings for the provider if so, else FALSE.
	 */
	public static function getAccessManager($managedBy) {
		$provider = ($managedBy !== NULL) ? self::getProvider($managedBy) : FALSE;

		return ($provider !== FALSE && $provider['manage_domains']) ? $provider : FALSE;
	}

	private static function getClient($provider) {
		if (!isset(self::$clients[$provider['id']])) {
			self::$clients[$provider['id']] = new OIDCClient($provider['issuer'], $provider['client_id'], $provider['client_secret']);
		}

		return self::$clients[$provider['id']];
	}

	/**
	 * Get where a provider should send users back to.
	 *
	 * Users only ever see the frontend, so this is there and not on the API.
	 */
	private static function getRedirectURI($provider) {
		global $config;

		$base = !empty($config['sso_frontend_url']) ? $config['sso_frontend_url'] : $config['siteurl'];

		return rtrim($base, '/') . '/sso/' . $provider['id'] . '/callback';
	}

	/**
	 * Tell the user about a problem with a provider, but leave the details
	 * for us.
	 */
	private static function getProviderError($provider, $ex) {
		error_log('SSO provider ' . $provider['id'] . ' failed: ' . $ex->getMessage());

		return new SSOException('There was a problem logging in with ' . $provider['name'] . ', please try again.');
	}

	/**
	 * Start sending a user to a provider.
	 *
	 * @param $provider Provider to use.
	 * @param $purpose What this is for, one of PURPOSES.
	 * @param $user User that this is for, or FALSE for a login as we don't
	 *              know who they are yet.
	 * @return Array containing the `url` to send them to, and the `state` that
	 *         they will come back with. Whoever is starting this must make sure
	 *         that they do so in the same browser.
	 * @throws SSOException if this can't be started.
	 */
	public static function start($provider, $purpose, $user = FALSE) {
		if (!in_array($purpose, self::PURPOSES, true)) { throw new SSOException('Unknown purpose.'); }

		if ($purpose != 'login') {
			if ($user === FALSE) { throw new SSOException('You must be logged in to do this.'); }

			if ($purpose == 'link') {
				self::checkCanLink($provider, $user);
			} else if (!$user->isLinked() || $user->getIdentity()->getProvider() !== $provider['id']) {
				throw new SSOException('Your account is not linked to ' . $provider['name'] . '.');
			}
		}

		$state = bin2hex(random_bytes(32));
		$data = ['purpose' => $purpose,
		         'provider' => $provider['id'],
		         'userId' => ($purpose == 'login') ? NULL : $user->getID(),
		         'nonce' => bin2hex(random_bytes(32)),
		         'verifier' => bin2hex(random_bytes(32)),
		        ];

		// They're already logged in for these, and probably are at the
		// provider as well, so have them confirm it rather than it just
		// happening.
		$prompt = in_array($purpose, ['reauth', 'elevate']) ? 'consent' : NULL;

		try {
			$url = self::getClient($provider)->getAuthorizeURL(self::getRedirectURI($provider), $provider['scopes'], $state, $data['nonce'], $data['verifier'], $prompt);
			RedisHelper::store('sso:state:' . $state, $data, self::STATE_TTL);
		} catch (Exception $ex) {
			throw self::getProviderError($provider, $ex);
		}

		return ['url' => $url, 'state' => $state];
	}

	/**
	 * Finish off something that was started with start(), now that the user
	 * has come back from the provider.
	 *
	 * @param $db Database to look for users in.
	 * @param $provider Provider that they came back from.
	 * @param $purpose What we think this is for.
	 * @param $state State that they came back with.
	 * @param $code Code that they came back with.
	 * @param $user User that is currently logged in, or FALSE.
	 * @return Array containing:
	 *           - user: User that this was for.
	 *           - identity: UserIdentity that was used.
	 *           - created: Did we create the user?
	 *           - linked: Did we link the user to the identity?
	 *           - oldEmail: Previous email address of the user if we have
	 *                       changed it, else NULL.
	 *           - emailConflict: Email address that we would have changed the
	 *                       user to if someone else wasn't already using it,
	 *                       else NULL.
	 * @throws SSOException if any part of this is not valid.
	 */
	public static function finish($db, $provider, $purpose, $state, $code, $user = FALSE) {
		if (!is_string($state) || !preg_match('/^[0-9a-f]{64}$/', $state) || !is_string($code) || $code === '') {
			throw new SSOException('Invalid response from ' . $provider['name'] . '.');
		}

		try {
			$data = RedisHelper::consume('sso:state:' . $state);
		} catch (Exception $ex) {
			throw self::getProviderError($provider, $ex);
		}

		if ($data === FALSE) {
			throw new SSOException('That took too long, please try again.');
		} else if ($data['provider'] !== $provider['id'] || $data['purpose'] !== $purpose) {
			throw new SSOException('Invalid response from ' . $provider['name'] . '.');
		} else if ($purpose != 'login' && ($user === FALSE || $data['userId'] !== $user->getID())) {
			throw new SSOException('You are no longer logged in as the user that started this.');
		}

		try {
			$tokens = self::getClient($provider)->exchangeCode($code, self::getRedirectURI($provider), $data['verifier']);
			$claims = self::getClient($provider)->getClaims($tokens, $data['nonce']);
		} catch (Exception $ex) {
			throw self::getProviderError($provider, $ex);
		}

		// If this is for someone who is already logged in then we have had
		// their user since before we started talking to the provider. Get it
		// again, so that we are checking (and later saving) what is true now
		// rather than undoing anything that has happened since.
		if ($purpose != 'login') {
			$user = User::load($db, $user->getID());
			if ($user === FALSE || $user->isDisabled()) { throw new SSOException('Your account has been suspended.'); }
		}

		$created = $linked = false;
		$identity = UserIdentity::loadFromSubject($db, $provider['id'], $claims['sub']);

		if (!self::hasRequiredEntitlement($provider, $claims)) {
			// This is as good as being told no when refreshing. Something
			// else might be refreshing it right now, so wait for that rather
			// than saving over whatever it does.
			if ($identity !== FALSE) {
				try {
					$locked = self::withLock($identity, function ($identity) { self::setStale($identity, 'Missing required entitlement.'); return TRUE; });
				} catch (Exception $ex) {
					$locked = FALSE;
				}

				// We still need to act on this if we couldn't get the lock.
				if ($locked === FALSE) { self::setStaleWithoutLock($identity, 'Missing required entitlement.'); }
			}

			throw new SSOException('You are not allowed to log in here with ' . $provider['name'] . '.');
		}

		if ($purpose == 'login') {
			if ($identity !== FALSE) {
				$user = User::load($db, $identity->getUserID());
			} else {
				$email = self::getEmail($provider, $claims);
				if ($email === FALSE) { throw new SSOException($provider['name'] . ' did not give us a verified email address for you.'); }

				$user = User::loadFromEmail($db, $email);
				if ($user !== FALSE) {
					self::checkCanAutoLink($provider, $user);
				} else {
					$user = self::createUser($db, $provider, $email, $claims);
					$created = true;
				}

				try {
					$identity = self::link($provider, $user, $claims['sub']);
				} catch (SSOException $ex) {
					// Nobody would be able to log in to this.
					if ($created) { $user->delete(); }
					throw $ex;
				}
				$linked = true;
			}
		} else if ($purpose == 'link') {
			// This could have changed since we started.
			self::checkCanLink($provider, $user);
			if ($identity !== FALSE) { throw new SSOException('That ' . $provider['name'] . ' account is already linked to another user.'); }

			$identity = self::link($provider, $user, $claims['sub']);
			$linked = true;
		} else if ($identity === FALSE || $identity->getUserID() !== $user->getID()) {
			throw new SSOException('That is not the ' . $provider['name'] . ' account that you are logged in with.');
		}

		// We might have to wait for something else to finish with the identity,
		// so only look at the user once we have it. Saving them writes all of
		// them, which would otherwise undo anything that happened while we
		// were waiting (eg being suspended).
		try {
			$result = self::withLock($identity, function ($identity) use ($db, $provider, $tokens, $claims, $purpose, &$user) {
				$user = User::load($db, $user->getID());
				if ($user === FALSE) { throw new Exception('User no longer exists.'); }

				// Nothing should be happening for someone who can't log in.
				if ($user->isDisabled()) { return ['oldEmail' => NULL, 'emailConflict' => NULL]; }

				if ($provider['accept_terms'] && $user->getAcceptTerms() <= getSystemMinimumTermsTime()) {
					$user->setAcceptTerms(time());
				}
				$result = self::sync($provider, $user, $claims);

				self::storeTokens($identity, $tokens);
				$identity->setLastRefresh(time())->setStale(false);
				if (in_array($purpose, ['login', 'link'])) { $identity->setLastLogin(time()); }
				$identity->save();

				return $result;
			});
			if ($result === FALSE) { throw new Exception('Unable to lock identity: ' . $identity->getID()); }
		} catch (Exception $ex) {
			throw self::getProviderError($provider, $ex);
		}

		// They could have been unlinked by now.
		$identity = $user->getIdentity(true);
		if ($identity === FALSE) { throw new SSOException('Your account is no longer linked to ' . $provider['name'] . '.'); }

		if ($result['emailConflict'] !== NULL && in_array($purpose, ['login', 'link'])) {
			self::publish('user.sso.emailconflict', [$user->getID(), $provider['id'], $result['emailConflict']], $user);
		}

		return ['user' => $user, 'identity' => $identity, 'created' => $created, 'linked' => $linked, 'oldEmail' => $result['oldEmail'], 'emailConflict' => $result['emailConflict']];
	}

	/**
	 * Check that a user is allowed to link themselves to a provider.
	 *
	 * @throws SSOException if they can't.
	 */
	private static function checkCanLink($provider, $user) {
		if ($user instanceof DomainKeyUser) {
			throw new SSOException('Domain keys can not be linked.');
		} else if ($user->getIdentity(true) !== FALSE) {
			throw new SSOException('Your account is already linked.');
		} else if ($provider['link'] == 'none' || $user->getPermission('prevent_sso_linking')) {
			throw new SSOException('Your account can not be linked to ' . $provider['name'] . '.');
		}
	}

	/**
	 * Check that we can link an existing user to a provider just because their
	 * email address matches. The email address must have come from getEmail(),
	 * which makes sure that we trust it.
	 *
	 * @throws SSOException if we can't.
	 */
	private static function checkCanAutoLink($provider, $user) {
		$prefix = 'There is already an account with your email address, ';

		if ($user->isLinked()) {
			throw new SSOException($prefix . 'but it is linked to a different login.');
		} else if ($provider['link'] == 'none' || $user->getPermission('prevent_sso_linking')) {
			throw new SSOException($prefix . 'and it can not be linked to ' . $provider['name'] . '.');
		} else if ($provider['link'] != 'auto') {
			throw new SSOException($prefix . 'please log in to it and then link it to ' . $provider['name'] . ' from your profile.');
		} else if ($user->isDisabled() && !$user->isUnVerified()) {
			throw new SSOException($prefix . 'but it has been suspended.');
		}
	}

	/**
	 * Create a new user for someone who has logged in for the first time.
	 *
	 * @throws SSOException if they can't have one.
	 */
	private static function createUser($db, $provider, $email, $claims) {
		if (!$provider['allow_create']) { throw new SSOException('You do not have an account here.'); }

		$name = $claims['name'] ?? $claims['preferred_username'] ?? '';
		if (!is_string($name) || trim($name) === '') { $name = $email; }

		foreach (['signup_name' => $name, 'signup_email' => $email] as $type => $value) {
			foreach (BlockRegex::find($db, [$type => 'true']) ?: [] as $br) {
				if ($br->matches($value)) { throw new SSOException('You can not create an account here.'); }
			}
		}

		$user = new User($db);
		$user->setEmail($email)->setRealName($name)->setRandomPassword();
		$user->setAcceptTerms($provider['accept_terms'] ? time() : -1);

		if ($provider['manage_permissions'] == 'none') {
			foreach (getSystemRegisterPermissions() as $permission) {
				$user->setPermission(trim($permission), true);
			}
		}

		if (!$user->save()) { throw new SSOException('There was an error creating your account.'); }
		self::publish('user.new', [$user->getID()], $user);

		return $user;
	}

	/**
	 * Link a user to an identity, instead of them having a local login.
	 *
	 * @return UserIdentity
	 * @throws SSOException if we can't.
	 */
	private static function link($provider, $user, $subject) {
		$identity = new UserIdentity($user->getDB());
		$identity->setUserID($user->getID())->setProvider($provider['id'])->setSubject($subject)->setCreated(time());

		// The provider has only just told us about them, even if we don't
		// manage to do anything else with that.
		$identity->setLastRefresh(time());

		// There can only be one of each, so this will fail if something else
		// got there first.
		if (!$identity->save()) { throw new SSOException('There was an error linking your account to ' . $provider['name'] . '.'); }

		// Their password won't work any more because they are linked, but
		// anything already logged in with it needs to go as well.
		$user->getIdentity(true);

		// If they were still waiting to verify their email address, then the
		// provider has done that for us.
		if ($user->isUnVerified()) { $user->setDisabled(false); }

		$user->setRandomPassword()->setVerifyCode(NULL);
		if (!$user->save()) {
			$identity->delete();
			$user->getIdentity(true);
			throw new SSOException('There was an error linking your account to ' . $provider['name'] . '.');
		}

		self::publish('user.sso.linked', [$user->getID(), $provider['id'], $subject], $user);

		return $identity;
	}

	/**
	 * Unlink a user, so that they can have a local login again.
	 *
	 * Their old password is long gone, so they need to set a new one. Any 2FA
	 * keys that they had before they were linked will start working again.
	 *
	 * They keep whatever permissions and access to domains they currently
	 * have, but these can then be changed by hand.
	 *
	 * @param $user User to unlink.
	 * @return True if they were unlinked.
	 */
	public static function unlink($user) {
		$identity = $user->getIdentity(true);
		if ($identity === FALSE) { return FALSE; }

		// Password first, so there's never a time when an old one works.
		if (!$user->setRandomPassword()->save() || !$identity->delete()) { return FALSE; }

		$user->clearManagedDomains();
		$user->getIdentity(true);
		EventQueue::get()->publish('user.sso.unlinked', [$user->getID(), $identity->getProvider(), $identity->getSubject()]);

		return TRUE;
	}

	/**
	 * Do something with an identity while making sure that nothing else is.
	 *
	 * Providers can give us a new refresh token every time we use one, so two
	 * things using the same one at once would look like it was no longer valid.
	 *
	 * @param $identity Identity to lock.
	 * @param $function Function to call with an up to date copy of it.
	 * @return Whatever the function does, or FALSE if we couldn't lock it or
	 *         it has gone.
	 */
	private static function withLock($identity, $function) {
		$name = 'sso:identity:' . $identity->getID();

		// Needs to last for longer than all the requests we might make.
		$lock = RedisHelper::lock($name, OIDCClient::TIMEOUT * 6, OIDCClient::TIMEOUT);
		if ($lock === FALSE) { return FALSE; }

		try {
			$identity = UserIdentity::load($identity->getDB(), $identity->getID());
			return ($identity === FALSE) ? FALSE : $function($identity);
		} finally {
			RedisHelper::unlock($name, $lock);
		}
	}

	private static function storeTokens($identity, $tokens) {
		// We might not get a new one, in which case we keep the old one.
		if (isset($tokens['refresh_token'])) { $identity->setRefreshToken($tokens['refresh_token']); }

		$identity->setAccessLifetime(max(0, intval($tokens['expires_in'] ?? 0)));
		$identity->setRefreshLifetime(max(0, intval($tokens['refresh_expires_in'] ?? 0)));
	}

	/**
	 * Should we check that someone using the site is still allowed to?
	 *
	 * @param $identity Identity to check.
	 * @return True if their access token is getting old.
	 */
	public static function isSessionDue($identity) {
		return time() >= $identity->getLastRefresh() + ($identity->getAccessLifetime() * 0.75);
	}

	/**
	 * Should we check that someone is still allowed to log in, even if they
	 * are not using the site?
	 *
	 * @param $identity Identity to check.
	 * @return True if it's been a while, or their refresh token will expire.
	 */
	public static function isRefreshDue($identity) {
		$provider = self::getProvider($identity->getProvider());
		if ($provider === FALSE) { return FALSE; }

		$interval = $identity->getRefreshLifetime() > 0 ? $identity->getRefreshLifetime() * 0.75 : intval($provider['refresh_interval']);

		return time() >= $identity->getLastRefresh() + $interval;
	}

	/**
	 * Has it been too long since the provider last told us that someone is
	 * allowed to log in?
	 *
	 * This is either when they last did so, or when we last managed to check
	 * using their refresh token.
	 *
	 * @param $identity Identity to check.
	 * @return True if we can no longer assume that they still are.
	 */
	public static function isExpired($identity) {
		return time() >= $identity->getLastRefresh() + self::MAX_AGE;
	}

	/**
	 * Should we ask the provider about an identity?
	 *
	 * @param $identity Identity to check.
	 * @param $isDue Function to check if it is time to.
	 * @return True if we are able to, and it is either time to or we are about
	 *         to give up on them.
	 */
	private static function canRefresh($identity, $isDue) {
		return !empty($identity->getRefreshToken()) && ($isDue($identity) || self::isExpired($identity));
	}

	/**
	 * Does refresh() have anything to do for an identity?
	 *
	 * @param $identity Identity to check.
	 * @param $isDue Function to check if it is time to ask the provider.
	 * @return True if we should ask the provider about them, or if it has
	 *         been too long since we were last able to.
	 */
	private static function needsCheck($identity, $isDue) {
		return self::canRefresh($identity, $isDue) || (!$identity->isStale() && self::isExpired($identity));
	}

	/**
	 * Get all the identities that need checking, either because isRefreshDue()
	 * is true for them or because isExpired() is.
	 *
	 * This includes any that are stale but still have a refresh token, as they
	 * might be allowed to log in again.
	 *
	 * @param $db Database to look in.
	 * @return Array of UserIdentity
	 */
	public static function getDueIdentities($db) {
		if (empty(self::getProviders())) { return []; }

		return array_values(array_filter(UserIdentity::find($db, []) ?: [], function ($identity) {
			// There's nothing we can do for these, they are already not
			// allowed.
			if (self::getProvider($identity->getProvider()) === FALSE) { return FALSE; }

			return self::needsCheck($identity, ['SSO', 'isRefreshDue']);
		}));
	}

	/**
	 * Check with the provider that a user is still allowed to log in, and
	 * update them with whatever it now says about them.
	 *
	 * If the provider says no then nothing will be able to authenticate as the
	 * user. If that was because it rejected their refresh token then this lasts
	 * until they next log in with it. If they were only missing the entitlement
	 * that we require then we keep checking, and it ends when they get it back.
	 *
	 * If it doesn't say either way (eg if it is down, or never gave us a
	 * refresh token to ask with) then nothing changes, unless it has been
	 * MAX_AGE since it last did. After that they are treated the same as if it
	 * had said no, until they next log in or we manage to check again.
	 *
	 * @param $identity Identity to check.
	 * @param $isDue Function to check if this needs doing. This is called
	 *               again once nothing else is using the identity, in case
	 *               something else has just done it.
	 * @return One of:
	 *           - ok: They are allowed to log in, or this didn't need doing.
	 *           - stale: They are not allowed to log in.
	 *           - failed: We couldn't find out.
	 */
	public static function refresh($identity, $isDue) {
		$provider = self::getProvider($identity->getProvider());
		if ($provider === FALSE) { return 'stale'; }

		if (!self::needsCheck($identity, $isDue)) { return $identity->isStale() ? 'stale' : 'ok'; }

		try {
			$result = self::withLock($identity, function ($identity) use ($provider, $isDue) {
				if (!self::needsCheck($identity, $isDue)) { return $identity->isStale() ? 'stale' : 'ok'; }

				$result = 'failed';
				if (self::canRefresh($identity, $isDue)) {
					try {
						$result = self::refreshWithProvider($provider, $identity);
					} catch (Exception $ex) {
						error_log('Unable to refresh SSO identity ' . $identity->getID() . ': ' . $ex->getMessage());
					}
				}

				// We only assume that they are still allowed for so long.
				if ($result == 'failed' && !$identity->isStale() && self::isExpired($identity)) {
					self::setStale($identity, 'Provider has not confirmed them for too long.');
					return 'stale';
				}

				return $result;
			});

			return ($result === FALSE) ? 'failed' : $result;
		} catch (Exception $ex) {
			error_log('Unable to refresh SSO identity ' . $identity->getID() . ': ' . $ex->getMessage());
			return 'failed';
		}
	}

	/**
	 * Use the refresh token of an identity to find out what the provider now
	 * says about its user. Nothing else must be using the identity.
	 *
	 * @param $provider Provider of the identity.
	 * @param $identity Identity to check, which must have a refresh token.
	 * @return `ok` or `stale`, as per refresh()
	 * @throws Exception if we couldn't find out.
	 */
	private static function refreshWithProvider($provider, $identity) {
		$client = self::getClient($provider);

		try {
			$tokens = $client->refresh($identity->getRefreshToken());
		} catch (OIDCInvalidGrantException $ex) {
			// It's never going to work again, so don't keep trying it.
			$identity->setRefreshToken(NULL);
			self::setStale($identity, $ex->getMessage());
			return 'stale';
		}

		// Save this straight away, as the old one may already not work even
		// if something goes wrong with the rest of this.
		self::storeTokens($identity, $tokens);
		$identity->save();

		$claims = $client->getClaims($tokens);
		if ($claims['sub'] !== $identity->getSubject()) { throw new OIDCException('Refreshed token is for a different user.'); }

		if (!self::hasRequiredEntitlement($provider, $claims)) {
			$identity->setLastRefresh(time());
			self::setStale($identity, 'Missing required entitlement.');
			return 'stale';
		}

		// Only look at the user now that we are done talking to the provider,
		// as saving it writes all of it and that would undo anything that
		// happened to it in the meantime (eg being suspended). They may also
		// have been unlinked, in which case this is no longer about them.
		if (UserIdentity::load($identity->getDB(), $identity->getID()) === FALSE) { return 'ok'; }
		$user = User::load($identity->getDB(), $identity->getUserID());

		self::sync($provider, $user, $claims);

		$restored = $identity->isStale();
		$identity->setLastRefresh(time())->setStale(false)->save();
		if ($restored) { self::publish('user.sso.restored', [$user->getID(), $provider['id']], $user); }

		return 'ok';
	}

	/**
	 * Stop anything from authenticating as the user of an identity, until they
	 * next log in with it or refresh() finds that they are allowed to again.
	 *
	 * @param $identity Identity that is no longer allowed to log in.
	 * @param $reason Why, for our logs.
	 */
	private static function setStale($identity, $reason) {
		$alreadyStale = $identity->isStale();
		$identity->setStale(true)->save();
		if ($alreadyStale) { return; }

		error_log('SSO identity ' . $identity->getID() . ' is no longer valid: ' . $reason);

		$user = User::load($identity->getDB(), $identity->getUserID());
		self::publish('user.sso.stale', [$user->getID(), $identity->getProvider()], $user);
	}

	/**
	 * The same as setStale(), for when we couldn't make sure that nothing else
	 * is using the identity.
	 *
	 * This only changes whether it is stale, so that it can't undo anything
	 * else that is being done to it at the same time (eg a new refresh token).
	 *
	 * @param $identity Identity that is no longer allowed to log in.
	 * @param $reason Why, for our logs.
	 */
	private static function setStaleWithoutLock($identity, $reason) {
		$statement = $identity->getDB()->getPDO()->prepare("UPDATE user_identities SET `stale` = 'true' WHERE `id` = :id AND `stale` = 'false'");
		$statement->execute([':id' => $identity->getID()]);

		// It was already stale, or has gone.
		if ($statement->rowCount() == 0) { return; }

		error_log('SSO identity ' . $identity->getID() . ' is no longer valid (and could not be locked): ' . $reason);

		$user = User::load($identity->getDB(), $identity->getUserID());
		if ($user !== FALSE) { self::publish('user.sso.stale', [$user->getID(), $identity->getProvider()], $user); }
	}

	/**
	 * Does a user have the entitlement that we need them to, if any?
	 *
	 * Some providers only check that a user is allowed to use us when they log
	 * in, and will keep on refreshing tokens for someone who no longer is.
	 *
	 * @return True if they are allowed to log in.
	 */
	private static function hasRequiredEntitlement($provider, $claims) {
		if (empty($provider['require_entitlement'])) { return TRUE; }

		return in_array($provider['require_entitlement'], (array)($claims[$provider['claim']] ?? []), true);
	}

	/**
	 * Get the email address of a user, if the provider can be trusted about it.
	 *
	 * @return Email address, or FALSE.
	 */
	private static function getEmail($provider, $claims) {
		if (!isset($claims['email']) || !is_string($claims['email']) || filter_var($claims['email'], FILTER_VALIDATE_EMAIL) === FALSE) { return FALSE; }
		if ($provider['require_email_verified'] && !parseBool($claims['email_verified'] ?? false)) { return FALSE; }

		return $claims['email'];
	}

	/**
	 * Work out what a provider wants a user to have.
	 *
	 * @return Array of [permissions, array of domain => access level]
	 */
	private static function getEntitlements($provider, $claims) {
		$levels = ['read', 'write', 'admin', 'owner', 'none'];
		$permissions = [];
		$domains = [];

		foreach ((array)($claims[$provider['claim']] ?? []) as $entitlement) {
			if (!is_string($entitlement)) { continue; }
			$bits = array_map('trim', explode(':', $entitlement));
			$type = strtolower($bits[0]);

			if (count($bits) == 1) {
				$permissions[] = $type;
			} else if ($type == 'domain' && count($bits) == 3) {
				$domain = strtolower(do_idn_to_ascii($bits[1]));
				$level = strtolower($bits[2]);
				if ($domain === '' || !in_array($level, $levels)) { continue; }

				// They can have more than one for a domain if they are in a
				// few groups. The highest wins, except that none always does.
				if (!isset($domains[$domain]) || array_search($level, $levels) > array_search($domains[$domain], $levels)) {
					$domains[$domain] = $level;
				}
			}
		}

		return [$permissions, $domains];
	}

	/**
	 * Update a user to match what the provider says about them.
	 *
	 * @param $provider Provider.
	 * @param $user User to update. Any unsaved changes are also saved.
	 * @param $claims What the provider says.
	 * @return Array of [oldEmail, emailConflict] as per finish()
	 */
	private static function sync($provider, $user, $claims) {
		$result = ['oldEmail' => NULL, 'emailConflict' => NULL];
		$oldState = self::getUserState($user);
		[$permissions, $domains] = self::getEntitlements($provider, $claims);

		if ($provider['manage_permissions'] == 'all') {
			foreach (User::getManageablePermissions() as $permission) {
				$user->setPermission($permission, in_array($permission, $permissions));
			}
		}
		if (!$user->save()) { throw new Exception('Unable to save user: ' . $user->getID()); }

		// Save this on its own, so that nothing else is lost if someone else
		// is already using it.
		$email = self::getEmail($provider, $claims);
		$oldEmail = $user->getEmail();
		if ($email !== FALSE && $email !== $oldEmail) {
			$existing = User::loadFromEmail($user->getDB(), $email);
			$conflict = $existing !== FALSE && $existing->getID() !== $user->getID();

			if (!$conflict && $user->setEmail($email)->save()) {
				$result['oldEmail'] = $oldEmail;
			} else {
				$user->setEmail($oldEmail);
				$user->setChanged(false);
				$result['emailConflict'] = $email;
			}
		}

		$newState = self::getUserState($user);
		if ($oldState != $newState) {
			self::publish('user.updated', [$user->getID(), json_encode($oldState), json_encode($newState)], $user);
		}

		if ($provider['manage_domains']) {
			foreach ($user->setManagedDomains($provider['id'], $domains) as [$domainID, $level]) {
				self::publish('domain.access.changed', [$domainID, $user->getEmail(), $level], $user);
			}
		}

		return $result;
	}

	private static function getUserState($user) {
		$state = $user->toArray();
		unset($state['password']);
		unset($state['verifycode']);

		return $state;
	}

	/**
	 * Publish an event about something that an SSO login has done.
	 *
	 * There often isn't an authenticated user for these, as it's either still
	 * being worked out or happening in the background.
	 */
	private static function publish($event, $args, $user) {
		$oldActor = EventQueue::get()->getActor();
		if ($oldActor === NULL) { EventQueue::get()->setActor(['type' => 'sso', 'email' => $user->getEmail()]); }

		EventQueue::get()->publish($event, $args);

		EventQueue::get()->setActor($oldActor);
	}
}
