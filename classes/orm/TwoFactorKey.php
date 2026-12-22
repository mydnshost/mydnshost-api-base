<?php

use shanemcc\phpdb\DBObject;
use shanemcc\phpdb\ValidationFailed;

class TwoFactorKeyAutoValueException extends Exception { }

class TwoFactorKey extends DBObject {
	protected static $_fields = ['id' => NULL,
	                             'user_id' => NULL,
	                             'key' => NULL,
	                             'description' => NULL,
	                             'created' => 0,
	                             'lastused' => 0,
	                             'expires' => 0,
	                             'active' => false,
	                             'code' => true,
	                             'push' => false,
	                             'type' => 'rfc6238',
	                             'onetime' => false,
	                             'internal' => false,
	                             'internaldata' => NULL,
	                            ];
	protected static $_key = 'id';
	protected static $_table = 'twofactorkeys';

	public function __construct($db) {
		parent::__construct($db);
	}

	public function setKey($value) {
		global $config;

		$type = $this->getType();

		if ($value === TRUE) {
			switch ($type) {
				case "rfc6238":
					$ga = new PHPGangsta_GoogleAuthenticator();
					$value = $ga->createSecret();
					break;

				case "plain":
					$value = implode("-", str_split(strtoupper(substr(sha1(openssl_random_pseudo_bytes('512')), 0, 16)), 4));
					break;

				case "yubikeyotp":
				case "authy":
					throw new TwoFactorKeyAutoValueException($type . ' does not use auto-generated keys.');
					break;

				case "webauthn":
				case "passkey":
					// Until the key is verified, this is the challenge that
					// the new credential needs to sign. After that, it is
					// the hash of the credential ID.
					$value = WebAuthn::generateChallenge();
					break;

				default:
					throw new Exception('Unknown key type: ' . $type);
			}
		}

		switch ($type) {
			case "yubikeyotp":
				if (self::canUseYubikey() && $value) {
					if (is_array($value)) {
						if (!isset($value['secret'])) { throw new Exception('Missing "secret" in value array.'); }
						$value = $value['secret'];
					}
					$response = $this->yubikey_getData($value);
					if ($response['response']->success()) {
						$value = $response['request']->getYubikeyId();
					} else {
						throw new Exception('Error with key: ' . $response->current()->status);
					}
				} else {
					throw new Exception('Unknown key type: ' . $type);
				}

				break;

			case "authy":
				if (self::canUseAuthy() && $value) {
					if (is_array($value)) {
						if (isset($value['authyid'])) {
							$value = $value['authyid'];
						} else {
							if (!isset($value['email'])) { throw new Exception('Missing "email" in value array.'); }
							if (!isset($value['countrycode'])) { throw new Exception('Missing "countrycode" in value array.'); }
							if (!isset($value['phone'])) { throw new Exception('Missing "phone" in value array.'); }

							// Create user.
							$authy_api = new Authy\AuthyApi($config['twofactor']['authy']['apikey']);
							$authy_user = $authy_api->registerUser($value['email'], $value['phone'], $value['countrycode']);

							if ($authy_user->ok()) {
								$value = $authy_user->id();

							} else {
								$errorData = [];
								foreach ($authy_user->errors() as $field => $message) {
									$errorData[] = $field . ': ' . $message;
								}

								throw new Exception('Error creating authy user. ' . implode('/', $errorData));
							}
						}

					} else {
						throw new Exception('Value must be an array to create data from.');
					}


				} else {
					throw new Exception('Unknown key type: ' . $type);
				}

				break;

			default:
				break;
		}

		return $this->setData('key', $value);
	}

	public function setUserID($value) {
		return $this->setData('user_id', $value);
	}

	public function setDescription($value) {
		return $this->setData('description', $value);
	}

	public function setLastUsed($value) {
		return $this->setData('lastused', $value);
	}

	public function setExpires($value) {
		return $this->setData('expires', $value);
	}

	public function setCreated($value) {
		return $this->setData('created', $value);
	}

	public function setActive($value) {
		return $this->setData('active', parseBool($value) ? 'true' : 'false');
	}

	public function getRequiredPermissionsForType() {
		$keyTypes = TwoFactorKey::getKeyTypes();
		if (isset($keyTypes[$this->getType()])) {
			return $keyTypes[$this->getType()];
		}

		return [];
	}

	public function setType($value) {
		// Clear key when changing type.
		$this->setData('key', NULL);

		switch (strtolower($value)) {
			case "authy":
				$this->setPush(true);
				break;

			case "webauthn":
			case "passkey":
				$this->setPush(false);
				$this->setCode(false);
				break;

			default:
				$this->setPush(false);
				break;
		}

		return $this->setData('type', strtolower($value));
	}

	public function setCode($value) {
		return $this->setData('code', parseBool($value) ? 'true' : 'false');
	}

	public function setPush($value) {
		return $this->setData('push', parseBool($value) ? 'true' : 'false');
	}

	public function setOneTime($value) {
		return $this->setData('onetime', parseBool($value) ? 'true' : 'false');
	}

	public function setInternal($value) {
		return $this->setData('internal', parseBool($value) ? 'true' : 'false');
	}

	public function setInternalData($value) {
		return $this->setData('internaldata', $value);
	}

	public function getID() {
		return intvalOrNull($this->getData('id'));
	}

	public function getKey() {
		return $this->getData('key');
	}

	public function getUserID() {
		return intvalOrNull($this->getData('user_id'));
	}

	public function getDescription() {
		return $this->getData('description');
	}

	public function getLastUsed() {
		return intval($this->getData('lastused'));
	}

	public function getExpires() {
		return intval($this->getData('expires'));
	}

	public function getCreated() {
		return intval($this->getData('created'));
	}

	public function isActive() {
		return parseBool($this->getData('active'));
	}

	public function getType() {
		return $this->getData('type');
	}

	public function isCode() {
		return parseBool($this->getData('code'));
	}

	public function isPush() {
		return parseBool($this->getData('push'));
	}

	public function isOneTime() {
		return parseBool($this->getData('onetime'));
	}

	public function isInternal() {
		return parseBool($this->getData('internal'));
	}

	public function getInternalData() {
		return $this->getData('internaldata');
	}

	public function isWebAuthn() {
		return in_array($this->getType(), ['webauthn', 'passkey']);
	}

	/**
	 * Is this a WebAuthn key that was never verified, and no longer can be
	 * because the challenge has expired?
	 *
	 * @return True if this key is of no further use.
	 */
	public function isExpiredWebAuthnRegistration() {
		return $this->isWebAuthn() && !$this->isActive() && ($this->getCreated() + WebAuthn::CHALLENGE_TTL) < time();
	}

	/**
	 * Get the credential for an active WebAuthn key.
	 *
	 * @return CredentialRecord for this key.
	 */
	public function getWebAuthnCredential() {
		if (!$this->isWebAuthn() || !$this->isActive()) { throw new Exception('Key has no credential.'); }

		return WebAuthn::credentialFromArray(json_decode($this->getInternalData(), true));
	}

	/**
	 * Get the options for navigator.credentials.create() to register the
	 * credential for a WebAuthn key that has not yet been verified.
	 *
	 * @param $user User that owns this key.
	 * @return PublicKeyCredentialCreationOptions
	 */
	public function getWebAuthnRegistrationOptions($user) {
		if (!$this->isWebAuthn() || $this->isActive()) { throw new Exception('Key is not waiting for registration.'); }

		// Don't let the same authenticator be registered twice.
		$existing = [];
		$keys = TwoFactorKey::getSearch($this->getDB())->where('user_id', $user->getID())->where('active', 'true')->find();
		foreach ($keys ?: [] as $key) {
			if ($key->isWebAuthn()) { $existing[] = $key->getWebAuthnCredential(); }
		}

		return WebAuthn::getCreationOptions($this->getType(), $user, $this->getKey(), $existing);
	}

	/**
	 * Verify the response to navigator.credentials.create() for a WebAuthn
	 * key that has not yet been verified, and if it is valid then store the
	 * new credential and activate the key.
	 *
	 * @param $user User that owns this key.
	 * @param $response Response from the client (PublicKeyCredential as an
	 *                  array, as given by toJSON())
	 * @throws Throwable if the response is not valid, or the key could not
	 *                   be activated.
	 */
	public function verifyWebAuthnRegistration($user, $response) {
		if ($this->isExpiredWebAuthnRegistration()) { throw new Exception('Registration has expired.'); }

		$options = $this->getWebAuthnRegistrationOptions($user);
		$credential = WebAuthn::verifyRegistration($options, $response);

		if ($this->getType() == 'passkey') {
			// A passkey needs to be discoverable to be any use for logging
			// in with. We can't verify this, but we can catch clients that
			// tell us they have made one that isn't.
			$rk = is_array($response) ? ($response['clientExtensionResults']['credProps']['rk'] ?? NULL) : NULL;
			if ($rk === false) { throw new Exception('Credential is not discoverable.'); }
		}

		// A credential can only belong to one key, otherwise we can't tell
		// who is logging in with it, and anyone who knows the ID of someone
		// else's could get in the way of them using it.
		$hash = WebAuthn::hashCredentialId($credential->publicKeyCredentialId);
		$existing = TwoFactorKey::getSearch($this->getDB())->where('key', $hash)->where('active', 'true')->find();
		foreach ($existing ?: [] as $key) {
			if ($key->isWebAuthn()) { throw new Exception('Credential has already been registered.'); }
		}

		// Only activate if we are still waiting on the challenge that was
		// just answered, so that if something else has verified or removed
		// us in the meantime then we don't undo it.
		$internalData = json_encode(WebAuthn::credentialToArray($credential));
		$now = time();

		$query = 'UPDATE `twofactorkeys` SET `key` = :key, `internaldata` = :internaldata, `active` = \'true\', `lastused` = :lastused WHERE `id` = :id AND `active` = \'false\' AND `key` = :challenge AND `created` >= :created';
		try {
			$statement = $this->getDB()->getPDO()->prepare($query);
			$activated = $statement->execute([':key' => $hash, ':internaldata' => $internalData, ':lastused' => $now, ':id' => $this->getID(), ':challenge' => $this->getKey(), ':created' => $now - WebAuthn::CHALLENGE_TTL]) && $statement->rowCount() == 1;
		} catch (PDOException $ex) {
			$activated = FALSE;
		}
		if (!$activated) { throw new Exception('Registration is no longer waiting to be verified.'); }

		$this->setData('key', $hash);
		$this->setInternalData($internalData);
		$this->setActive(true);
		$this->setLastUsed($now);
		$this->setChanged(false);
	}

	/**
	 * Delete this key, but only if it has still not been verified.
	 *
	 * This is for tidying up after keys that look to have been abandoned,
	 * without removing one that gets verified while we are doing it.
	 *
	 * @return TRUE if we deleted the key, FALSE if it has been verified or
	 *         was already gone.
	 */
	public function deleteIfPending() {
		$query = 'DELETE FROM `twofactorkeys` WHERE `id` = :id AND `active` = \'false\'';
		try {
			$statement = $this->getDB()->getPDO()->prepare($query);
			return $statement->execute([':id' => $this->getID()]) && $statement->rowCount() == 1;
		} catch (PDOException $ex) {
			return FALSE;
		}
	}

	/**
	 * Verify the response to navigator.credentials.get() for this key.
	 *
	 * If valid, the key is updated and saved.
	 *
	 * @param $response Response from the client (PublicKeyCredential as an
	 *                  array, as given by toJSON())
	 * @param $challenge Challenge that was given to the client (base64url)
	 * @param $requireUV Do we require the user to have been verified?
	 * @param $unknownUser Is this response how we are finding out who the
	 *                     user is? If so it must say who it is for, rather
	 *                     than us just checking that it's from a key that
	 *                     belongs to the user we expected.
	 * @throws Throwable if the response is not valid.
	 */
	public function verifyWebAuthnAssertion($response, $challenge, $requireUV, $unknownUser = false) {
		$options = WebAuthn::getRequestOptions($challenge, $requireUV);
		$credential = $this->getWebAuthnCredential();
		if ($credential->userHandle !== (string)$this->getUserID()) { throw new Exception('Credential is for a different user.'); }

		$credential = WebAuthn::verifyAssertion($credential, $options, $response, $unknownUser ? NULL : (string)$this->getUserID());

		$this->setInternalData(json_encode(WebAuthn::credentialToArray($credential)));
		$this->setLastUsed(time());
		$this->save();
	}

	public static function getKeyTypes() {
		$result = ['rfc6238' => [], 'plain' => []];

		if (WebAuthn::isAvailable()) {
			$result['webauthn'] = [];
			$result['passkey'] = [];
		}

		if (self::canUseYubikey()) {
			$result['yubikeyotp'] = [];
		}

		if (self::canUseAuthy()) {
			$result['authy'] = ['2fa_push'];
		}

		return $result;
	}

	/**
	 * Keys are usable if:
	 *   - They are active
	 *   - They are not one time, or they have not been used
	 *   - expiry date is "0" or in the future
	 *   - We have the required ability to validate
	 *   - If a user is passed, also check that they have the appropriate
	 *     permissions, and that they don't log in with SSO instead (which
	 *     doesn't remove their keys, but does stop them being used).
	 *
	 * @return True if key is usable.
	 */
	public function isUsableKey($user = FALSE) {
		// Key is usable.
		$usable = $this->isActive();

		// Key is not one time or has not been used
		$usable = $usable && (!$this->isOneTime() || $this->getLastUsed() == 0);

		// Key does not expire, or expiry has not been reached.
		$usable = $usable && ($this->getExpires() <= 0 || $this->getExpires() >= time());

		// Can we validate the key?
		if ($this->getType() == 'yubikeyotp' && !self::canUseYubikey()) {
			$usable = false;
		}

		if ($this->getType() == 'authy' && !self::canUseAuthy()) {
			$usable = false;
		}

		// WebAuthn keys always count, even if our config is broken and we
		// can't currently validate them. Unlike the above, nothing that we
		// don't control can take them away, so that is an error to be fixed
		// and not a reason to let someone in without one.

		if ($usable && $user !== FALSE) {
			$usable = $usable && !$user->isLinked();

			// Can we use this type of key.
			$usable = $usable && (($this->isPush() && $user->getPermission('2fa_push')) || $this->isCode() || $this->isWebAuthn());

			// Check that the user still has the right permissions for this
			// key.
			foreach ($this->getRequiredPermissionsForType() as $perm) {
				$usable = $usable && $user->getPermission($perm);
			}
		}

		return $usable;
	}

	/**
	 * Load an object from the database based on user_id AND the key id.
	 *
	 * @param $db Database object to load from.
	 * @param $user user id to look for
	 * @param $key key id to look for
	 * @return FALSE if no object exists, else the object.
	 */
	public static function loadFromUserKey($db, $user, $key) {
		$result = static::find($db, ['user_id' => $user, 'id' => $key]);
		if ($result) {
			return $result[0];
		} else {
			return FALSE;
		}
	}

	public function validate() {
		$required = ['key', 'user_id', 'description'];
		foreach ($required as $r) {
			if (!$this->hasData($r)) {
				throw new ValidationFailed('Missing required field: ' . $r);
			}
		}

		if (!in_array($this->getType(), array_keys(self::getKeyTypes()))) {
			throw new ValidationFailed('Unknown key type: ' . $this->getType());
		}

		return TRUE;
	}

	public function verify($code, $discrepancy = 1) {
		// Only allow code-based tokens.
		if (!$this->isCode()) { return FALSE; }

		$type = $this->getType();
		switch ($type) {
			case "rfc6238":
				return $this->verify_rfc6238($code, $discrepancy);

			case "plain":
				return strtoupper($code) == strtoupper($this->getKey());

			case "yubikeyotp":
				return $this->verify_yubikey($code);

			case "authy":
				return $this->verify_authycode($code);

			default:
				throw new Exception('Unknown key type: ' . $type);
		}
	}

	public function pushVerify($message) {
		// Non-Push-Based tokens verify with a code.
		if (!$this->isPush()) { return FALSE; }

		$type = $this->getType();
		switch ($type) {
			case "authy":
				return $this->verify_authypush($message);

			default:
				throw new Exception('Unknown key type: ' . $type);
		}
	}

	private static function canUseYubikey() {
		global $config;

		return isset($config['twofactor']['yubikey']['enabled']) && $config['twofactor']['yubikey']['enabled'];
	}

	private static function canUseAuthy() {
		global $config;

		return isset($config['twofactor']['authy']['enabled']) && $config['twofactor']['authy']['enabled'];
	}

	private function yubikey_getData($code, $check = true) {
		global $config;
		$code = strtolower($code);

		$clientId = $config['twofactor']['yubikey']['clientid'];
		$apiKey = $config['twofactor']['yubikey']['secret'];

		$v = new \Yubikey\Validate($apiKey, $clientId);
		$v->setOtp($code);
		$v->setYubikeyId();
		$response = $check ? $v->check($code) : null;

		return ['request' => $v, 'response' => $response];
	}

	private function verify_yubikey($code) {
		if (!self::canUseYubikey()) { return FALSE; }

		// 1: Does the provided key match our serial?
		$data = $this->yubikey_getData($code, false);
		if ($data['request']->getYubikeyId() !== $this->getKey()) { return FALSE; }

		// 2: Is the key valid?
		$response = $data['request']->check($code);

		return $response->success();
	}

	private function verify_rfc6238($code, $discrepancy = 1) {
		$ga = new PHPGangsta_GoogleAuthenticator();

		$minTimeSlice = floor($this->getLastUsed() / 30);
		$currentTimeSlice = floor(time() / 30);

		for ($i = -$discrepancy; $i <= $discrepancy; ++$i) {
			$thisTimeSlice = $currentTimeSlice + $i;
			if ($thisTimeSlice <= $minTimeSlice) { continue; }

			if ($ga->verifyCode($this->getKey(), $code, 0, $thisTimeSlice)) {
				return true;
			}
		}

		return false;
	}

	private function verify_authypush($message) {
		global $config;
		if (!self::canUseAuthy()) { return FALSE; }

		$authy_api = new Authy\AuthyApi($config['twofactor']['authy']['apikey']);

		$response = $authy_api->createApprovalRequest($this->getKey(), $message);
		$uuid = $response->bodyvar('approval_request')->uuid;

		// 20 second time out.
		for ($i = 0; $i < 20; $i++) {
			$response = $authy_api->getApprovalRequest($uuid);
			$status = $response->bodyvar('approval_request')->status;

			if ($status == 'approved') { return TRUE; }
			if ($status == 'denied') { return FALSE; }

			// Sleep a bit.
			sleep(1);
		}

		return FALSE;
	}

	private function verify_authycode($code) {
		global $config;
		if (!self::canUseAuthy()) { return FALSE; }

		$authy_api = new Authy\AuthyApi($config['twofactor']['authy']['apikey']);

		try {
			$verification = $authy_api->verifyToken($this->getKey(), $code);
			return $verification->ok();
		} catch (Authy\AuthyFormatException) {
			return FALSE;
		}
	}

	public function postDelete($result) {
		global $config;

		if (!$result) { return; }

		if ($this->getType() == 'authy' && self::canUseAuthy()) {
			$authy_api = new Authy\AuthyApi($config['twofactor']['authy']['apikey']);
			$authy_api->deleteUser($this->getKey());
		}
	}

	public function toArray() {
		$result = parent::toArray();
		foreach (['active', 'code', 'push', 'onetime', 'internal'] as $k) { if (!isset($result[$k])) { continue; }; $result[$k] = parseBool($this->getData($k)); }
		foreach (['id', 'user_id', 'created', 'lastused', 'expires'] as $k) { if (!isset($result[$k])) { continue; }; $result[$k] = intvalOrNull($this->getData($k)); }
		return $result;
	}
}
