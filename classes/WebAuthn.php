<?php

use Cose\Algorithm\Manager;
use Cose\Algorithm\Signature\ECDSA\ES256;
use Cose\Algorithm\Signature\RSA\RS256;
use Webauthn\AttestationStatement\AttestationStatementSupportManager;
use Webauthn\AttestationStatement\NoneAttestationStatementSupport;
use Webauthn\AttestationStatement\PackedAttestationStatementSupport;
use Webauthn\AuthenticationExtensions\AuthenticationExtension;
use Webauthn\AuthenticationExtensions\AuthenticationExtensions;
use Webauthn\AuthenticatorAssertionResponse;
use Webauthn\AuthenticatorAssertionResponseValidator;
use Webauthn\AuthenticatorAttestationResponse;
use Webauthn\AuthenticatorAttestationResponseValidator;
use Webauthn\AuthenticatorSelectionCriteria;
use Webauthn\CeremonyStep\CeremonyStepManagerFactory;
use Webauthn\CredentialRecord;
use Webauthn\Denormalizer\WebauthnSerializerFactory;
use Webauthn\PublicKeyCredential;
use Webauthn\PublicKeyCredentialCreationOptions;
use Webauthn\PublicKeyCredentialDescriptor;
use Webauthn\PublicKeyCredentialParameters;
use Webauthn\PublicKeyCredentialRequestOptions;
use Webauthn\PublicKeyCredentialRpEntity;
use Webauthn\PublicKeyCredentialUserEntity;

/**
 * Helper for WebAuthn ceremonies, used by the `webauthn` and `passkey`
 * TwoFactorKey types.
 *
 * The RP ID and allowed origins always come from config, never from the
 * request.
 */
class WebAuthn {
	/** How long (seconds) a challenge is valid for. */
	const CHALLENGE_TTL = 300;

	private static $redis = NULL;
	private static $serializer = NULL;
	private static $attestationSupport = NULL;

	/**
	 * Is WebAuthn usable with the current config?
	 *
	 * @return True if we have everything we need.
	 */
	public static function isAvailable() {
		global $config;

		return !empty($config['redis']) && !empty($config['twofactor']['webauthn']['rpid']) && !empty($config['twofactor']['webauthn']['origins']);
	}

	public static function base64UrlEncode($data) {
		return rtrim(strtr(base64_encode($data), '+/', '-_'), '=');
	}

	public static function base64UrlDecode($data) {
		return base64_decode(strtr($data, '-_', '+/'));
	}

	/**
	 * Generate a new random challenge.
	 *
	 * @return Challenge (base64url encoded)
	 */
	public static function generateChallenge() {
		return self::base64UrlEncode(random_bytes(32));
	}

	/**
	 * Get the value we store as the key for a given credential ID.
	 *
	 * @param $credentialId Credential ID (raw bytes)
	 * @return Hash of credential ID.
	 */
	public static function hashCredentialId($credentialId) {
		return hash('sha256', $credentialId);
	}

	private static function getRPID() {
		global $config;

		return $config['twofactor']['webauthn']['rpid'];
	}

	private static function getAlgorithmManager() {
		return Manager::create()->add(ES256::create(), RS256::create());
	}

	private static function getAttestationSupport() {
		if (self::$attestationSupport == NULL) {
			// We ask for no attestation, but clients are allowed to pass
			// through self-attestation in the packed format.
			self::$attestationSupport = new AttestationStatementSupportManager([
				new NoneAttestationStatementSupport(),
				new PackedAttestationStatementSupport(self::getAlgorithmManager()),
			]);
		}

		return self::$attestationSupport;
	}

	private static function getSerializer() {
		if (self::$serializer == NULL) {
			self::$serializer = (new WebauthnSerializerFactory(self::getAttestationSupport()))->create();
		}

		return self::$serializer;
	}

	private static function getCeremonyFactory() {
		global $config;

		$factory = new CeremonyStepManagerFactory();
		$factory->setAllowedOrigins($config['twofactor']['webauthn']['origins']);
		$factory->setAttestationStatementSupportManager(self::getAttestationSupport());
		$factory->setAlgorithmManager(self::getAlgorithmManager());

		return $factory;
	}

	/**
	 * Convert a stored credential (as produced by credentialToArray) back
	 * into a CredentialRecord.
	 *
	 * @param $data Array of credential data.
	 * @return CredentialRecord
	 */
	public static function credentialFromArray($data) {
		return self::getSerializer()->denormalize($data, CredentialRecord::class);
	}

	/**
	 * Convert a CredentialRecord into an array for storing.
	 *
	 * @param $credential CredentialRecord
	 * @return Array of credential data.
	 */
	public static function credentialToArray($credential) {
		return self::getSerializer()->normalize($credential);
	}

	/**
	 * Get the options to pass to navigator.credentials.create() to register
	 * a new credential.
	 *
	 * @param $type Key type (`webauthn` or `passkey`)
	 * @param $user User the credential is for.
	 * @param $challenge Challenge (base64url encoded)
	 * @param $existingCredentials Array of CredentialRecord that the user
	 *                             already has, which will be excluded.
	 * @return PublicKeyCredentialCreationOptions
	 */
	public static function getCreationOptions($type, $user, $challenge, $existingCredentials = []) {
		global $config;

		if ($type == 'passkey') {
			// Passkeys can be used on their own, so must be discoverable and
			// verify the user.
			$selection = AuthenticatorSelectionCriteria::create(null, AuthenticatorSelectionCriteria::USER_VERIFICATION_REQUIREMENT_REQUIRED, AuthenticatorSelectionCriteria::RESIDENT_KEY_REQUIREMENT_REQUIRED);
			$extensions = AuthenticationExtensions::create([AuthenticationExtension::create('credProps', true)]);
		} else {
			$selection = AuthenticatorSelectionCriteria::create(null, AuthenticatorSelectionCriteria::USER_VERIFICATION_REQUIREMENT_DISCOURAGED, AuthenticatorSelectionCriteria::RESIDENT_KEY_REQUIREMENT_DISCOURAGED);
			$extensions = null;
		}

		$exclude = [];
		foreach ($existingCredentials as $credential) {
			$exclude[] = $credential->getPublicKeyCredentialDescriptor();
		}

		return PublicKeyCredentialCreationOptions::create(
			PublicKeyCredentialRpEntity::create($config['twofactor']['webauthn']['rpname'], self::getRPID()),
			PublicKeyCredentialUserEntity::create($user->getEmail(), (string)$user->getID(), $user->getRealName()),
			self::base64UrlDecode($challenge),
			[PublicKeyCredentialParameters::createPk(ES256::ID), PublicKeyCredentialParameters::createPk(RS256::ID)],
			$selection,
			PublicKeyCredentialCreationOptions::ATTESTATION_CONVEYANCE_PREFERENCE_NONE,
			$exclude,
			self::CHALLENGE_TTL * 1000,
			$extensions
		);
	}

	/**
	 * Get the options to pass to navigator.credentials.get() to use a
	 * credential.
	 *
	 * @param $challenge Challenge (base64url encoded)
	 * @param $requireUV Do we require user verification?
	 * @param $allowCredentials Array of CredentialRecord that can be used.
	 * @return PublicKeyCredentialRequestOptions
	 */
	public static function getRequestOptions($challenge, $requireUV, $allowCredentials = []) {
		$allow = [];
		foreach ($allowCredentials as $credential) {
			$allow[] = $credential->getPublicKeyCredentialDescriptor();
		}

		return PublicKeyCredentialRequestOptions::create(
			self::base64UrlDecode($challenge),
			self::getRPID(),
			$allow,
			$requireUV ? PublicKeyCredentialRequestOptions::USER_VERIFICATION_REQUIREMENT_REQUIRED : PublicKeyCredentialRequestOptions::USER_VERIFICATION_REQUIREMENT_DISCOURAGED,
			self::CHALLENGE_TTL * 1000
		);
	}

	/**
	 * Convert creation or request options into an array that can be given
	 * to the client as JSON.
	 *
	 * @param $options Options from getCreationOptions/getRequestOptions
	 * @return Array of options.
	 */
	public static function optionsToArray($options) {
		return self::removeNulls(self::getSerializer()->normalize($options));
	}

	/**
	 * Browsers reject options where an optional value is given as null
	 * rather than being left out, so remove them.
	 */
	private static function removeNulls($data) {
		foreach ($data as $key => $value) {
			if ($value === NULL) {
				unset($data[$key]);
			} else if (is_array($value)) {
				$data[$key] = self::removeNulls($value);
			}
		}

		return $data;
	}

	/**
	 * Verify the response to navigator.credentials.create()
	 *
	 * @param $options Options from getCreationOptions that were used.
	 * @param $response Response from the client (PublicKeyCredential as an
	 *                  array, as given by toJSON())
	 * @return CredentialRecord for the new credential.
	 * @throws Throwable if the response is not valid.
	 */
	public static function verifyRegistration($options, $response) {
		$credential = self::getSerializer()->denormalize($response, PublicKeyCredential::class);
		if (!($credential->response instanceof AuthenticatorAttestationResponse)) {
			throw new Exception('Response is not an attestation.');
		}

		$validator = AuthenticatorAttestationResponseValidator::create(self::getCeremonyFactory()->creationCeremony());

		return $validator->check($credential->response, $options, self::getRPID());
	}

	/**
	 * Verify the response to navigator.credentials.get()
	 *
	 * @param $credential CredentialRecord that the response claims to be from.
	 * @param $options Options from getRequestOptions that were used.
	 * @param $response Response from the client (PublicKeyCredential as an
	 *                  array, as given by toJSON())
	 * @param $userHandle User handle of the user we expect this to be, or
	 *                    null if we don't know who the user is yet (in which
	 *                    case the response must include one that matches the
	 *                    credential)
	 * @return Updated CredentialRecord.
	 * @throws Throwable if the response is not valid.
	 */
	public static function verifyAssertion($credential, $options, $response, $userHandle) {
		$publicKeyCredential = self::getSerializer()->denormalize($response, PublicKeyCredential::class);
		if (!($publicKeyCredential->response instanceof AuthenticatorAssertionResponse)) {
			throw new Exception('Response is not an assertion.');
		}

		if (!hash_equals($credential->publicKeyCredentialId, $publicKeyCredential->rawId)) {
			throw new Exception('Response is for a different credential.');
		}

		$validator = AuthenticatorAssertionResponseValidator::create(self::getCeremonyFactory()->requestCeremony());

		return $validator->check($credential, $publicKeyCredential->response, $options, self::getRPID(), $userHandle);
	}

	private static function getRedis() {
		global $config;

		if (self::$redis == NULL) {
			if (empty($config['redis'])) { throw new Exception('WebAuthn requires redis.'); }

			$redis = new Redis();
			if (empty($config['redisPort'])) {
				$redis->connect($config['redis']);
			} else {
				$redis->connect($config['redis'], $config['redisPort']);
			}
			self::$redis = $redis;
		}

		return self::$redis;
	}

	/**
	 * Get the WebAuthn keys that a user can currently use.
	 *
	 * @param $db Database to look for keys in.
	 * @param $user User to get keys for.
	 * @param $passkeyOnly Only include passkeys, not security keys.
	 * @return Array of TwoFactorKey
	 */
	public static function getUsableKeys($db, $user, $passkeyOnly = false) {
		$keys = TwoFactorKey::getSearch($db)->where('user_id', $user->getID())->where('active', 'true')->find();

		$result = [];
		foreach ($keys ?: [] as $key) {
			if (!$key->isWebAuthn() || !$key->isUsableKey($user)) { continue; }
			if ($passkeyOnly && $key->getType() != 'passkey') { continue; }

			$result[] = $key;
		}

		return $result;
	}

	/**
	 * Create a single-use challenge for using the given keys.
	 *
	 * @param $purpose What is this challenge for? A challenge can only be
	 *                 used for the purpose it was created for.
	 * @param $user User that this challenge is for, or FALSE if we don't
	 *              know who they are yet and want a passkey to tell us.
	 * @param $keys Array of TwoFactorKey that can be used to answer this.
	 * @param $requireUV Do we require user verification?
	 * @return Array of options to pass to navigator.credentials.get(), with
	 *         an extra `challengeId` that needs to be passed back along
	 *         with the response.
	 */
	public static function createChallenge($purpose, $user, $keys, $requireUV) {
		$challenge = self::generateChallenge();
		$challengeId = implode('-', str_split(bin2hex(random_bytes(16)), 8));

		$keyIds = [];
		$credentials = [];
		foreach ($keys as $key) {
			$keyIds[] = $key->getID();
			$credentials[] = $key->getWebAuthnCredential();
		}

		$data = ['challenge' => $challenge,
		         'purpose' => $purpose,
		         'userId' => ($user !== FALSE) ? $user->getID() : NULL,
		         'allowedKeyIds' => $keyIds,
		         'requireUV' => (bool)$requireUV,
		        ];

		if (!self::getRedis()->setex('webauthn:challenge:' . $challengeId, self::CHALLENGE_TTL, json_encode($data))) {
			throw new Exception('Unable to store challenge.');
		}

		$options = self::optionsToArray(self::getRequestOptions($challenge, $requireUV, $credentials));
		$options['challengeId'] = $challengeId;

		return $options;
	}

	/**
	 * Consume a challenge created by createChallenge.
	 *
	 * @param $challengeId ID of challenge.
	 * @param $purpose Purpose the challenge must have been created for.
	 * @return Array of challenge data, or FALSE if there is no such
	 *         challenge.
	 */
	private static function consumeChallenge($challengeId, $purpose) {
		if (!is_string($challengeId) || !preg_match('/^[0-9a-f-]{35}$/', $challengeId)) { return FALSE; }

		// Get and delete atomically so that a challenge can only be used once.
		$result = self::getRedis()->multi()->get('webauthn:challenge:' . $challengeId)->del('webauthn:challenge:' . $challengeId)->exec();
		if (!is_array($result) || empty($result[0])) { return FALSE; }

		$data = json_decode($result[0], true);
		if (!is_array($data) || !isset($data['purpose']) || $data['purpose'] !== $purpose) { return FALSE; }

		return $data;
	}

	/**
	 * Check the response to a challenge created by createChallenge.
	 *
	 * @param $db Database to look for keys in.
	 * @param $purpose Purpose the challenge must have been created for.
	 * @param $user User that the challenge must have been created for.
	 * @param $response Array containing the `challengeId` and the
	 *                  `credential` returned by navigator.credentials.get()
	 * @return TwoFactorKey that was used if the response was valid, else
	 *         FALSE.
	 */
	public static function checkChallengeResponse($db, $purpose, $user, $response) {
		if (!is_array($response) || !isset($response['challengeId']) || !isset($response['credential']) || !is_array($response['credential'])) { return FALSE; }
		if (!isset($response['credential']['id']) || !is_string($response['credential']['id'])) { return FALSE; }

		try {
			$challenge = self::consumeChallenge($response['challengeId'], $purpose);
			if ($challenge === FALSE || $challenge['userId'] !== $user->getID()) { return FALSE; }

			$hash = self::hashCredentialId(self::base64UrlDecode($response['credential']['id']));
			$keys = TwoFactorKey::getSearch($db)->where('user_id', $user->getID())->where('key', $hash)->where('active', 'true')->find();

			foreach ($keys ?: [] as $key) {
				if (!$key->isWebAuthn() || !$key->isUsableKey($user)) { continue; }
				if (!in_array($key->getID(), $challenge['allowedKeyIds'])) { continue; }

				$key->verifyWebAuthnAssertion($response['credential'], $challenge['challenge'], $challenge['requireUV']);
				return $key;
			}
		} catch (Throwable $ex) {
			// Anything going wrong means the response isn't valid.
			error_log('WebAuthn response rejected: ' . $ex->getMessage());
		}

		return FALSE;
	}

	/**
	 * Check the response to a challenge created by createChallenge for an
	 * unknown user, and find out who they are.
	 *
	 * Only passkeys can be used for this, and they must verify the user as
	 * there is nothing else to say that this is them.
	 *
	 * @param $db Database to look for keys in.
	 * @param $purpose Purpose the challenge must have been created for.
	 * @param $response Array containing the `challengeId` and the
	 *                  `credential` returned by navigator.credentials.get()
	 * @return Array of [TwoFactorKey that was used, User it belongs to] if
	 *         the response was valid, else FALSE.
	 */
	public static function checkUnknownUserChallengeResponse($db, $purpose, $response) {
		if (!is_array($response) || !isset($response['challengeId']) || !isset($response['credential']) || !is_array($response['credential'])) { return FALSE; }
		if (!isset($response['credential']['id']) || !is_string($response['credential']['id'])) { return FALSE; }

		try {
			$challenge = self::consumeChallenge($response['challengeId'], $purpose);
			if ($challenge === FALSE || $challenge['userId'] !== NULL) { return FALSE; }

			$hash = self::hashCredentialId(self::base64UrlDecode($response['credential']['id']));
			$keys = TwoFactorKey::getSearch($db)->where('key', $hash)->where('type', 'passkey')->where('active', 'true')->find();

			foreach ($keys ?: [] as $key) {
				$user = User::load($db, $key->getUserID());
				if ($user === FALSE || !$key->isUsableKey($user)) { continue; }

				$key->verifyWebAuthnAssertion($response['credential'], $challenge['challenge'], true, true);
				return [$key, $user];
			}
		} catch (Throwable $ex) {
			// Anything going wrong means the response isn't valid.
			error_log('WebAuthn response rejected: ' . $ex->getMessage());
		}

		return FALSE;
	}
}
