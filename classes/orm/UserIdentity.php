<?php

use shanemcc\phpdb\DBObject;
use shanemcc\phpdb\ValidationFailed;

/**
 * Links a user to an account at an SSO provider, which they log in with
 * instead of a password.
 */
class UserIdentity extends DBObject {
	protected static $_fields = ['id' => NULL,
	                             'user_id' => NULL,
	                             'provider' => NULL,
	                             'subject' => NULL,
	                             'refresh_token' => NULL,
	                             'refresh_lifetime' => 0,
	                             'access_lifetime' => 0,
	                             'lastrefresh' => 0,
	                             'lastlogin' => 0,
	                             'created' => 0,
	                             'stale' => false,
	                            ];
	protected static $_key = 'id';
	protected static $_table = 'user_identities';

	public function __construct($db) {
		parent::__construct($db);
	}

	public function setUserID($value) {
		return $this->setData('user_id', $value);
	}

	public function setProvider($value) {
		return $this->setData('provider', $value);
	}

	public function setSubject($value) {
		return $this->setData('subject', $value);
	}

	public function setRefreshToken($value) {
		return $this->setData('refresh_token', $value);
	}

	public function setRefreshLifetime($value) {
		return $this->setData('refresh_lifetime', $value);
	}

	public function setAccessLifetime($value) {
		return $this->setData('access_lifetime', $value);
	}

	public function setLastRefresh($value) {
		return $this->setData('lastrefresh', $value);
	}

	public function setLastLogin($value) {
		return $this->setData('lastlogin', $value);
	}

	public function setCreated($value) {
		return $this->setData('created', $value);
	}

	public function setStale($value) {
		return $this->setData('stale', parseBool($value) ? 'true' : 'false');
	}

	public function getID() {
		return intvalOrNull($this->getData('id'));
	}

	public function getUserID() {
		return intvalOrNull($this->getData('user_id'));
	}

	public function getProvider() {
		return $this->getData('provider');
	}

	public function getSubject() {
		return $this->getData('subject');
	}

	public function getRefreshToken() {
		return $this->getData('refresh_token');
	}

	public function getRefreshLifetime() {
		return intval($this->getData('refresh_lifetime'));
	}

	public function getAccessLifetime() {
		return intval($this->getData('access_lifetime'));
	}

	public function getLastRefresh() {
		return intval($this->getData('lastrefresh'));
	}

	public function getLastLogin() {
		return intval($this->getData('lastlogin'));
	}

	public function getCreated() {
		return intval($this->getData('created'));
	}

	/**
	 * Has the provider told us that this user can no longer log in?
	 *
	 * This lasts until they next manage to.
	 *
	 * @return True if nothing should be allowed to authenticate as this user.
	 */
	public function isStale() {
		return parseBool($this->getData('stale'));
	}

	/**
	 * Load the identity that a user is linked to.
	 *
	 * @param $db Database object to load from.
	 * @param $user User ID to look for.
	 * @return FALSE if the user is not linked, else the object.
	 */
	public static function loadFromUser($db, $user) {
		$result = static::find($db, ['user_id' => $user]);
		return $result ? $result[0] : FALSE;
	}

	/**
	 * Load an identity based on who the provider says it is.
	 *
	 * @param $db Database object to load from.
	 * @param $provider Provider to look for.
	 * @param $subject Subject to look for.
	 * @return FALSE if no object exists, else the object.
	 */
	public static function loadFromSubject($db, $provider, $subject) {
		$result = static::find($db, ['provider' => $provider, 'subject' => $subject]);

		// Subjects must match exactly, but the database can be more relaxed
		// than that when comparing them (eg ignoring trailing spaces).
		foreach ($result ?: [] as $identity) {
			if ($identity->getSubject() === $subject) { return $identity; }
		}

		return FALSE;
	}

	public function validate() {
		$required = ['user_id', 'provider', 'subject'];
		foreach ($required as $r) {
			if (!$this->hasData($r)) {
				throw new ValidationFailed('Missing required field: ' . $r);
			}
		}

		return TRUE;
	}

	public function toArray() {
		$result = parent::toArray();
		foreach (['stale'] as $k) { if (!isset($result[$k])) { continue; }; $result[$k] = parseBool($this->getData($k)); }
		foreach (['id', 'user_id', 'refresh_lifetime', 'access_lifetime', 'lastrefresh', 'lastlogin', 'created'] as $k) { if (!isset($result[$k])) { continue; }; $result[$k] = intvalOrNull($this->getData($k)); }
		return $result;
	}
}
