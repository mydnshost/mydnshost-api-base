<?php

/**
 * Helper for keeping short-lived data in redis between requests, and for
 * making sure that only one request (or job) does something at a time.
 *
 * Unlike RedisLock this never outputs anything, so can be used by the API.
 */
class RedisHelper {
	private static $redis = NULL;

	/**
	 * Do we have a redis server to use?
	 *
	 * @return True if redis is configured.
	 */
	public static function isAvailable() {
		global $config;

		return !empty($config['redis']);
	}

	private static function getRedis() {
		global $config;

		if (self::$redis == NULL) {
			if (!self::isAvailable()) { throw new Exception('Redis is not configured.'); }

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
	 * Store some data.
	 *
	 * @param $key Key to store it as.
	 * @param $data Array of data to store.
	 * @param $ttl How long (seconds) to keep it for.
	 * @throws Exception if the data could not be stored.
	 */
	public static function store($key, $data, $ttl) {
		if (!self::getRedis()->setex($key, $ttl, json_encode($data))) {
			throw new Exception('Unable to store data in redis.');
		}
	}

	/**
	 * Get some data stored by store().
	 *
	 * @param $key Key it was stored as.
	 * @return Array of data, or FALSE if there isn't any.
	 */
	public static function fetch($key) {
		$data = self::getRedis()->get($key);
		$data = empty($data) ? FALSE : json_decode($data, true);

		return is_array($data) ? $data : FALSE;
	}

	/**
	 * Get some data stored by store(), and remove it at the same time so
	 * that it can only ever be used once.
	 *
	 * @param $key Key it was stored as.
	 * @return Array of data, or FALSE if there isn't any.
	 */
	public static function consume($key) {
		$result = self::getRedis()->multi()->get($key)->del($key)->exec();
		if (!is_array($result) || empty($result[0])) { return FALSE; }

		$data = json_decode($result[0], true);
		return is_array($data) ? $data : FALSE;
	}

	/**
	 * Get a lock.
	 *
	 * @param $name Name of the lock.
	 * @param $ttl How long (seconds) until the lock is released if we never
	 *             release it ourselves.
	 * @param $wait How long (seconds) to wait for someone else to release it.
	 * @return Value to pass to unlock(), or FALSE if we didn't get the lock.
	 */
	public static function lock($name, $ttl, $wait = 0) {
		$code = bin2hex(random_bytes(16));
		$giveUp = microtime(true) + $wait;

		while (true) {
			if (self::getRedis()->set('lock:' . $name, $code, ['nx', 'ex' => $ttl])) { return $code; }
			if (microtime(true) >= $giveUp) { return FALSE; }

			usleep(100000);
		}
	}

	/**
	 * Release a lock, if we still have it.
	 *
	 * @param $name Name of the lock.
	 * @param $code Value from lock()
	 */
	public static function unlock($name, $code) {
		$script = 'if redis.call("get", KEYS[1]) == ARGV[1] then return redis.call("del", KEYS[1]) else return 0 end';
		self::getRedis()->eval($script, ['lock:' . $name, $code], 1);
	}
}
