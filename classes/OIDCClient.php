<?php

use Firebase\JWT\JWK;
use Firebase\JWT\JWT;

/**
 * Something went wrong when talking to an OIDC provider, or with what it told
 * us.
 *
 * This doesn't say anything about the user, trying again later may well work.
 */
class OIDCException extends Exception { }

/**
 * The OIDC provider told us that a code or refresh token is not (or is no
 * longer) valid.
 */
class OIDCInvalidGrantException extends OIDCException { }

/**
 * Minimal OpenID Connect client.
 *
 * This only knows how to talk to a provider and check what it says. It does
 * not know anything about our users, or keep any state other than caching the
 * details of the provider.
 */
class OIDCClient {
	/** How long (seconds) to cache the details and keys of a provider. */
	const CACHE_TTL = 3600;

	/** How long (seconds) to wait for the provider to respond to a request. */
	const TIMEOUT = 10;

	/** How far (seconds) apart our clock and the provider's are allowed to be. */
	const LEEWAY = 60;

	private $issuer;
	private $clientID;
	private $clientSecret;

	public function __construct($issuer, $clientID, $clientSecret) {
		$this->issuer = $issuer;
		$this->clientID = $clientID;
		$this->clientSecret = $clientSecret;
	}

	/**
	 * Make a request to the provider.
	 *
	 * @param $url URL to request.
	 * @param $post Array of data to POST, or NULL for a GET.
	 * @param $headers Array of extra headers.
	 * @return Array of [HTTP status code, decoded response (NULL if it was
	 *         not JSON)]
	 * @throws OIDCException if we did not get a response.
	 */
	private function request($url, $post = NULL, $headers = []) {
		$curl = curl_init($url);
		curl_setopt_array($curl, [
			CURLOPT_RETURNTRANSFER => true,
			CURLOPT_CONNECTTIMEOUT => 5,
			CURLOPT_TIMEOUT => self::TIMEOUT,
			CURLOPT_PROTOCOLS_STR => 'http,https',
			CURLOPT_HTTPHEADER => array_merge(['Accept: application/json'], $headers),
		]);
		if ($post !== NULL) {
			curl_setopt($curl, CURLOPT_POSTFIELDS, http_build_query($post));
		}

		$response = curl_exec($curl);
		if ($response === FALSE) {
			throw new OIDCException('Request to ' . $url . ' failed: ' . curl_error($curl));
		}

		$data = json_decode($response, true);
		return [curl_getinfo($curl, CURLINFO_RESPONSE_CODE), is_array($data) ? $data : NULL];
	}

	/**
	 * Get a JSON document from the provider, or our cached copy of it.
	 *
	 * @param $url URL to get.
	 * @param $refresh Ignore the cached copy.
	 * @return Decoded document.
	 */
	private function getCached($url, $refresh = false) {
		$cacheKey = 'oidc:cache:' . hash('sha256', $url);

		if (!$refresh) {
			$data = RedisHelper::fetch($cacheKey);
			if ($data !== FALSE) { return $data; }
		}

		[$code, $data] = $this->request($url);
		if ($code != 200 || $data === NULL) {
			throw new OIDCException('Unexpected response from ' . $url . ' (HTTP ' . $code . ')');
		}

		RedisHelper::store($cacheKey, $data, self::CACHE_TTL);
		return $data;
	}

	/**
	 * Get something from the provider's discovery document.
	 *
	 * @param $key What to get.
	 * @param $fallback Value to use if the provider doesn't say. If this is
	 *                  not given then it is an error for it not to.
	 * @return Value from the discovery document.
	 */
	private function getProviderInfo($key, $fallback = NULL) {
		$info = $this->getCached(rtrim($this->issuer, '/') . '/.well-known/openid-configuration');

		// Trailing slashes are easy to get wrong in config, but any other
		// difference means that this is not who we think it is.
		if (!isset($info['issuer']) || rtrim($info['issuer'], '/') !== rtrim($this->issuer, '/')) {
			throw new OIDCException('Provider says it is a different issuer to ' . $this->issuer);
		}

		if (!isset($info[$key]) && $fallback === NULL) {
			throw new OIDCException('Provider has no ' . $key);
		}

		return $info[$key] ?? $fallback;
	}

	/**
	 * Get the URL to send a user to so that they can log in.
	 *
	 * @param $redirectURI Where the provider should send them back to.
	 * @param $scopes Scopes to ask for (space separated)
	 * @param $state State, given back to us with the code.
	 * @param $nonce Nonce, included in the ID token.
	 * @param $verifier PKCE code verifier.
	 * @param $prompt (Optional) Value for `prompt`
	 * @return URL
	 */
	public function getAuthorizeURL($redirectURI, $scopes, $state, $nonce, $verifier, $prompt = NULL) {
		$url = $this->getProviderInfo('authorization_endpoint');

		$params = ['response_type' => 'code',
		           'client_id' => $this->clientID,
		           'redirect_uri' => $redirectURI,
		           'scope' => $scopes,
		           'state' => $state,
		           'nonce' => $nonce,
		           'code_challenge' => rtrim(strtr(base64_encode(hash('sha256', $verifier, true)), '+/', '-_'), '='),
		           'code_challenge_method' => 'S256',
		          ];
		if ($prompt !== NULL) { $params['prompt'] = $prompt; }

		return $url . (strpos($url, '?') === FALSE ? '?' : '&') . http_build_query($params);
	}

	/**
	 * Make a request to the token endpoint.
	 *
	 * @param $params Parameters for the request.
	 * @return Array of tokens.
	 * @throws OIDCInvalidGrantException if we were told that the code or
	 *                                   refresh token is not valid.
	 * @throws OIDCException if anything else went wrong.
	 */
	private function getTokens($params) {
		$headers = [];
		$authMethods = $this->getProviderInfo('token_endpoint_auth_methods_supported', ['client_secret_basic']);
		if (in_array('client_secret_post', $authMethods)) {
			$params['client_id'] = $this->clientID;
			$params['client_secret'] = $this->clientSecret;
		} else {
			$headers[] = 'Authorization: Basic ' . base64_encode(urlencode($this->clientID) . ':' . urlencode($this->clientSecret));
		}

		[$code, $data] = $this->request($this->getProviderInfo('token_endpoint'), $params, $headers);

		// Only invalid_grant is about the token, any other error is a problem
		// with the provider or our config.
		if ($code >= 400 && $code < 500 && isset($data['error']) && $data['error'] === 'invalid_grant') {
			throw new OIDCInvalidGrantException('Provider rejected the grant: ' . ($data['error_description'] ?? 'No reason given'));
		} else if ($code != 200 || !isset($data['access_token'])) {
			throw new OIDCException('Unexpected response from token endpoint (HTTP ' . $code . '): ' . ($data['error'] ?? 'Unknown error'));
		}

		return $data;
	}

	/**
	 * Exchange a code for some tokens.
	 *
	 * @param $code Code from the provider.
	 * @param $redirectURI Redirect URI that was used to get the code.
	 * @param $verifier PKCE code verifier that was used to get the code.
	 * @return Array of tokens.
	 */
	public function exchangeCode($code, $redirectURI, $verifier) {
		return $this->getTokens(['grant_type' => 'authorization_code', 'code' => $code, 'redirect_uri' => $redirectURI, 'code_verifier' => $verifier]);
	}

	/**
	 * Exchange a refresh token for some new tokens.
	 *
	 * @param $refreshToken Refresh token.
	 * @return Array of tokens. This may include a new refresh token, in which
	 *         case the old one can not be used again.
	 */
	public function refresh($refreshToken) {
		return $this->getTokens(['grant_type' => 'refresh_token', 'refresh_token' => $refreshToken]);
	}

	/**
	 * Get the keys that the provider signs ID tokens with.
	 *
	 * @param $refresh Get them from the provider even if we have them cached.
	 * @return Array of Key
	 */
	private function getKeys($refresh = false) {
		$jwks = $this->getCached($this->getProviderInfo('jwks_uri'), $refresh);

		// Only public keys for signatures.
		$jwks['keys'] = array_values(array_filter($jwks['keys'] ?? [], function ($key) {
			return in_array($key['kty'] ?? '', ['RSA', 'EC']) && ($key['use'] ?? 'sig') == 'sig';
		}));

		return JWK::parseKeySet($jwks, 'RS256');
	}

	/**
	 * Check the signature of an ID token, and get what is in it.
	 *
	 * @param $token ID token.
	 * @return Array of claims.
	 */
	private function decodeIDToken($token) {
		$bits = explode('.', $token);
		$header = json_decode(JWT::urlsafeB64Decode($bits[0]), true);

		// If we don't know the key then the provider has probably changed
		// them since we last asked.
		$keys = $this->getKeys();
		if (!isset($header['kid']) || !isset($keys[$header['kid']])) { $keys = $this->getKeys(true); }

		$oldLeeway = JWT::$leeway;
		try {
			JWT::$leeway = self::LEEWAY;
			return json_decode(json_encode(JWT::decode($token, $keys)), true);
		} finally {
			JWT::$leeway = $oldLeeway;
		}
	}

	/**
	 * Get what the provider says about the user that some tokens are for.
	 *
	 * @param $tokens Array of tokens from exchangeCode() or refresh()
	 * @param $nonce Nonce that the ID token must have, or NULL if these are
	 *               not from a login. An ID token is only required if there
	 *               is a nonce.
	 * @return Array of claims, which always has a `sub`
	 * @throws OIDCException if the tokens are not valid.
	 */
	public function getClaims($tokens, $nonce = NULL) {
		$claims = [];

		if (isset($tokens['id_token'])) {
			try {
				$claims = $this->decodeIDToken($tokens['id_token']);
			} catch (OIDCException $ex) {
				throw $ex;
			} catch (Throwable $ex) {
				throw new OIDCException('Invalid ID token: ' . $ex->getMessage());
			}

			$audience = (array)($claims['aud'] ?? []);
			if (!isset($claims['iss']) || $claims['iss'] !== $this->getProviderInfo('issuer')) {
				throw new OIDCException('ID token is from a different issuer.');
			} else if (!in_array($this->clientID, $audience, true)) {
				throw new OIDCException('ID token is for a different client.');
			} else if ((isset($claims['azp']) || count($audience) > 1) && ($claims['azp'] ?? '') !== $this->clientID) {
				throw new OIDCException('ID token was issued to a different client.');
			} else if (!isset($claims['exp'])) {
				throw new OIDCException('ID token does not expire.');
			} else if (!isset($claims['sub']) || !is_string($claims['sub']) || $claims['sub'] === '') {
				throw new OIDCException('ID token does not say who it is for.');
			}
		}

		if ($nonce !== NULL && (!isset($claims['nonce']) || !is_string($claims['nonce']) || !hash_equals($nonce, $claims['nonce']))) {
			throw new OIDCException('ID token is not from this login.');
		}

		// Providers don't have to give us a new ID token when refreshing, or
		// put anything useful in the ones they do. This will also say.
		if (!isset($claims['email'])) {
			[$code, $userinfo] = $this->request($this->getProviderInfo('userinfo_endpoint'), NULL, ['Authorization: Bearer ' . $tokens['access_token']]);

			if ($code != 200 || !isset($userinfo['sub']) || !is_string($userinfo['sub']) || $userinfo['sub'] === '') {
				throw new OIDCException('Unexpected response from userinfo endpoint (HTTP ' . $code . ')');
			} else if (isset($claims['sub']) && $claims['sub'] !== $userinfo['sub']) {
				throw new OIDCException('Userinfo is for a different user.');
			}

			$claims = array_merge($userinfo, $claims);
		}

		return $claims;
	}
}
