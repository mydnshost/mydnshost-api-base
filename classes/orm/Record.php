<?php

use shanemcc\phpdb\DBObject;
use shanemcc\phpdb\ValidationFailed;
use shanemcc\phpdb\DB;

class Record extends DBObject {
	protected static $_fields = ['id' => NULL,
	                             'domain_id' => NULL,
	                             'remote_domain_id' => NULL,
	                             'remote_value_hash' => NULL,
	                             'name' => NULL,
	                             'type' => NULL,
	                             'content' => NULL,
	                             'ttl' => '86400',
	                             'priority' => NULL,
	                             'changed_at' => 0,
	                             'changed_by' => NULL,
	                             'comment' => NULL,
	                             'disabled' => false,
	                            ];
	protected static $_key = 'id';
	protected static $_table = 'records';

	protected static $VALID_RRs = ['A', 'AAAA', 'TXT', 'SRV', 'SOA', 'MX', 'TXT', 'PTR', 'CNAME', 'NS', 'CAA', 'DS', 'SSHFP', 'TLSA', 'RRCLONE', 'SVCB', 'HTTPS'];

	public static function getValidRecordTypes() {
		return Record::$VALID_RRs;
	}

	public static function findDomainForRecord($context, $record) {
		// Remove trailing .
		$record = rtrim($record, '.');

		// Convert the requested domain into an array (eg foo.bar.baz.example.com => [foo, bar, baz, example, com])
		$bits = explode('.', $record);

		// Domains can have at most 255 characters,
		// subdomains require a . between them leaving a maximum sub-domain count of ~128 levels deep.
		// If someone tries to look for more than this then just ignore them.
		$limit = 128;
		do {
			// Get the domain to look for ([foo, bar, baz, example, com] => foo.bar.baz.example.com)
			$dom = implode('.', $bits);

			// If we have an exact match for this domain, then only return it in the output.
			// There may be a nicer way to do this than asking the DB every time.
			if ($context instanceof DB) {
				$domain = Domain::loadFromDomain($context, $dom);
			} else if ($context instanceof User) {
				$domain = $context->getDomainByName($dom);
			} else {
				$domain = FALSE;
			}
			if ($domain !== FALSE) {
				return $domain;
			}

			// Remove the first entry from the array so that the next time we check the parent domain.
			// eg [foo, bar, baz, example, com] => [bar, baz, example, com] and the next check is bar.baz.example.com
			array_shift($bits);
		} while (!empty($bits) && $limit-- > 0);

		return FALSE;
	}

	public function __construct($db) {
		parent::__construct($db);
	}

	public function setDomainID($value) {
		return $this->setData('domain_id', $value);
	}

	public function setRemoteDomainID($value) {
		return $this->setData('remote_domain_id', $value);
	}

	public function setRemoteValueHash($value) {
		return $this->setData('remote_value_hash', $value);
	}

	public function setName($value) {
		return $this->setData('name', do_idn_to_ascii($value));
	}

	public function setType($value) {
		return $this->setData('type', strtoupper($value));
	}

	public function setContent($value) {
		return $this->setData('content', trim($value));
	}

	public function setTTL($value) {
		if (preg_match('#^([0-9]+)([smhdw])$#i', $value, $m)) {
			$value = $m[1];

			if ($m[2] == 'm') {
				$value *= 60;
			} else if ($m[2] == 'h') {
				$value *= 3600;
			} else if ($m[2] == 'd') {
				$value = 86400;
			} else if ($m[2] == 'w') {
				$value *= 604800;
			}
		}

		return $this->setData('ttl', $value);
	}

	public function setPriority($value) {
		if (empty($value) && $value !== 0 && $value !== '0') { $value = NULL; }
		return $this->setData('priority', $value);
	}

	public function setChangedAt($value) {
		return $this->setData('changed_at', $value);
	}

	public function setChangedBy($value) {
		return $this->setData('changed_by', $value);
	}

	public function setComment($value) {
		return $this->setData('comment', $value);
	}

	public function setDisabled($value) {
		return $this->setData('disabled', parseBool($value) ? 'true' : 'false');
	}

	public function getID() {
		return intvalOrNull($this->getData('id'));
	}

	public function getDomainID() {
		return intvalOrNull($this->getData('domain_id'));
	}

	public function getRemoteDomainID() {
		return intvalOrNull($this->getData('remote_domain_id'));
	}

	public function getRemoteValueHash() {
		return $this->getData('remote_value_hash');
	}

	public function getName() {
		return do_idn_to_utf8($this->getData('name'));
	}

	public function getNameRaw() {
		return $this->getData('name');
	}

	public function getType() {
		return $this->getData('type');
	}

	public function getContent() {
		return $this->getData('content');
	}

	public function getTTL() {
		return intval($this->getData('ttl'));
	}

	public function getPriority() {
		return intvalOrNull($this->getData('priority'));
	}

	public function getChangedAt() {
		return intval($this->getData('changed_at'));
	}

	public function getChangedBy() {
		return intvalOrNull($this->getData('changed_by'));
	}

	public function getComment() {
		return $this->getData('comment');
	}

	public function isDisabled() {
		return parseBool($this->getData('disabled'));
	}

	public function parseSOA() {
		if ($this->getType() != 'SOA') { return FALSE; }

		$bits = explode(' ', $this->getContent());
		$result = array();

		$result['primaryNS'] = do_idn_to_utf8($bits[0]);
		$result['adminAddress'] = do_idn_to_utf8($bits[1]);
		$result['serial'] = intval($bits[2]);
		$result['refresh'] = intval($bits[3]);
		$result['retry'] = intval($bits[4]);
		$result['expire'] = intval($bits[5]);
		$result['minttl'] = intval($bits[6]);

		return $result;
	}

	public function postLoad() {
		$type = $this->getType();
		$content = $this->getContent();
		if ($type == 'MX' || $type == 'CNAME' || $type == 'PTR' || $type == 'NS') {
			$this->setContent(do_idn_to_utf8($content));
		} else if ($type == 'SRV' || $type == 'RRCLONE' || $type == 'SVCB' || $type == 'HTTPS') {
			$content = explode(' ', $content);

			if ($type == 'SRV' || $type == 'RRCLONE') {
				$targetPos = count($content) - 1;
			} else if ($type == 'SVCB' || $type == 'HTTPS') {
				$targetPos = 0;
			}

			$content[$targetPos] = do_idn_to_utf8($content[$targetPos]);
			$this->setContent(implode(' ', $content));
		}
	}

	public function toArray() {
		$result = parent::toArray();
		unset($result['remote_value_hash']);
		foreach (['disabled'] as $k) { if (!isset($result[$k])) { continue; }; $result[$k] = parseBool($this->getData($k)); }
		foreach (['id', 'domain_id', 'remote_domain_id', 'ttl', 'priority', 'changed_at', 'changed_by'] as $k) { if (!isset($result[$k])) { continue; }; $result[$k] = intvalOrNull($this->getData($k)); }
		return $result;
	}

	public function preSave() {
		$type = $this->getType();
		$content = $this->getContent();
		if ($type == 'MX' || $type == 'CNAME' || $type == 'PTR' || $type == 'NS') {
			$this->setContent(do_idn_to_ascii($content));
		} else if ($type == 'SRV' || $type == 'RRCLONE' || $type == 'SVCB' || $type == 'HTTPS') {
			$content = explode(' ', $content);

			if ($type == 'SRV' || $type == 'RRCLONE') {
				$targetPos = count($content) - 1;
			} else if ($type == 'SVCB' || $type == 'HTTPS') {
				$targetPos = 0;
			}

			$content[$targetPos] = do_idn_to_ascii($content[$targetPos]);
			$this->setContent(implode(' ', $content));
		}

		if ($type != 'RRCLONE' && $this->getRemoteDomainID() !== null) {
			$this->setRemoteDomainID(null);
			$this->setRemoteValueHash(null);
		}
	}

	public function updateSOAContent($parsed) {
		if ($this->getType() != 'SOA') { return FALSE; }

		$content = sprintf('%s %s %s %s %s %s %s', do_idn_to_ascii($parsed['primaryNS']), do_idn_to_ascii($parsed['adminAddress']), $parsed['serial'], $parsed['refresh'], $parsed['retry'], $parsed['expire'], $parsed['minttl']);

		$this->setContent($content);
	}

	public function validate() {
		$this->validateContent();

		$domain = $this->getDomainID() !== NULL ? Domain::load($this->getDB(), $this->getDomainID()) : FALSE;
		if ($domain !== FALSE) {
			$this->validateAgainstDomain($domain);
		}

		return TRUE;
	}

	/**
	 * Validate this record on its own, without checking it against the other
	 * records in its domain.
	 *
	 * @return TRUE if valid, otherwise throws ValidationFailed.
	 */
	public function validateContent() {
		$type = $this->getType();
		$content = trim($this->getContent());

		$testName = $this->getName();
		$testName = preg_replace('#^\*\.#', 'WILDCARD.', $testName);
		$testName = preg_replace('#^\$#', 'VAR', $testName);

		if (!empty($testName) && !Domain::validDomainName($testName)) {
			throw new ValidationFailed('Invalid name: "' . $this->getName() . '"');
		}

		if (!in_array($type, Record::$VALID_RRs)) {
			throw new ValidationFailed('Unknown record type: '. $type);
		}

		if (empty($content)) {
			throw new ValidationFailed('Content must not be empty.');
		}

		if ($type == 'SOA') {
			if (preg_match('#^[^\s]+ [^\s]+ [0-9]+ [0-9]+ [0-9]+ [0-9]+ [0-9]+$#', $content, $m)) {
				$soa = $this->parseSOA();

				$testAddress = substr($soa['primaryNS'], 0, -1);
				if (!Domain::validDomainName($testAddress) || substr($soa['primaryNS'], -1) != '.') {
					throw new ValidationFailed('Primary Nameserver in SOA (' . $soa['primaryNS'] . ') does not look valid.');
				}

				$testAddress = substr($soa['adminAddress'], 0, -1);
				if (!Domain::validDomainName($testAddress) || substr($soa['adminAddress'], -1) != '.') {
					throw new ValidationFailed('Admin address in SOA (' . $soa['adminAddress'] . ') does not look valid.');
				}
			} else {
				throw new ValidationFailed('SOA is invalid.');
			}
		}

		if (in_array($type, Bind::PRIORITY_RRS)) {
			if ($this->getPriority() === NULL || $this->getPriority() === '') {
				throw new ValidationFailed('Records of '. $type . ' require a priority.');
			} else if (!preg_match('#^[0-9]+$#', $this->getPriority())) {
				throw new ValidationFailed('Priority must be numeric.');
			}
		} else if (empty($this->getPriority())) {
			$this->setPriority(NULL);
		} else if ($this->getPriority() !== NULL) {
			throw new ValidationFailed('Priority should not be set for records of type: ' . $type);
		}

		if (''.$this->getTTL() === '0' && $type == 'RRCLONE') {
			// Allow specifically as 0.
		} else if (empty($this->getTTL())) {
			$this->setTTL(NULL);
		} else if (!preg_match('#^[0-9]+$#', $this->getTTL())) {
			throw new ValidationFailed('TTL must be numeric.');
		}

		if ($type == 'A' && filter_var($content, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4) === FALSE) {
			throw new ValidationFailed('Content must be a valid IPv4 Address.');
		}

		if ($type == 'AAAA' && filter_var($content, FILTER_VALIDATE_IP, FILTER_FLAG_IPV6) === FALSE) {
			throw new ValidationFailed('Content must be a valid IPv4 Address.');
		}

		if ($type == 'MX' || $type == 'CNAME' || $type == 'PTR' || $type == 'NS') {
			$testName = $content;
			if (substr($testName, -1) == '.') {
				$testName = substr($testName, 0, -1);
			}

			if (filter_var($testName, FILTER_VALIDATE_IP) !== FALSE) {
				throw new ValidationFailed('Content must be a name not an IP.');
			} else if ($type != 'PTR' && !Domain::validDomainName($testName)) {
				throw new ValidationFailed('Content must be a valid FQDN.');
			} else if ($type == 'PTR' && !preg_match('#^[a-z0-9\-_.]*$#i', $testName)) {
				throw new ValidationFailed('Content must be a valid FQDN.');
			} else if ($testName != $content) {
				$this->setContent($testName);
			}
		}

		if ($type == 'RRCLONE') {
			if (preg_match('#^\(([A-Z,*]+)\) ([^\s]+)$#i', $content, $m)) {
				if ($m[2] != ".") {
					$testName = $m[2];
					if (substr($testName, -1) == '.') {
						$testName = substr($testName, 0, -1);
					}

					$checkName = $testName;
					$checkName = preg_replace('#^\*\.#', 'WILDCARD.', $checkName);
					$checkName = preg_replace('#^\$#', 'VAR', $checkName);

					if (!Domain::validDomainName($checkName)) {
						throw new ValidationFailed('Target must be a valid FQDN.');
					} else {
						$this->setContent('(' . $m[1] . ') ' . $testName);
					}
				}
			} else if (preg_match('#^([^\s]+)$#', $content, $m)) {
				if ($m[1] != ".") {
					$testName = $m[1];
					if (substr($testName, -1) == '.') {
						$testName = substr($testName, 0, -1);
					}

					$checkName = $testName;
					$checkName = preg_replace('#^\*\.#', 'WILDCARD.', $checkName);
					$checkName = preg_replace('#^\$#', 'VAR', $checkName);

					if (!Domain::validDomainName($checkName)) {
						throw new ValidationFailed('Target must be a valid FQDN.');
					} else {
						$this->setContent($testName);
					}
				}
			} else {
				throw new ValidationFailed('RRCLONE Record content should have the format: "(<types>) <target>" or "<target>"');
			}
		}

		if ($type == 'SRV') {
			if (preg_match('#^([0-9]+ [0-9]+) ([^\s]+)$#', $content, $m)) {
				if (filter_var($m[2], FILTER_VALIDATE_IP) !== FALSE) {
					throw new ValidationFailed('Target must be a name not an IP.');
				}

				if ($m[2] != ".") {
					$testName = $m[2];
					if (substr($testName, -1) == '.') {
						$testName = substr($testName, 0, -1);
					}

					if (!Domain::validDomainName($testName)) {
						throw new ValidationFailed('Target must be a valid FQDN.');
					} else {
						$this->setContent($m[1] . ' ' . $testName);
					}
				}
			} else {
				throw new ValidationFailed('SRV Record content should have the format: <weight> <port> <target>');
			}
		}

		if ($type == 'SVCB' || $type == 'HTTPS') {
			$priority = $this->getPriority();
			$target = '.';
			$bits = explode(' ', $content, 2);
			$target = $bits[0];

			if ($priority == 0) {
				// ALIAS Mode (2.4.2)
				if (isset($bits[1]) && !empty($bits[1])) {
					throw new ValidationFailed($type . ' does not accept SvcParams in alias mode (Priority == 0)');
				}
			}

			if (filter_var($target, FILTER_VALIDATE_IP) !== FALSE) {
				throw new ValidationFailed('Target must be a name not an IP.');
			}

			if ($target != ".") {
				$testName = $target;
				if (substr($testName, -1) == '.') {
					$testName = substr($testName, 0, -1);
				}

				if (!Domain::validDomainName($testName)) {
					throw new ValidationFailed('Target must be a valid FQDN.');
				} else {
					$bits[0] = $testName;
					$this->setContent(implode(' ', $bits));
				}
			}

			// TODO: Validate Params?
		}

		if ($type == 'CAA') {
			// Test for cloudflare zone imports which suck.
			if (preg_match('#^([0-9])+ ([a-f0-9]+) ([a-f0-9]+)$#i', $content, $m)) {
				$content = $m[1] . ' ' . $this->hex2str($m[2]) . ' "' . $this->hex2str($m[3]) . '"';
				$this->setContent($content);
			}

			if (!preg_match('#^[0-9]+ [a-z0-9]+ "[^\s]+"$#i', $content, $m)) {
				throw new ValidationFailed('CAA Record content should have the format: <flag> <tag> "<value>"');
			}
		}

		if ($type == 'SSHFP') {
			if (!preg_match('#^[0-9]+ [0-9]+ [0-9A-F]+$#i', $content, $m)) {
				throw new ValidationFailed('SSHFP Record content should have the format: <algorithm> <fingerprint type> <fingerprint>');
			}
		}

		if ($type == 'TLSA') {
			if (!preg_match('#^[0-9]+ [0-9]+ [0-9]+ [0-9A-F]+$#i', $content, $m)) {
				throw new ValidationFailed('TLSA Record content should have the format: <usage> <selector> <matching type> <fingerprint>');
			}
		}

		if ($type == 'DS') {
			if (!preg_match('#^[0-9]+ [0-9]+ [0-9]+ [0-9A-F]+$#i', $content, $m)) {
				throw new ValidationFailed('DS Record content should have the format: <keytag> <algorithm> <digesttype> <digest>');
			}
		}

		return TRUE;
	}

	/**
	 * Validate this record against the other records already in its domain.
	 *
	 * @param $domain Domain to check against.
	 * @return TRUE if valid, otherwise throws ValidationFailed.
	 */
	public function validateAgainstDomain($domain) {
		$nameFilter = $this->getName();
		$nameFilter = preg_replace('#\.?' . preg_quote($domain->getDomain(), '#') . '$#', '', $nameFilter);

		if ($this->getType() == 'CNAME') {
			if ($nameFilter == '') {
				throw new ValidationFailed('Can\'t have CNAME at domain root: ' . $this->getName());
			}

			// Look for any other records with the same name as us, and fail
			// if they exist.
			foreach ($domain->getRecords($nameFilter) as $r) {
				if ($r->isDisabled() || $this->isDisabled()) { continue; }

				if ($r->getID() != $this->getID()) {
					throw new ValidationFailed('Can\'t have CNAME and other records: ' . $this->getName());
				}
			}
		} else {
			foreach ($domain->getRecords($nameFilter, 'CNAME') as $r) {
				if ($r->isDisabled() || $this->isDisabled() || $r->getID() == $this->getID()) { continue; }

				throw new ValidationFailed('There already exists a CNAME for this record: ' . $nameFilter);
			}
		}

		// TODO: Until this can check for pending records, it's not a useful check.
		if (false && $this->getType() == 'RRCLONE') {
			// Check that the content we want exists.
			$contentFilter = explode(' ', $this->getContent());
			$contentFilter = $contentFilter[count($contentFilter) - 1];
			$contentFilter = preg_replace('#\.?' . preg_quote($domain->getDomain(), '#') . '$#', '', $contentFilter);

			$exists = false;
			// Check known records.
			// TODO: This doesn't check pending records when adding new
			//       records to a domain
			foreach ($domain->getRecords($contentFilter) as $r) {
				if ($r->isDisabled() || $this->isDisabled() || $r->getID() == $this->getID()) { continue; }

				// TODO: Allow RRCLONE to reference other RRCLONE records eventually.
				if ($r->getType() == 'RRCLONE') { continue; }

				// TODO: This doesn't care if the imported types will
				//       actually import anything.
				$exists = true;
				break;
			}

			if (!$exists) {
				throw new ValidationFailed('Valid content record for RRCLONE does not exist: ' . $contentFilter);
			}
		}

		return TRUE;
	}

	/**
	 * Validate a complete set of records for a domain against each other,
	 * without touching the database.
	 *
	 * This is the equivalent of validateAgainstDomain() for when the given
	 * records will be the only records in the domain (eg after an import).
	 *
	 * @param $domain Domain the records belong to.
	 * @param $records Array of Record objects.
	 * @return TRUE if valid, otherwise throws ValidationFailed.
	 */
	public static function validateRecordSet($domain, $records) {
		$domainName = strtolower($domain->getDomain());

		$byName = [];
		foreach ($records as $r) {
			if ($r->isDisabled()) { continue; }
			$byName[strtolower($r->getName())][] = $r;
		}

		foreach ($byName as $name => $nameRecords) {
			foreach ($nameRecords as $r) {
				if ($r->getType() != 'CNAME') { continue; }

				if ($name == $domainName) {
					throw new ValidationFailed('Can\'t have CNAME at domain root: ' . $r->getName());
				} else if (count($nameRecords) > 1) {
					throw new ValidationFailed('Can\'t have CNAME and other records: ' . $r->getName());
				}
			}
		}

		return TRUE;
	}

	/**
	 * Insert new records into the database.
	 *
	 * Unlike save() this does not validate the records, so the caller must
	 * have already done so. It reuses a single prepared statement, which is
	 * much faster than save() when inserting lots of records.
	 *
	 * @param $db Database to insert into.
	 * @param $records Array of new Record objects.
	 * @return TRUE if all records were inserted, otherwise throws ValidationFailed.
	 */
	public static function insertAll($db, $records) {
		$fields = array_diff(array_keys(static::$_fields), [static::$_key]);
		$query = sprintf('INSERT INTO `%s` (%s) VALUES (%s)', static::$_table,
		                 implode(', ', array_map(fn($f) => '`' . $f . '`', $fields)),
		                 implode(', ', array_map(fn($f) => ':' . $f, $fields)));
		$statement = $db->getPDO()->prepare($query);

		foreach ($records as $r) {
			$r->preSave();

			$params = [];
			foreach ($fields as $key) {
				$params[':' . $key] = $r->getData($key);
				if (is_bool($params[':' . $key])) { $params[':' . $key] = $params[':' . $key] ? 'true' : 'false'; }
			}

			try {
				$result = $statement->execute($params);
			} catch (PDOException $ex) {
				$result = FALSE;
			}

			if (!$result) {
				throw new ValidationFailed('Error saving record: ' . $r->getName() . ' ' . $r->getType() . ' (' . ($statement->errorInfo()[2] ?? 'Unknown error') . ')');
			}

			$r->setData(static::$_key, $db->getPDO()->lastInsertId());
			$r->setChanged(false);
		}

		return TRUE;
	}

	private function hex2str($hex) {
		$str = '';
		for ($i=0; $i<strlen($hex); $i += 2) {
			$str .= chr(hexdec(substr($hex,$i,2)));
		}
		return $str;
	}

	public function __toString() {
		$content = $this->getContent();
		if ($this->getType() == "TXT") {
			$content = '"' . $this->getContent() . '"';
		} else if (in_array($this->getType(), ['CNAME', 'NS', 'MX', 'PTR', 'RRCLONE'])) {
			$content = $this->getContent() . '.';
		} else if ($this->getType() == 'SRV') {
			if (preg_match('#^[0-9]+ [0-9]+ ([^\s]+)$#', $content, $m)) {
				if ($m[1] != ".") {
					$content = $this->getContent() . '.';
				}
			}
		} else if ($this->getType() == 'SVCB' || $this->getType() == 'HTTPS') {
			$content = explode(' ', $content, 2);
			if ($content[0] != ".") {
				$content[0] = $content[0] . '.';
			}
			$content = implode(' ', $content);
		}

		// TODO: This will lose comments.
		return sprintf('%-30s %7s    IN %7s   %-6s %s', $this->getNameRaw() . '.', $this->getTTL(), $this->getType(), $this->getPriority(), $content);
	}

	/**
	 * Parse a record from a bind zone file line.
	 *
	 * @param $str Zone file line to parse.
	 * @param $domain (Optional) Domain that relative names are relative to.
	 * @return $this
	 */
	public function parseString($str, $domain = '') {
		$bind = new Bind($domain, '');
		$bind->setZoneFileContents($str);
		$bind->parseZoneFile();

		foreach ($bind->getDomainInfo() as $type => $entries) {
			if ($type == ' META ') { continue; }

			foreach ($entries as $name => $records) {
				foreach ($records as $info) {
					return $this->setFromBindInfo($domain, $name, $type, $info);
				}
			}
		}

		throw new Exception('Unable to parse record: ' . $str);
	}

	/**
	 * Populate this record from a record as returned by the Bind zone file
	 * parser. This converts from zone file form (names relative to the domain,
	 * absolute names with a trailing '.') to how we store records (fully
	 * qualified, without the trailing '.').
	 *
	 * @param $domain Domain the record was parsed relative to.
	 * @param $name Record name from the parser.
	 * @param $type Record type.
	 * @param $info Record info from the parser.
	 * @return $this
	 */
	public function setFromBindInfo($domain, $name, $type, $info) {
		$this->setName(Record::qualifyName($name, $domain));
		$this->setType($type);
		$this->setTTL($info['TTL']);

		if ($type == 'SOA') {
			$content = implode(' ', [$info['Nameserver'], $info['Email'], $info['Serial'], $info['Refresh'], $info['Retry'], $info['Expire'], $info['MinTTL']]);
		} else {
			$content = $info['Address'];

			if (in_array($type, ['CNAME', 'NS', 'MX', 'PTR'])) {
				$content = Record::qualifyName($content, $domain);
			} else if ($type == 'SRV' && preg_match('#^([0-9]+ [0-9]+) ([^\s]+)$#', $content, $m)) {
				if ($m[2] != '.') {
					$content = $m[1] . ' ' . Record::qualifyName($m[2], $domain);
				}
			} else if ($type == 'SVCB' || $type == 'HTTPS') {
				$bits = explode(' ', $content, 2);
				if ($bits[0] != '.') {
					$bits[0] = Record::qualifyName($bits[0], $domain);
				}
				$content = implode(' ', $bits);
			}
		}
		$this->setContent($content);

		if (isset($info['Priority'])) {
			$this->setPriority($info['Priority']);
		}

		if (!empty($info['Comment'])) {
			$this->setComment(implode("\n", $info['Comment']));
		}

		return $this;
	}

	/**
	 * Convert a name from zone file form into a fully qualified name without
	 * the trailing '.'.
	 *
	 * @param $name Name to qualify ('' for the domain itself).
	 * @param $domain Domain that relative names are relative to.
	 * @return Fully qualified name.
	 */
	private static function qualifyName($name, $domain) {
		$name = Bind::qualifyName(($name === '') ? '@' : $name, ($domain === '') ? '' : $domain . '.');
		return substr($name, 0, -1);
	}
}
