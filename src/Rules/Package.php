<?php
/**
 * Signature packages.
 *
 * @package TowerHound
 */

namespace TowerHound\Rules;

use TowerHound\Connect\KeyPair;
use TowerHound\Firewall\Rules;

defined( 'ABSPATH' ) || exit;

// phpcs:disable WordPress.PHP.DiscouragedPHPFunctions.obfuscation_base64_decode -- signatures are stored in base64, see rules().

/**
 * Checks where a package comes from and reads the signatures in it.
 *
 * A package is gzip-compressed JSON, signed by a key of TowerHound whose public half is built into the plugin. It holds
 * data only: checksums, byte strings and regular expressions. Nothing in it is ever run as code.
 */
final class Package {

	/** Start of the signed text. It keeps apart what else the same key may sign. */
	const PREFIX = "towerhound-site-rules-v1\n";

	/** Largest package in bytes, compressed and as JSON. */
	const MAX_PACKED = 4194304;
	const MAX_JSON   = 8388608;

	const CHANNELS = array( 'live', 'delayed' );

	/** Bytes of a checksum that a package holds. */
	const PREFIX_BYTES = 8;

	/** Conditions that a firewall rule can have. */
	const MAX_CONDITIONS = 5;

	/** Categories in the firewall log that do not stand for a rule. */
	const RESERVED = array( 'address', 'list', 'country', 'login', Rules::LIMIT );

	/** A shorter byte string says too little about a file. */
	const MIN_BYTES = 8;

	/**
	 * Checks a package and unpacks it. Nothing is unpacked before the signature is known to be right.
	 *
	 * @param mixed    $envelope {key_id, sig, package} as it came from TowerHound or from the disk.
	 * @param string[] $keys     Public keys that may sign packages, see Trust::RULE_KEYS.
	 * @param int      $lowest   Lowest version that may be used.
	 * @return array {package, error code}. The package is empty unless the code is.
	 */
	public static function open( $envelope, array $keys, $lowest ) {
		foreach ( array( 'key_id', 'sig', 'package' ) as $field ) {
			if ( ! is_array( $envelope ) || ! isset( $envelope[ $field ] ) || ! is_string( $envelope[ $field ] ) || preg_match( '/\s/', $envelope[ $field ] ) ) {
				return array( array(), 'incomplete' );
			}
		}
		if ( ! isset( $keys[ $envelope['key_id'] ] ) ) {
			return array( array(), 'unknown_key' );
		}
		if ( strlen( $envelope['package'] ) > 4 * ceil( self::MAX_PACKED / 3 ) ) {
			return array( array(), 'too_large' );
		}
		$packed = base64_decode( $envelope['package'], true );
		if ( ! is_string( $packed ) || ! KeyPair::verify( $envelope['sig'], self::PREFIX . $packed, $keys[ $envelope['key_id'] ] ) ) {
			return array( array(), 'bad_signature' );
		}
		$json = @gzdecode( $packed, self::MAX_JSON ); // phpcs:ignore WordPress.PHP.NoSilencedErrors -- warns about damaged data.
		// PHP stops unpacking somewhat above the limit, not at it.
		$data = is_string( $json ) && strlen( $json ) <= self::MAX_JSON ? json_decode( $json, true, 8 ) : null;
		if ( ! is_array( $data ) || ! isset( $data['v'], $data['version'], $data['channel'] ) || 1 !== $data['v']
			|| ! is_int( $data['version'] ) || ! in_array( $data['channel'], self::CHANNELS, true )
		) {
			return array( array(), 'unreadable' );
		}
		if ( $data['version'] < $lowest ) {
			return array( array(), 'old_version' );
		}
		return array( $data, '' );
	}

	/**
	 * Reads the signatures of a package or of the set that comes with the plugin. What this version of the plugin cannot
	 * use is left out.
	 *
	 * Patterns, anchors and byte strings are in base64, because the malware scanner of a hosting company would otherwise
	 * take the file that lists them for malware.
	 *
	 * @param array $data {version, patterns, bytes, hashes}.
	 * @return array See SignatureEngine::__construct().
	 */
	public static function rules( array $data ) {
		$rules = array(
			'version'    => isset( $data['version'] ) ? (string) $data['version'] : '0',
			'signatures' => array(),
			'bytes'      => array(),
			'hashes'     => array(),
		);
		foreach ( self::items( $data, 'patterns' ) as $rule ) {
			$rule = self::pattern( $rule );
			if ( $rule ) {
				$rules['signatures'][] = $rule;
			}
		}
		foreach ( self::items( $data, 'bytes' ) as $family => $list ) {
			foreach ( self::is_family( $family ) && is_array( $list ) ? $list : array() as $value ) {
				$raw = self::decode( $value );
				if ( strlen( $raw ) >= self::MIN_BYTES ) {
					$rules['bytes'][ $family . '.' . bin2hex( substr( hash( 'sha256', $raw, true ), 0, self::PREFIX_BYTES ) ) ] = $raw;
				}
			}
		}
		foreach ( self::items( $data, 'hashes' ) as $family => $value ) {
			$raw = self::decode( $value );
			if ( self::is_family( $family ) && '' !== $raw && 0 === strlen( $raw ) % self::PREFIX_BYTES ) {
				$rules['hashes'][ $family ] = $raw;
			}
		}
		return $rules;
	}

	/**
	 * Reads the rules of the firewall. They replace the ones that come with the plugin: a rule that is missing was turned
	 * off. A rule with a value that this version does not know is left out, because guessing could block visitors.
	 *
	 * @param array $data Package.
	 * @return array|null {rules: see Rules::built_in(), with a title; left_out: ID => title}. Null when the package has none.
	 */
	public static function firewall( array $data ) {
		if ( ! isset( $data['firewall'] ) || ! is_array( $data['firewall'] ) ) {
			return null;
		}
		$rules    = array();
		$left_out = array();
		foreach ( $data['firewall'] as $rule ) {
			$id = is_array( $rule ) && isset( $rule['id'] ) ? $rule['id'] : null;
			if ( ! self::is_id( $id ) || isset( $rules[ $id ] ) || isset( $left_out[ $id ] ) ) {
				continue;
			}
			$title      = isset( $rule['title'] ) && is_string( $rule['title'] ) ? $rule['title'] : $id;
			$conditions = array_map( array( __CLASS__, 'condition' ), self::items( $rule, 'conditions' ) );
			if ( ! isset( $rule['category'], $rule['action'] ) || ! is_string( $rule['category'] ) || ! preg_match( '/^[a-z][a-z0-9_-]{0,19}$/D', $rule['category'] )
				|| in_array( $rule['category'], self::RESERVED, true ) || ! in_array( $rule['action'], array( Rules::BLOCK, Rules::RECORD ), true )
				|| ! $conditions || count( $conditions ) > self::MAX_CONDITIONS || in_array( null, $conditions, true )
			) {
				$left_out[ $id ] = $title;
				continue;
			}
			$rules[ $id ] = array(
				'id'         => $id,
				'title'      => $title,
				'category'   => $rule['category'],
				'action'     => $rule['action'],
				'conditions' => array_values( $conditions ),
			);
		}
		return array(
			'rules'    => array_values( $rules ),
			'left_out' => $left_out,
		);
	}

	/**
	 * Reads one condition of a firewall rule.
	 *
	 * @param mixed $condition {targets, name, pattern}.
	 * @return array|null Null when it cannot be used.
	 */
	private static function condition( $condition ) {
		if ( ! is_array( $condition ) || empty( $condition['targets'] ) || ! is_array( $condition['targets'] ) || ! isset( $condition['pattern'] ) ) {
			return null;
		}
		$name    = isset( $condition['name'] ) ? $condition['name'] : null;
		$known   = null === $name ? array( 'path', 'agent', 'query', 'body' ) : array( 'query', 'body' );
		$pattern = self::decode( $condition['pattern'] );
		foreach ( $condition['targets'] as $target ) {
			if ( ! in_array( $target, $known, true ) ) {
				return null;
			}
		}
		// In UTF-8 mode one broken byte in a request would switch the rule off.
		if ( ( null !== $name && ( ! is_string( $name ) || '' === $name ) ) || ! preg_match( '~^/.+/[imsxADSUXJ]*$~Ds', $pattern ) || preg_match( '/\(\*(?:UTF|UCP)/', $pattern ) ) {
			return null;
		}
		return array(
			'targets' => array_values( array_unique( $condition['targets'] ) ),
			'name'    => $name,
			'pattern' => $pattern,
		);
	}

	/**
	 * Whether a value can be the ID of a rule.
	 *
	 * @param mixed $id Value.
	 * @return bool
	 */
	private static function is_id( $id ) {
		return is_string( $id ) && 1 === preg_match( '/^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/D', $id );
	}

	/**
	 * A list or an object of the package.
	 *
	 * @param array  $data Package.
	 * @param string $name Field.
	 * @return array Empty when there is none.
	 */
	private static function items( array $data, $name ) {
		return isset( $data[ $name ] ) && is_array( $data[ $name ] ) ? $data[ $name ] : array();
	}

	/**
	 * Reads one pattern.
	 *
	 * @param mixed $rule {id, title, severity, targets, scope, anchors, pattern}.
	 * @return array|null Null when it cannot be used.
	 */
	private static function pattern( $rule ) {
		if ( ! is_array( $rule ) || ! isset( $rule['id'], $rule['targets'], $rule['anchors'], $rule['pattern'] )
			|| ! self::is_id( $rule['id'] ) || ! is_array( $rule['targets'] ) || ! is_array( $rule['anchors'] )
		) {
			return null;
		}
		$rule['title']   = isset( $rule['title'] ) && is_string( $rule['title'] ) ? $rule['title'] : $rule['id'];
		$rule['targets'] = array_values( array_filter( $rule['targets'], 'is_string' ) );
		$rule['anchors'] = array_values( array_filter( array_map( array( __CLASS__, 'decode' ), $rule['anchors'] ), 'strlen' ) );
		$rule['pattern'] = self::decode( $rule['pattern'] );
		// One delimiter, and only the modifiers that change how text is compared.
		return preg_match( '~^/.+/[imsxuADSUXJ]*$~Ds', $rule['pattern'] ) ? $rule : null;
	}

	/**
	 * Whether a name can start the ID of a finding: with a dot and 16 digits it has to fit into 64 characters.
	 *
	 * @param mixed $name Name.
	 * @return bool
	 */
	private static function is_family( $name ) {
		return is_string( $name ) && 1 === preg_match( '/^[A-Za-z0-9][A-Za-z0-9._-]{0,46}$/D', $name );
	}

	/**
	 * Decodes a value.
	 *
	 * @param mixed $value Base64.
	 * @return string Empty when it is something else.
	 */
	private static function decode( $value ) {
		return is_string( $value ) ? (string) base64_decode( $value, true ) : '';
	}
}
