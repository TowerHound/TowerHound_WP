<?php
/**
 * Released versions of the plugin.
 *
 * @package TowerHound
 */

namespace TowerHound\Update;

use TowerHound\Connect\KeyPair;

defined( 'ABSPATH' ) || exit;

// phpcs:disable WordPress.PHP.DiscouragedPHPFunctions.obfuscation_base64_decode -- the signed text is sent as base64.

/**
 * Checks who released a version and which package belongs to it.
 *
 * The server that offers a version is not trusted, and neither is the connection: what counts is the signature. The key
 * for it is kept offline, so whoever takes over the server still cannot make sites install anything.
 *
 * The addresses and keys are fixed for the same reason as the ones in Connect\Trust.
 */
final class Release {

	/** Says which version is the current one. */
	const FEED = 'https://get.towerhound.com/wordpress/stable.json';

	/** Packages are below this address, see url(). */
	const FILES = 'https://get.towerhound.com/wordpress/';

	/** Ed25519 public keys that sign releases: key ID => base64. The current key and the next one. */
	const KEYS = array(
		'rel-2026-a' => '9HwbaqNcGdNzUrAl3hZceuYTV1m00UGcvWuX7HvG4VY=',
		'rel-2026-b' => 'Bu6fHno9AxEFhUKxDww3Xz5zSLscf0cwGUGCAYApGVI=',
	);

	/** Start of the signed text. It keeps apart what else the same key signs. */
	const PREFIX = "towerhound-wordpress-release-v1\n";

	const PRODUCT = 'towerhound-wordpress';

	/** Bytes of the largest answer. */
	const MAX_ANSWER = 65536;

	const VERSION = '/^\d{1,4}\.\d{1,4}\.\d{1,4}$/D';

	/**
	 * Checks a release and reads it.
	 *
	 * @param mixed    $envelope {key_id, manifest, manifest_sig} as it came from the server or from the database.
	 * @param string[] $keys     Public keys that may sign releases.
	 * @return array|null {version, url, size, sha256, requires, requires_php, tested, released_at, changes}. Null when it is
	 *                    not a release of this plugin that TowerHound signed.
	 */
	public static function open( $envelope, array $keys = self::KEYS ) {
		foreach ( array( 'key_id', 'manifest', 'manifest_sig' ) as $field ) {
			if ( ! is_array( $envelope ) || ! isset( $envelope[ $field ] ) || ! is_string( $envelope[ $field ] ) ) {
				return null;
			}
		}
		$json = base64_decode( $envelope['manifest'], true );
		if ( ! isset( $keys[ $envelope['key_id'] ] ) || ! is_string( $json )
			|| ! KeyPair::verify( $envelope['manifest_sig'], self::PREFIX . $json, $keys[ $envelope['key_id'] ] )
		) {
			return null;
		}
		$data = json_decode( $json, true, 4 );
		if ( ! is_array( $data ) || ! isset( $data['v'], $data['product'], $data['size'], $data['released_at'] )
			|| 1 !== $data['v'] || self::PRODUCT !== $data['product'] || ! is_int( $data['size'] ) || $data['size'] < 1 || ! is_int( $data['released_at'] )
			|| ! self::matches( $data, 'version', self::VERSION ) || ! self::matches( $data, 'sha256', '/^[0-9a-f]{64}$/D' )
		) {
			return null;
		}
		foreach ( array( 'requires', 'requires_php', 'tested' ) as $field ) {
			if ( ! self::matches( $data, $field, '/^\d{1,3}(?:\.\d{1,3}){1,2}$/D' ) ) {
				return null;
			}
		}
		return array(
			'version'      => $data['version'],
			'url'          => self::url( $data['version'] ),
			'size'         => $data['size'],
			'sha256'       => $data['sha256'],
			'requires'     => $data['requires'],
			'requires_php' => $data['requires_php'],
			'tested'       => $data['tested'],
			'released_at'  => $data['released_at'],
			'changes'      => isset( $data['changes'] ) && is_array( $data['changes'] ) ? array_values( array_filter( $data['changes'], 'is_string' ) ) : array(),
		);
	}

	/**
	 * Address of the package of a version.
	 *
	 * @param string $version Version.
	 * @return string
	 */
	public static function url( $version ) {
		return self::FILES . $version . '/towerhound-' . $version . '.zip';
	}

	/**
	 * Whether a file is the package of a release.
	 *
	 * @param array  $release See open().
	 * @param string $file    Absolute path.
	 * @return bool
	 */
	public static function is_package( array $release, $file ) {
		return is_file( $file ) && filesize( $file ) === $release['size'] && hash_equals( $release['sha256'], (string) hash_file( 'sha256', $file ) );
	}

	/**
	 * Whether a field is a text of a certain form.
	 *
	 * @param array  $data    Fields.
	 * @param string $field   Name.
	 * @param string $pattern Regular expression.
	 * @return bool
	 */
	private static function matches( array $data, $field, $pattern ) {
		return isset( $data[ $field ] ) && is_string( $data[ $field ] ) && 1 === preg_match( $pattern, $data[ $field ] );
	}
}
