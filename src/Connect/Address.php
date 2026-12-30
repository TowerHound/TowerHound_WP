<?php
/**
 * Address of the site.
 *
 * @package TowerHound
 */

namespace TowerHound\Connect;

use TowerHound\Support\Network;

defined( 'ABSPATH' ) || exit;

/**
 * Copying a site copies its key pair, so the address is what tells the original from the copy.
 */
final class Address {

	const MAX_LENGTH = 500;

	/**
	 * Address the site has now, in the form that TowerHound accepts. A network goes by the address of its main site.
	 *
	 * Read from the option and not from home_url(), which plugins for several languages change from page to page.
	 *
	 * @return string Empty when the site has no usable address.
	 */
	public static function current() {
		return Network::on_main_site(
			function () {
				return self::clean( (string) get_option( 'home', '' ) );
			}
		);
	}

	/**
	 * Writes an address in plain ASCII, without user, query and fragment.
	 *
	 * @param string $url Address.
	 * @return string Empty when it is not an http or https address.
	 */
	public static function clean( $url ) {
		$parts = wp_parse_url( trim( $url ) );
		if ( ! is_array( $parts ) || empty( $parts['host'] ) || empty( $parts['scheme'] ) ) {
			return '';
		}
		$scheme = strtolower( $parts['scheme'] );
		$host   = self::ascii_host( $parts['host'] );
		if ( ! in_array( $scheme, array( 'http', 'https' ), true ) || ! preg_match( '/^[a-z0-9_](?:[a-z0-9_.-]*[a-z0-9_])?$/D', $host ) ) {
			return '';
		}
		$port = isset( $parts['port'] ) && self::default_port( $scheme ) !== $parts['port'] ? ':' . $parts['port'] : '';
		$path = preg_replace_callback(
			'/[^A-Za-z0-9._~%\/-]/',
			function ( $found ) {
				return rawurlencode( $found[0] );
			},
			rtrim( isset( $parts['path'] ) ? $parts['path'] : '', '/' )
		);
		$url  = $scheme . '://' . $host . $port . $path;
		return strlen( $url ) <= self::MAX_LENGTH ? $url : '';
	}

	/**
	 * Whether two addresses mean the same site. http or https and a leading "www." make no difference; another host,
	 * port or path does.
	 *
	 * @param string $a Address.
	 * @param string $b Address.
	 * @return bool False when one of them is not an address.
	 */
	public static function same( $a, $b ) {
		$a = self::clean( $a );
		$b = self::clean( $b );
		return '' !== $a && '' !== $b && self::identity( $a ) === self::identity( $b );
	}

	/**
	 * What makes up the identity of a site.
	 *
	 * @param string $url Address as returned by clean().
	 * @return string
	 */
	private static function identity( $url ) {
		return preg_replace( '~^https?://(?:www\.)?~', '', $url );
	}

	/**
	 * Host in lower case, with international names in their ASCII form (xn--…).
	 *
	 * @param string $host Host.
	 * @return string Unchanged when it cannot be converted.
	 */
	private static function ascii_host( $host ) {
		if ( ! preg_match( '/[^\x00-\x7F]/', $host ) ) {
			return strtolower( $host );
		}
		$host = function_exists( 'mb_strtolower' ) ? mb_strtolower( $host, 'UTF-8' ) : $host;
		foreach ( array( '\WpOrg\Requests\IdnaEncoder', '\Requests_IDNAEncoder' ) as $encoder ) { // WordPress 6.2 and earlier versions.
			if ( class_exists( $encoder ) ) {
				try {
					return strtolower( call_user_func( array( $encoder, 'encode' ), $host ) );
				} catch ( \Exception $e ) {
					return $host;
				}
			}
		}
		return $host;
	}

	/**
	 * Port that does not have to be written.
	 *
	 * @param string $scheme http or https.
	 * @return int
	 */
	private static function default_port( $scheme ) {
		return 'https' === $scheme ? 443 : 80;
	}
}
