<?php
/**
 * Countries of addresses.
 *
 * @package TowerHound
 */

namespace TowerHound\Firewall;

use TowerHound\Support\Ip;
use TowerHound\Support\Settings;

if ( ! defined( 'TOWERHOUND_EARLY' ) ) {
	defined( 'ABSPATH' ) || exit;
}

// phpcs:disable WordPress.WP.AlternativeFunctions -- WP_Filesystem cannot read a part of a file; code_of() also runs without WordPress.
// phpcs:disable WordPress.PHP.NoSilencedErrors -- the result is checked.

/**
 * Stores the country data that TowerHound signed and looks addresses up in it.
 *
 * An entry says where a country starts: 4 bytes of an IPv4 address or the first 8 of an IPv6 address, and a byte with the number
 * of the country. It holds up to the next entry. 0 is no country. The addresses of the large search engines, those of Cloudflare
 * and those that nobody uses have none, so nobody can block them by country.
 */
final class CountryList extends SignedList {

	const OPTION = 'towerhound_countries_dir';
	const DIR    = 'countries';
	const FILE   = 'countries.bin';

	const PREFIX = "towerhound-site-countries-v1\n";

	const MAX_PACKED = 6291456;
	const MAX_BYTES  = 16777216;

	const HIGHEST = 'countries_highest';
	const DIGEST  = 'countries_digest';
	const COUNTER = 'country_blocked_';

	/**
	 * Country of an address. Runs on every request, also without WordPress.
	 *
	 * @param string $file Path of the data, see file(). It may be empty or missing.
	 * @param string $ip   IP address.
	 * @return string Code of two letters. Empty when the country is not known or the data is missing, damaged or too old.
	 */
	public static function code_of( $file, $ip ) {
		$address = '' === $ip ? false : @inet_pton( Ip::unmap( $ip ) );
		$handle  = false === $address ? false : self::open( $file );
		if ( ! $handle ) {
			return '';
		}
		$head  = self::read_head( $handle );
		$entry = '';
		if ( $head && self::is_recent( $head ) ) {
			$entry = 4 === strlen( $address )
				? self::last_from( $handle, $head['start'], $head['ipv4'], 5, $address )
				: self::last_from( $handle, $head['start'] + 5 * $head['ipv4'], $head['ipv6'], 9, substr( $address, 0, 8 ) );
		}
		fclose( $handle );
		$number = '' === $entry ? 0 : ord( substr( $entry, -1 ) );
		return $number > 0 && isset( $head['countries'][ $number - 1 ] ) ? $head['countries'][ $number - 1 ] : '';
	}

	/**
	 * Path of the data if whole pages are blocked by country.
	 *
	 * @return string Empty when not.
	 */
	public static function file_in_use() {
		return 'site' === Settings::blocked_countries()['scope'] ? self::file() : '';
	}

	/**
	 * Bytes of the entries, see SignedList::size().
	 *
	 * @param array $head First line.
	 * @return int -1 when the names of the countries or of the data are wrong.
	 */
	protected static function size( array $head ) {
		if ( ! isset( $head['data'], $head['countries'] ) || ! is_string( $head['data'] ) || ! is_array( $head['countries'] ) || array_values( $head['countries'] ) !== $head['countries'] || ! $head['sources'] ) {
			return -1;
		}
		foreach ( $head['countries'] as $code ) {
			if ( ! is_string( $code ) || ! preg_match( '/^[A-Z]{2}$/D', $code ) ) {
				return -1;
			}
		}
		return 5 * $head['ipv4'] + 9 * $head['ipv6'];
	}
}
