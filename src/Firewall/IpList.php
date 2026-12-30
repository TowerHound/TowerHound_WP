<?php
/**
 * Addresses that are known to attack websites.
 *
 * @package TowerHound
 */

namespace TowerHound\Firewall;

use TowerHound\Support\Ip;
use TowerHound\Support\Settings;

if ( ! defined( 'TOWERHOUND_EARLY' ) ) {
	defined( 'ABSPATH' ) || exit;
}

// phpcs:disable WordPress.WP.AlternativeFunctions -- WP_Filesystem cannot read a part of a file; has() also runs without WordPress.
// phpcs:disable WordPress.PHP.NoSilencedErrors -- the result is checked.

/**
 * Stores the list that TowerHound signed and looks addresses up in it. An entry is a range: first and last address, 8 bytes for
 * IPv4 and 32 for IPv6.
 */
final class IpList extends SignedList {

	const OPTION = 'towerhound_ip_list_dir';
	const DIR    = 'addresses';
	const FILE   = 'addresses.bin';

	const PREFIX = "towerhound-site-ips-v1\n";

	const MAX_PACKED = 3145728;
	const MAX_BYTES  = 4194304;

	const HIGHEST = 'ip_list_highest';
	const DIGEST  = 'ip_list_digest';
	const COUNTER = 'ip_listed_';

	/**
	 * Whether an address is on the list. Runs on every request, also without WordPress.
	 *
	 * @param string $file Path of the list, see file(). It may be empty or missing.
	 * @param string $ip   IP address.
	 * @return bool
	 */
	public static function has( $file, $ip ) {
		$address = '' === $ip ? false : @inet_pton( Ip::unmap( $ip ) );
		$handle  = false === $address ? false : self::open( $file );
		if ( ! $handle ) {
			return false;
		}
		$head  = self::read_head( $handle );
		$bytes = strlen( $address );
		$range = '';
		if ( $head && self::is_recent( $head ) ) {
			$range = 4 === $bytes
				? self::last_from( $handle, $head['start'], $head['ipv4'], 8, $address )
				: self::last_from( $handle, $head['start'] + 8 * $head['ipv4'], $head['ipv6'], 32, $address );
		}
		fclose( $handle );
		return '' !== $range && strcmp( $address, substr( $range, $bytes ) ) <= 0;
	}

	/**
	 * Path of the list if the owner of the site wants it to be used.
	 *
	 * @return string Empty when not.
	 */
	public static function file_in_use() {
		return Settings::get( 'ip_list_enabled' ) ? self::file() : '';
	}

	/**
	 * Bytes of the entries, see SignedList::size().
	 *
	 * @param array $head First line.
	 * @return int
	 */
	protected static function size( array $head ) {
		return 8 * $head['ipv4'] + 32 * $head['ipv6'];
	}
}
