<?php
/**
 * Client IP helpers.
 *
 * @package TowerHound
 */

namespace TowerHound\Support;

defined( 'ABSPATH' ) || exit;

/**
 * Resolves the client IP and matches IPs against ranges.
 */
final class Ip {

	/**
	 * Returns the client IP from the configured source.
	 *
	 * REMOTE_ADDR is the default. A proxy header is used only when the admin selected it, because a header that
	 * is not set by a trusted proxy can be forged by any client (which would let attackers dodge lockouts or lock
	 * out other people).
	 *
	 * @param string $source One of Settings::IP_SOURCES keys.
	 * @param array  $server Server variables (defaults to $_SERVER).
	 * @return string Empty string when no valid IP is available.
	 */
	public static function client( $source = 'remote_addr', ?array $server = null ) {
		$server  = null === $server ? $_SERVER : $server; // phpcs:ignore WordPress.Security.ValidatedSanitizedInput -- validated below with filter_var.
		$sources = Settings::IP_SOURCES;
		$key     = isset( $sources[ $source ] ) ? $sources[ $source ] : 'REMOTE_ADDR';

		$candidates = array();
		if ( isset( $server[ $key ] ) && is_string( $server[ $key ] ) ) {
			// X-Forwarded-For is "client, proxy1, proxy2": the left-most entry is the original client.
			$parts        = explode( ',', $server[ $key ] );
			$candidates[] = trim( $parts[0] );
		}
		if ( 'REMOTE_ADDR' !== $key && isset( $server['REMOTE_ADDR'] ) && is_string( $server['REMOTE_ADDR'] ) ) {
			$candidates[] = trim( $server['REMOTE_ADDR'] );
		}

		foreach ( $candidates as $candidate ) {
			if ( false !== filter_var( $candidate, FILTER_VALIDATE_IP ) ) {
				return $candidate;
			}
		}
		return '';
	}

	/**
	 * Whether the value is a valid IP address or CIDR range.
	 *
	 * @param string $range IP or CIDR.
	 * @return bool
	 */
	public static function is_valid_range( $range ) {
		$parts = explode( '/', $range, 2 );
		if ( false === filter_var( $parts[0], FILTER_VALIDATE_IP ) ) {
			return false;
		}
		if ( ! isset( $parts[1] ) ) {
			return true;
		}
		$max = false !== strpos( $parts[0], ':' ) ? 128 : 32;
		return ctype_digit( $parts[1] ) && (int) $parts[1] <= $max;
	}

	/**
	 * Whether the IP is inside any of the given IPs or CIDR ranges.
	 *
	 * @param string   $ip     IP address.
	 * @param string[] $ranges IPs or CIDR ranges.
	 * @return bool
	 */
	public static function in_ranges( $ip, array $ranges ) {
		$packed = @inet_pton( $ip ); // phpcs:ignore WordPress.PHP.NoSilencedErrors -- invalid input returns false.
		if ( false === $packed ) {
			return false;
		}
		foreach ( $ranges as $range ) {
			$parts = explode( '/', $range, 2 );
			$net   = @inet_pton( $parts[0] ); // phpcs:ignore WordPress.PHP.NoSilencedErrors -- invalid input returns false.
			if ( false === $net || strlen( $net ) !== strlen( $packed ) ) {
				continue;
			}
			$bits = isset( $parts[1] ) ? (int) $parts[1] : strlen( $net ) * 8;
			if ( self::prefix_equal( $packed, $net, $bits ) ) {
				return true;
			}
		}
		return false;
	}

	/**
	 * Compares the first $bits bits of two packed addresses.
	 *
	 * @param string $a    Packed address.
	 * @param string $b    Packed address.
	 * @param int    $bits Prefix length.
	 * @return bool
	 */
	private static function prefix_equal( $a, $b, $bits ) {
		$bytes = intdiv( $bits, 8 );
		if ( substr( $a, 0, $bytes ) !== substr( $b, 0, $bytes ) ) {
			return false;
		}
		$rest = $bits % 8;
		if ( 0 === $rest ) {
			return true;
		}
		$mask = ( 0xFF << ( 8 - $rest ) ) & 0xFF;
		return ( ord( $a[ $bytes ] ) & $mask ) === ( ord( $b[ $bytes ] ) & $mask );
	}
}
