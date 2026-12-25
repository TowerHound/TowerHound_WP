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
	 * Published Cloudflare edge ranges (https://www.cloudflare.com/ips/). A request whose REMOTE_ADDR is in one
	 * of them came through Cloudflare, so its CF-Connecting-IP header was set by Cloudflare and can be trusted.
	 */
	const CLOUDFLARE_RANGES = array(
		'173.245.48.0/20',
		'103.21.244.0/22',
		'103.22.200.0/22',
		'103.31.4.0/22',
		'141.101.64.0/18',
		'108.162.192.0/18',
		'190.93.240.0/20',
		'188.114.96.0/20',
		'197.234.240.0/22',
		'198.41.128.0/17',
		'162.158.0.0/15',
		'104.16.0.0/13',
		'104.24.0.0/14',
		'172.64.0.0/13',
		'131.0.72.0/22',
		'2400:cb00::/32',
		'2606:4700::/32',
		'2803:f800::/32',
		'2405:b500::/32',
		'2405:8100::/32',
		'2a06:98c0::/29',
		'2c0f:f248::/32',
	);

	/**
	 * Addresses that do not belong to a single place on the internet: private networks, the own machine, documentation,
	 * multicast and translation. Behind a proxy they stand for every visitor.
	 */
	const NOT_PUBLIC = array(
		'0.0.0.0/8',
		'10.0.0.0/8',
		'100.64.0.0/10',
		'127.0.0.0/8',
		'169.254.0.0/16',
		'172.16.0.0/12',
		'192.0.0.0/24',
		'192.0.2.0/24',
		'192.88.99.0/24',
		'192.168.0.0/16',
		'198.18.0.0/15',
		'198.51.100.0/24',
		'203.0.113.0/24',
		'224.0.0.0/4',
		'240.0.0.0/4',
		'2001::/23',
		'2001:db8::/32',
		'2002::/16',
		'3fff::/20',
	);

	/** The only IPv6 addresses in public use. */
	const PUBLIC_IPV6 = '2000::/3';

	/** Option with the latest addresses of the server, not autoloaded, and how many it holds. */
	const OWN_OPTION = 'towerhound_server';
	const OWN_MAX    = 4;

	/**
	 * Returns the client IP from the configured source.
	 *
	 * REMOTE_ADDR is the default. A proxy header is used only when the admin selected it, because a header that
	 * is not set by a trusted proxy can be forged by any client (which would let attackers dodge lockouts or lock
	 * out other people). The one exception is Cloudflare: when REMOTE_ADDR is a Cloudflare edge address, the
	 * CF-Connecting-IP header is used, because only Cloudflare can connect from those addresses. Without this,
	 * every visitor of a site behind Cloudflare would appear as a handful of edge addresses, and one lockout
	 * would block unrelated visitors. This also goes before a selected header: Cloudflare passes on what a visitor
	 * writes into X-Forwarded-For.
	 *
	 * @param string $source One of Settings::IP_SOURCES keys.
	 * @param array  $server Server variables (defaults to $_SERVER).
	 * @return string Empty string when no valid IP is available.
	 */
	public static function client( $source = 'remote_addr', ?array $server = null ) {
		$server  = null === $server ? $_SERVER : $server; // phpcs:ignore WordPress.Security.ValidatedSanitizedInput -- validated below with filter_var.
		$sources = Settings::IP_SOURCES;
		$key     = isset( $sources[ $source ] ) ? $sources[ $source ] : 'REMOTE_ADDR';

		if ( self::is_cloudflare( $server ) ) {
			$key = 'HTTP_CF_CONNECTING_IP';
		}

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
	 * Whether the request came from a Cloudflare edge address and carries a valid CF-Connecting-IP header.
	 *
	 * @param array $server Server variables.
	 * @return bool
	 */
	public static function is_cloudflare( array $server ) {
		return isset( $server['REMOTE_ADDR'], $server['HTTP_CF_CONNECTING_IP'] )
			&& is_string( $server['REMOTE_ADDR'] ) && is_string( $server['HTTP_CF_CONNECTING_IP'] )
			&& false !== filter_var( trim( $server['HTTP_CF_CONNECTING_IP'] ), FILTER_VALIDATE_IP )
			&& self::in_ranges( trim( $server['REMOTE_ADDR'] ), self::CLOUDFLARE_RANGES );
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
	 * Finds out from the current request whether the selected source gives the address of a proxy, or one that
	 * visitors can fake. Meant for requests of an administrator, who has no reason to send a made-up header.
	 *
	 * @param string $source One of Settings::IP_SOURCES keys.
	 * @param array  $server Server variables.
	 * @return string "shared" when it is probably the address of a proxy, "forged" when the site is behind Cloudflare and
	 *                another proxy, and the header is one that Cloudflare passes on from visitors, "missing" when the
	 *                selected header is not sent; empty when all is well.
	 */
	public static function source_problem( $source, array $server ) {
		$sources = Settings::IP_SOURCES;
		$key     = isset( $sources[ $source ] ) ? $sources[ $source ] : 'REMOTE_ADDR';
		$read    = function ( $name, $flags = 0 ) use ( $server ) {
			$parts = isset( $server[ $name ] ) && is_string( $server[ $name ] ) ? explode( ',', $server[ $name ] ) : array( '' );
			return (string) filter_var( trim( $parts[0] ), FILTER_VALIDATE_IP, $flags );
		};
		$found   = self::client( $source, $server );

		if ( self::is_cloudflare( $server ) ) {
			return '';
		}
		if ( 'REMOTE_ADDR' === $key ) {
			foreach ( array( 'HTTP_CF_CONNECTING_IP', 'HTTP_X_FORWARDED_FOR', 'HTTP_X_REAL_IP' ) as $header ) {
				$visitor = $read( $header, FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE );
				if ( '' !== $visitor && $visitor !== $found ) {
					return 'shared';
				}
			}
			return '';
		}
		if ( '' === $read( $key ) ) {
			return 'missing';
		}
		if ( 'HTTP_CF_CONNECTING_IP' !== $key ) {
			$visitor = $read( 'HTTP_CF_CONNECTING_IP' );
			if ( '' !== $visitor && $visitor !== $found && self::in_ranges( $found, self::CLOUDFLARE_RANGES ) ) {
				return 'shared';
			}
			if ( '' !== $visitor && 'HTTP_X_FORWARDED_FOR' === $key ) {
				return 'forged';
			}
		}
		return '';
	}

	/**
	 * Writes an address or range in its shortest form, so that the same range is always the same text:
	 * "192.0.2.77/24" becomes "192.0.2.0/24" and "192.0.2.7/32" becomes "192.0.2.7".
	 *
	 * @param string $range IP or CIDR.
	 * @return string Empty when it is neither.
	 */
	public static function normalize_range( $range ) {
		if ( ! self::is_valid_range( $range ) ) {
			return '';
		}
		$parts = explode( '/', $range, 2 );
		$net   = inet_pton( $parts[0] );
		$size  = strlen( $net ) * 8;
		$bits  = isset( $parts[1] ) ? (int) $parts[1] : $size;
		for ( $i = 0; $i < strlen( $net ); $i++ ) { // phpcs:ignore Generic.CodeAnalysis.ForLoopWithTestFunctionCall, Squiz.PHP.DisallowSizeFunctionsInLoops -- at most 16.
			$keep      = max( 0, min( 8, $bits - 8 * $i ) );
			$net[ $i ] = chr( ord( $net[ $i ] ) & ( 0xFF << ( 8 - $keep ) ) & 0xFF );
		}
		return inet_ntop( $net ) . ( $bits < $size ? '/' . $bits : '' );
	}

	/**
	 * Whether an address or range lies completely inside one of the given addresses or ranges.
	 *
	 * @param string   $range  IP or CIDR.
	 * @param string[] $ranges IPs or CIDR ranges.
	 * @return bool
	 */
	public static function is_inside( $range, array $ranges ) {
		$parts = explode( '/', $range, 2 );
		$size  = false !== strpos( $parts[0], ':' ) ? 128 : 32;
		$bits  = isset( $parts[1] ) ? (int) $parts[1] : $size;
		foreach ( $ranges as $outer ) {
			$outer_parts = explode( '/', $outer, 2 );
			if ( $bits >= ( isset( $outer_parts[1] ) ? (int) $outer_parts[1] : $size ) && self::in_ranges( $parts[0], array( $outer ) ) ) {
				return true;
			}
		}
		return false;
	}

	/**
	 * Whether an address or range has addresses in common with one of the given ranges.
	 *
	 * @param string   $range  IP or CIDR.
	 * @param string[] $ranges IPs or CIDR ranges.
	 * @return bool
	 */
	public static function overlaps( $range, array $ranges ) {
		$parts = explode( '/', $range, 2 );
		if ( self::in_ranges( $parts[0], $ranges ) ) {
			return true;
		}
		foreach ( $ranges as $other ) {
			$other_parts = explode( '/', $other, 2 );
			if ( self::in_ranges( $other_parts[0], array( $range ) ) ) {
				return true;
			}
		}
		return false;
	}

	/**
	 * Whether an address is one that a visitor from the internet can have.
	 *
	 * @param string $ip IP address.
	 * @return bool
	 */
	public static function is_public( $ip ) {
		return false !== filter_var( $ip, FILTER_VALIDATE_IP ) && ! self::in_ranges( $ip, self::NOT_PUBLIC )
			&& ( false === strpos( $ip, ':' ) || self::in_ranges( $ip, array( self::PUBLIC_IPV6 ) ) );
	}

	/**
	 * Addresses of the site itself, which sends requests to itself for cron and scans.
	 *
	 * @return string[]
	 */
	public static function own() {
		return array_merge( array( '127.0.0.1', '::1', self::server() ), self::remembered() );
	}

	/**
	 * Notes the address of the server. PHP does not know it when it runs from the command line, as cron often does. A
	 * server can have several, for example one for IPv4 and one for IPv6.
	 */
	public static function remember_own() {
		$ip    = self::server();
		$known = self::remembered();
		if ( '' !== $ip && ! in_array( $ip, $known, true ) ) {
			array_unshift( $known, $ip );
			update_option( self::OWN_OPTION, array_slice( $known, 0, self::OWN_MAX ), false );
		}
	}

	/**
	 * Addresses noted by remember_own().
	 *
	 * @return string[]
	 */
	private static function remembered() {
		return array_values( array_filter( (array) get_option( self::OWN_OPTION, array() ), 'is_string' ) );
	}

	/**
	 * Address of the server that this request came to.
	 *
	 * @return string Empty when it is not known.
	 */
	private static function server() {
		$ip = isset( $_SERVER['SERVER_ADDR'] ) && is_string( $_SERVER['SERVER_ADDR'] ) ? sanitize_text_field( wp_unslash( $_SERVER['SERVER_ADDR'] ) ) : '';
		return false === filter_var( $ip, FILTER_VALIDATE_IP ) ? '' : $ip;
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
