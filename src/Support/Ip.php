<?php
/**
 * Client IP helpers.
 *
 * @package TowerHound
 */

namespace TowerHound\Support;

if ( ! defined( 'TOWERHOUND_EARLY' ) ) {
	defined( 'ABSPATH' ) || exit;
}

/**
 * Resolves the client IP and matches IPs against ranges.
 */
final class Ip {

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

	/**
	 * Networks that a proxy next to the web server is in. The internet does not lead there.
	 */
	const INTERNAL = array(
		'10.0.0.0/8',
		'100.64.0.0/10',
		'127.0.0.0/8',
		'169.254.0.0/16',
		'172.16.0.0/12',
		'192.168.0.0/16',
		'::1',
		'fc00::/7',
		'fe80::/10',
	);

	/** The only IPv6 addresses in public use. */
	const PUBLIC_IPV6 = '2000::/3';

	/** Option with the latest addresses of the server, not autoloaded, and how many it holds. */
	const OWN_OPTION = 'towerhound_server';
	const OWN_MAX    = 4;

	/**
	 * What is known about the network of the site while WordPress is not loaded: {cloudflare: whether it is behind it, with
	 * multisite the hosts that are; proxies: see proxies()}. Null when it can be looked up.
	 *
	 * @var array|null
	 */
	private static $network = null;

	/**
	 * Sets what client() goes by while WordPress is not loaded, see Early\Guard.
	 *
	 * @param array|null $network See $network.
	 */
	public static function use_network( $network ) {
		self::$network = $network;
	}

	/**
	 * What use_network() needs.
	 *
	 * @return array
	 */
	public static function network() {
		return array(
			'cloudflare' => Network::is_on() ? Cloudflare::hosts() : self::is_behind_cloudflare(),
			'proxies'    => array_values( self::proxies() ),
		);
	}

	/**
	 * Whether the site is behind Cloudflare.
	 *
	 * @return bool
	 */
	private static function is_behind_cloudflare() {
		if ( null === self::$network ) {
			return Cloudflare::is_in_front();
		}
		$known = self::$network['cloudflare'];
		if ( ! is_array( $known ) ) {
			return (bool) $known;
		}
		// Only asked for requests from Cloudflare, which sends them on for the hosts of its customers.
		$host = isset( $_SERVER['HTTP_HOST'] ) && is_string( $_SERVER['HTTP_HOST'] ) ? $_SERVER['HTTP_HOST'] : ''; // phpcs:ignore WordPress.Security.ValidatedSanitizedInput -- only compared.
		return in_array( strtolower( (string) preg_replace( '/:[0-9]*$/D', '', $host ) ), $known, true );
	}

	/**
	 * Returns the client IP from the configured source.
	 *
	 * REMOTE_ADDR is the default. A proxy header is used only when the admin selected it and the request was sent by a
	 * proxy that is known, see is_proxy(). Anybody else can write what they like into the header, and so dodge lockouts,
	 * lock out other people or pass for an address on the allowlist. Such a request counts for REMOTE_ADDR.
	 *
	 * When the site is behind Cloudflare, what the server and its proxies see is an address of Cloudflare, and the visitor
	 * is in the CF-Connecting-IP header. Without it one lockout would hit everybody who comes through the same address.
	 * On any other site such a request is sent by somebody who uses Cloudflare to send it. It counts as a visitor with
	 * that address, and the header as made up.
	 *
	 * @param string $source One of Settings::IP_SOURCES keys.
	 * @param array  $server Server variables (defaults to $_SERVER).
	 * @return string Empty string when no valid IP is available.
	 */
	public static function client( $source = 'remote_addr', ?array $server = null ) {
		$server = null === $server ? $_SERVER : $server; // phpcs:ignore WordPress.Security.ValidatedSanitizedInput -- validated in read().
		$named  = self::read( $server, 'HTTP_CF_CONNECTING_IP' );
		if ( 'cf_connecting_ip' === $source ) {
			return '' !== $named && self::is_set_by_cloudflare( $named, $server ) ? $named : self::read( $server, 'REMOTE_ADDR' );
		}
		$sender = self::sender( $source, $server );
		return '' !== $named && self::in_ranges( $sender, Cloudflare::RANGES ) && self::is_behind_cloudflare() ? $named : $sender;
	}

	/**
	 * Writes an IPv4 address that a server names in its IPv6 form ("::ffff:192.0.2.7") the usual way. Servers that listen
	 * for IPv4 and IPv6 on one socket do that.
	 *
	 * @param string $ip IP address or empty.
	 * @return string Any other value as it is.
	 */
	public static function unmap( $ip ) {
		$packed = self::pack( $ip );
		return 4 === strlen( $packed ) && false !== strpos( $ip, ':' ) ? inet_ntop( $packed ) : $ip;
	}

	/**
	 * Packs an address. The IPv6 form of an IPv4 address gives the same as the IPv4 address.
	 *
	 * @param string $ip IP address.
	 * @return string 4 or 16 bytes, empty when it is not an address.
	 */
	private static function pack( $ip ) {
		if ( false !== strpos( $ip, "\0" ) ) {
			return ''; // PHP 8 throws an error for it.
		}
		$packed = (string) @inet_pton( $ip ); // phpcs:ignore WordPress.PHP.NoSilencedErrors -- invalid input returns false.
		return 16 === strlen( $packed ) && 0 === strpos( $packed, str_repeat( "\0", 10 ) . "\xff\xff" ) ? substr( $packed, 12 ) : $packed;
	}

	/**
	 * Whether an address belongs to a proxy of the site: it is in a network that the internet does not lead to, or
	 * wp-config.php names it. Nobody else can send a request from there.
	 *
	 * @param string $ip IP address.
	 * @return bool
	 */
	private static function is_proxy( $ip ) {
		return self::in_ranges( $ip, self::INTERNAL ) || self::in_ranges( $ip, self::proxies() );
	}

	/**
	 * Whether a CF-Connecting-IP header can be believed when the admin selected it. It is when Cloudflare sent the request to
	 * the server, or to a proxy of the site.
	 *
	 * A proxy hands the header on, whoever sent it. The one that asked the proxy is in the headers that the proxy sets
	 * itself: an address of Cloudflare, or the visitor when the proxy or a Cloudflare Tunnel already put it there. Which of
	 * the two headers a proxy sets is not known, and the visitor can write the other one, so none may say something else.
	 *
	 * @param string $named  Address in the header.
	 * @param array  $server Server variables.
	 * @return bool
	 */
	private static function is_set_by_cloudflare( $named, array $server ) {
		$remote = self::read( $server, 'REMOTE_ADDR' );
		if ( self::in_ranges( $remote, Cloudflare::RANGES ) ) {
			return true;
		}
		if ( ! self::is_proxy( $remote ) ) {
			return false;
		}
		foreach ( array( 'HTTP_X_FORWARDED_FOR', 'HTTP_X_REAL_IP' ) as $header ) {
			$sender = self::last_sender( $server, $header );
			if ( ! self::is_proxy( $sender ) && ! self::in_ranges( $sender, array_merge( Cloudflare::RANGES, array( $named ) ) ) ) {
				return false;
			}
		}
		return true;
	}

	/**
	 * Address that the first proxy of the site, or the server itself, was asked from.
	 *
	 * @param string $source One of Settings::IP_SOURCES keys.
	 * @param array  $server Server variables.
	 * @return string Empty string when no valid IP is available.
	 */
	private static function sender( $source, array $server ) {
		$remote = self::read( $server, 'REMOTE_ADDR' );
		$header = isset( Settings::IP_SOURCES[ $source ] ) ? Settings::IP_SOURCES[ $source ] : 'REMOTE_ADDR';
		return 'REMOTE_ADDR' !== $header && self::is_proxy( $remote ) ? self::last_sender( $server, $header ) : $remote;
	}

	/**
	 * Address that asked the first proxy of the site, according to a header. Only for requests that a proxy sent.
	 *
	 * Every proxy adds the address that asked it to the right of the X-Forwarded-For header. What is left of the first
	 * address that is not a proxy of the site was written by the visitor.
	 *
	 * @param array  $server Server variables.
	 * @param string $header Key of the header.
	 * @return string REMOTE_ADDR when the header does not name an address.
	 */
	private static function last_sender( array $server, $header ) {
		$found   = self::read( $server, 'REMOTE_ADDR' );
		$entries = isset( $server[ $header ] ) && is_string( $server[ $header ] ) ? explode( ',', $server[ $header ] ) : array();
		foreach ( array_reverse( $entries ) as $entry ) {
			$ip = self::address( $entry );
			if ( '' === $ip ) {
				break;
			}
			$found = $ip;
			if ( ! self::is_proxy( $ip ) ) {
				break;
			}
		}
		return $found;
	}

	/**
	 * Address that sent the request, if it could be a proxy that is not known: the request has a proxy header with another
	 * public address, which is not used. It can just as well be a visitor who made the header up.
	 *
	 * @param array $server Server variables.
	 * @return string Empty when there is nothing to ask the administrator about.
	 */
	public static function unknown_proxy( array $server ) {
		$remote = self::read( $server, 'REMOTE_ADDR' );
		if ( '' === $remote || self::is_proxy( $remote ) || self::in_ranges( $remote, Cloudflare::RANGES ) ) {
			return '';
		}
		foreach ( array( 'HTTP_X_FORWARDED_FOR', 'HTTP_X_REAL_IP', 'HTTP_CF_CONNECTING_IP' ) as $header ) {
			$sender = self::last_sender( $server, $header );
			if ( $sender !== $remote && ! self::in_ranges( $sender, self::INTERNAL ) ) {
				return $remote;
			}
		}
		return '';
	}

	/**
	 * Proxies with public addresses that wp-config.php names in TOWERHOUND_PROXIES.
	 *
	 * @return string[] IPs or CIDR ranges.
	 */
	private static function proxies() {
		if ( null !== self::$network ) {
			return (array) self::$network['proxies'];
		}
		$list = defined( 'TOWERHOUND_PROXIES' ) ? preg_split( '/[\s,]+/', (string) TOWERHOUND_PROXIES ) : array();
		return array_filter( $list, array( __CLASS__, 'is_valid_range' ) );
	}

	/**
	 * First address in a server variable.
	 *
	 * @param array  $server Server variables.
	 * @param string $name   Key.
	 * @param int    $flags  Flags for filter_var().
	 * @return string Empty when there is none.
	 */
	private static function read( array $server, $name, $flags = 0 ) {
		$parts = isset( $server[ $name ] ) && is_string( $server[ $name ] ) ? explode( ',', $server[ $name ], 2 ) : array( '' );
		return self::address( $parts[0], $flags );
	}

	/**
	 * Address in an entry of a header. Some proxies add the port: "192.0.2.1:4711" or "[2001:db8::1]:4711".
	 *
	 * @param string $entry Entry.
	 * @param int    $flags Flags for filter_var().
	 * @return string Empty when there is none.
	 */
	private static function address( $entry, $flags = 0 ) {
		$entry = preg_replace( '/^(?:([\d.]++)|\[([^\]:]*+:[^\]]*+)\])(?::\d{1,5})?$/D', '$1$2', trim( $entry ) );
		return (string) filter_var( self::unmap( $entry ), FILTER_VALIDATE_IP, $flags );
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
	 * @return string "shared" when it is probably the address of a proxy, "unknown" when the selected header is not used
	 *                because the proxy is not known, "missing" when the header is not sent; empty when all is well.
	 */
	public static function source_problem( $source, array $server ) {
		$found     = self::client( $source, $server );
		$named     = self::read( $server, 'HTTP_CF_CONNECTING_IP' );
		$is_direct = ! isset( Settings::IP_SOURCES[ $source ] ) || 'remote_addr' === $source;
		$is_sent   = $is_direct || '' !== self::read( $server, Settings::IP_SOURCES[ $source ] );
		if ( ! $is_direct && $is_sent && '' !== self::unknown_proxy( $server ) ) {
			return 'unknown';
		}
		if ( '' !== $named ) {
			return $named === $found ? '' : 'shared';
		}
		if ( ! $is_sent ) {
			return 'missing';
		}
		foreach ( $is_direct ? array( 'HTTP_X_FORWARDED_FOR', 'HTTP_X_REAL_IP' ) : array( 'HTTP_X_FORWARDED_FOR' ) as $header ) {
			$visitor = self::read( $server, $header, FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE );
			if ( '' !== $visitor && $visitor !== $found ) {
				return 'shared';
			}
		}
		return '';
	}

	/**
	 * Writes an address or range in its shortest form, so that the same range is always the same text:
	 * "192.0.2.77/24" becomes "192.0.2.0/24" and "192.0.2.7/32" becomes "192.0.2.7". So does the IPv6 form of an IPv4
	 * range: "::ffff:192.0.2.77/120" becomes "192.0.2.0/24".
	 *
	 * @param string $range IP or CIDR.
	 * @return string Empty when it is neither, or when it is more than all IPv4 addresses in their IPv6 form.
	 */
	public static function normalize_range( $range ) {
		if ( ! self::is_valid_range( $range ) ) {
			return '';
		}
		list( $net, $bits ) = self::split( $range );
		if ( $bits < 0 ) {
			return '';
		}
		$size = strlen( $net ) * 8;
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
			Options::update( self::OWN_OPTION, array_slice( $known, 0, self::OWN_MAX ), false );
		}
	}

	/**
	 * Addresses noted by remember_own().
	 *
	 * @return string[]
	 */
	private static function remembered() {
		return array_values( array_filter( (array) Options::get( self::OWN_OPTION, array() ), 'is_string' ) );
	}

	/**
	 * Address of the server that this request came to.
	 *
	 * @return string Empty when it is not known.
	 */
	private static function server() {
		$ip = isset( $_SERVER['SERVER_ADDR'] ) && is_string( $_SERVER['SERVER_ADDR'] ) ? sanitize_text_field( wp_unslash( $_SERVER['SERVER_ADDR'] ) ) : '';
		return false === filter_var( $ip, FILTER_VALIDATE_IP ) ? '' : self::unmap( $ip );
	}

	/**
	 * Whether the IP is inside any of the given IPs or CIDR ranges. It does not matter which of them are IPv4 addresses in
	 * their IPv6 form.
	 *
	 * @param string   $ip     IP address.
	 * @param string[] $ranges IPs or CIDR ranges.
	 * @return bool
	 */
	public static function in_ranges( $ip, array $ranges ) {
		$packed = self::pack( $ip );
		if ( '' === $packed ) {
			return false;
		}
		foreach ( $ranges as $range ) {
			list( $net, $bits ) = self::split( $range );
			if ( strlen( $net ) === strlen( $packed ) && $bits >= 0 && self::prefix_equal( $packed, $net, $bits ) ) {
				return true;
			}
		}
		return false;
	}

	/**
	 * Packed address and prefix length of a range. Of "::ffff:192.0.2.0/120" the last 32 bits are the IPv4 address, so this is
	 * the same as "192.0.2.0/24".
	 *
	 * @param string $range IP or CIDR.
	 * @return array {address, see pack(); bits, negative when the range is more than all IPv4 addresses in that form}
	 */
	private static function split( $range ) {
		$parts = explode( '/', $range, 2 );
		$net   = self::pack( $parts[0] );
		if ( ! isset( $parts[1] ) ) {
			return array( $net, strlen( $net ) * 8 );
		}
		$is_mapped = 4 === strlen( $net ) && false !== strpos( $parts[0], ':' );
		return array( $net, (int) $parts[1] - ( $is_mapped ? 96 : 0 ) );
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
