<?php
/**
 * Whether the site is behind Cloudflare.
 *
 * @package TowerHound
 */

namespace TowerHound\Support;

use TowerHound\Connect\Address;
use TowerHound\Connect\Wake;

if ( ! defined( 'TOWERHOUND_EARLY' ) ) {
	defined( 'ABSPATH' ) || exit;
}

/**
 * Finds out from the DNS records of the site whether its visitors come through Cloudflare.
 *
 * That a request comes from an address of Cloudflare does not prove it: anybody with an account can have requests sent
 * from there to any server, with a CF-Connecting-IP header of their choice.
 */
final class Cloudflare {

	/**
	 * Published edge ranges (https://www.cloudflare.com/ips/).
	 */
	const RANGES = array(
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

	/** Autoloaded option with what is known: {host, on, at}. In a network there is one for each host, see option(). */
	const OPTION = 'towerhound_cloudflare';

	const EVERY = 3600; // Seconds between two looks at the DNS records.
	const AGAIN = 300; // The same when there was no answer.

	/**
	 * Whether this request looks at the DNS records when it ends.
	 *
	 * @var bool
	 */
	private static $is_planned = false;

	/**
	 * Creates the option when it does not exist, see Blocks::install().
	 */
	public static function install() {
		if ( ! Network::is_on() ) {
			Options::add( self::OPTION, array(), true );
		}
	}

	/**
	 * Whether the site is behind Cloudflare. Only asked for requests that come from there, and by the settings screen.
	 *
	 * The first time the visitor waits for the DNS. Later on the records are looked at after the answer.
	 *
	 * @return bool
	 */
	public static function is_in_front() {
		$host = self::host();
		if ( '' === $host ) {
			return false;
		}
		$state = self::state( $host );
		if ( 0 === $state['at'] ) {
			self::look( $host );
			return self::state( $host )['on'];
		}
		if ( ! self::$is_planned && abs( time() - $state['at'] ) >= self::EVERY ) {
			self::$is_planned = true;
			add_action( 'shutdown', array( __CLASS__, 'refresh' ), PHP_INT_MAX );
		}
		return $state['on'];
	}

	/**
	 * Looks at the DNS records again. Runs when the visitor has the answer, where PHP can do that.
	 */
	public static function refresh() {
		self::$is_planned = false;

		$host = self::host();
		if ( '' !== $host ) {
			Wake::hang_up();
			self::look( $host );
		}
	}

	/**
	 * Looks at the DNS records and notes the result. Without an answer, what was known still holds.
	 *
	 * @param string $host Host of the site.
	 */
	private static function look( $host ) {
		$state = array( 'at' => time() ) + self::state( $host );
		Options::update( self::option( $host ), $state, true ); // First, so that other requests do not do the same.

		// Asks the DNS and not the hosts file, in which a server often has its own sites with a local address.
		$records = function_exists( 'dns_get_record' ) ? @dns_get_record( $host . '.', DNS_A ) : false; // phpcs:ignore WordPress.PHP.NoSilencedErrors -- a failure is handled below.
		if ( ! $records ) {
			$state['at'] -= self::EVERY - self::AGAIN;
		} else {
			$state['on'] = true;
			foreach ( $records as $record ) {
				$state['on'] = $state['on'] && isset( $record['ip'] ) && Ip::in_ranges( $record['ip'], self::RANGES );
			}
		}
		Options::update( self::option( $host ), $state, true );
	}

	/**
	 * What is known about a host. A copy of the site at another address starts from the beginning.
	 *
	 * @param string $host Host of the site.
	 * @return array {host, on, at}
	 */
	private static function state( $host ) {
		$state = Options::get( self::option( $host ), array() );
		if ( is_array( $state ) && isset( $state['host'], $state['on'], $state['at'] ) && $host === $state['host'] ) {
			return $state;
		}
		return array(
			'host' => $host,
			'on'   => false,
			'at'   => 0,
		);
	}

	/**
	 * Name of the option for a host. The sites of a network can have domains of their own, and one of them being behind
	 * Cloudflare says nothing about the others. It is only read for requests that come from there.
	 *
	 * @param string $host Host of the site.
	 * @return string
	 */
	private static function option( $host ) {
		return self::OPTION . ( Network::is_on() ? '_' . md5( $host ) : '' );
	}

	/**
	 * Deletes what is known (uninstall only).
	 */
	public static function forget() {
		$names = Network::is_on() ? array_keys( Options::starting_with( self::OPTION ) ) : array( self::OPTION );
		array_map( array( Options::class, 'delete' ), $names );
	}

	/**
	 * Hosts of a network that are known to be behind Cloudflare.
	 *
	 * @return string[]
	 */
	public static function hosts() {
		$hosts = array();
		foreach ( Options::starting_with( self::OPTION . '_' ) as $state ) {
			if ( is_array( $state ) && ! empty( $state['on'] ) ) {
				$hosts[] = $state['host'];
			}
		}
		sort( $hosts );
		return $hosts;
	}

	/**
	 * Host of the site as it is stored. In wp-config.php the address is sometimes taken from the Host header, which the
	 * visitor writes. When the two differ, nothing can be said about this request.
	 *
	 * @return string Empty when it is not known.
	 */
	private static function host() {
		$stored = wp_load_alloptions(); // Without the filters of get_option().
		$stored = isset( $stored['siteurl'] ) ? (string) $stored['siteurl'] : '';
		if ( ! Address::same( $stored, (string) get_option( 'siteurl', '' ) ) ) {
			return '';
		}
		return (string) wp_parse_url( Address::clean( $stored ), PHP_URL_HOST );
	}
}
