<?php
/**
 * Whether the site is behind Cloudflare.
 *
 * @package TowerHound
 */

namespace TowerHound\Support;

defined( 'ABSPATH' ) || exit;

/**
 * Finds out from the DNS records of the site whether its visitors come through Cloudflare.
 *
 * That a request comes from an address of Cloudflare does not prove it: anybody with an account can have requests sent
 * from there to any server, with a CF-Connecting-IP header of their choice.
 */
final class Cloudflare {

	/** Autoloaded option with what is known: {host, on, at}. */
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
		if ( '' === $host ) {
			return;
		}
		if ( function_exists( 'fastcgi_finish_request' ) ) {
			fastcgi_finish_request();
		} elseif ( function_exists( 'litespeed_finish_request' ) ) {
			litespeed_finish_request();
		}
		self::look( $host );
	}

	/**
	 * Looks at the DNS records and notes the result. Without an answer, what was known still holds.
	 *
	 * @param string $host Host of the site.
	 */
	private static function look( $host ) {
		$state = array( 'at' => time() ) + self::state( $host );
		update_option( self::OPTION, $state, true ); // First, so that other requests do not do the same.

		// Asks the DNS and not the hosts file, in which a server often has its own sites with a local address.
		$records = function_exists( 'dns_get_record' ) ? @dns_get_record( $host . '.', DNS_A ) : false; // phpcs:ignore WordPress.PHP.NoSilencedErrors -- a failure is handled below.
		if ( ! $records ) {
			$state['at'] -= self::EVERY - self::AGAIN;
		} else {
			$state['on'] = true;
			foreach ( $records as $record ) {
				$state['on'] = $state['on'] && isset( $record['ip'] ) && Ip::in_ranges( $record['ip'], Ip::CLOUDFLARE_RANGES );
			}
		}
		update_option( self::OPTION, $state, true );
	}

	/**
	 * What is known about a host. A copy of the site at another address starts from the beginning.
	 *
	 * @param string $host Host of the site.
	 * @return array {host, on, at}
	 */
	private static function state( $host ) {
		$state = get_option( self::OPTION, array() );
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
	 * Host of the site as it is stored. In wp-config.php the address is sometimes taken from the Host header, which the
	 * visitor writes. When the two differ, nothing can be said about this request.
	 *
	 * @return string Empty when it is not known.
	 */
	private static function host() {
		$stored = wp_load_alloptions(); // Without the filters of get_option().
		$stored = self::host_of( isset( $stored['siteurl'] ) ? $stored['siteurl'] : '' );
		return self::host_of( get_option( 'siteurl', '' ) ) === $stored ? $stored : '';
	}

	/**
	 * Host in an address.
	 *
	 * @param mixed $url Address.
	 * @return string Empty when there is none that the DNS can be asked for.
	 */
	private static function host_of( $url ) {
		$host = strtolower( (string) wp_parse_url( trim( (string) $url ), PHP_URL_HOST ) );
		return preg_match( '/^[a-z0-9_](?:[a-z0-9_.-]*[a-z0-9_])?$/D', $host ) ? $host : '';
	}
}
