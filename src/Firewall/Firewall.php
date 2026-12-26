<?php
/**
 * Request firewall.
 *
 * @package TowerHound
 */

namespace TowerHound\Firewall;

use TowerHound\Early\Guard;
use TowerHound\Support\Ip;
use TowerHound\Support\Settings;

defined( 'ABSPATH' ) || exit;

/**
 * Refuses blocked addresses and addresses that send too many requests, inspects the other requests and blocks the ones
 * that carry known attack patterns.
 *
 * Runs at the very start of "plugins_loaded", before other plugins act on the request. Nothing is read from the
 * database for a clean request: the blocked addresses, the rules and the source of the visitor's address are autoloaded options,
 * and settings, exceptions, the allowlist and the current user are only looked up after a block or a rule matched. The
 * request limit is off by default. When it is on, a site without a persistent object cache counts in the database.
 * Logged-in users who may post unfiltered HTML (administrators, editors) are never blocked, because their normal work
 * (custom HTML, code snippets) looks like the payloads these rules detect.
 *
 * In log only mode a request that matches a rule or is over the limit is logged and let through. Blocked addresses are refused all the same.
 * A rule can also be one that only records. That does not keep the others from blocking the same request.
 *
 * What is compared and what is kept of a request is up to Request.
 */
final class Firewall {

	/**
	 * Registers the request hooks. Blocked addresses are refused even when the inspection is switched off.
	 *
	 * @param bool $inspect Whether to inspect requests for attack patterns.
	 * @param bool $limit   Whether to limit the requests of an address.
	 */
	public static function register( $inspect, $limit ) {
		if ( defined( 'TOWERHOUND_DISABLE_FIREWALL' ) && TOWERHOUND_DISABLE_FIREWALL ) {
			return;
		}
		if ( ( defined( 'WP_CLI' ) && WP_CLI ) || 'cli' === PHP_SAPI ) {
			return;
		}
		add_action( 'plugins_loaded', array( __CLASS__, 'check_address' ), -100000 );
		if ( $limit ) {
			add_action( 'plugins_loaded', array( __CLASS__, 'limit_rate' ), -99999 );
		}
		// A PHP file that loads WordPress itself may have been checked before it ran.
		if ( $inspect && ! ( class_exists( Guard::class, false ) && Guard::has_inspected() ) ) {
			add_action( 'plugins_loaded', array( __CLASS__, 'inspect' ), -99998 );
		}
	}

	/**
	 * Ends the request if its address is blocked. Always allowed addresses and logged-in administrators get through, so
	 * that nobody can lock themselves out of the screen that removes the block.
	 */
	public static function check_address() {
		$boot  = Settings::boot();
		$ip    = Ip::client( $boot['ip_source'] );
		$range = Blocks::find( $ip );
		if ( '' === $range || self::is_exempt( $ip, 'manage_options' ) ) {
			return;
		}
		// One entry per minute shows that the address is still trying. A flood must not push everything else out.
		Log::add_once( self::request()->entry( $ip, 'ip.blocked', 'address', '', $range ), MINUTE_IN_SECONDS );
		self::block( 'address' );
	}

	/**
	 * Counts the request and ends it if there were too many from its address. The site itself, always allowed addresses and
	 * logged-in administrators get through. Who that is costs queries, so it is only looked up when the limit is reached.
	 */
	public static function limit_rate() {
		$boot    = Settings::boot();
		$ip      = Ip::client( $boot['ip_source'] );
		$seconds = $boot['rate_minutes'] * MINUTE_IN_SECONDS;
		if ( ! RateLimit::is_exceeded( $ip, $boot['rate_limit'], $seconds ) || Ip::in_ranges( $ip, Ip::own() ) || self::is_exempt( $ip, 'manage_options' ) ) {
			return;
		}
		$log_only = (bool) Settings::get( 'firewall_log_only' );
		// The log names what was counted. With the address itself, a network could add an entry for each address it has.
		$counted = RateLimit::counted_as( $ip );
		$excerpt = $boot['rate_limit'] . '/min' . ( $counted === $ip ? '' : ', ' . $ip );
		Log::add_once( self::request()->entry( $counted, 'rate.limit', 'rate', '', $excerpt ), MINUTE_IN_SECONDS, $log_only ? Log::LOG_ONLY : Log::REFUSED );
		if ( ! $log_only ) {
			self::block( 'rate', $seconds );
		}
	}

	/**
	 * Inspects the current request and blocks it when a rule says so. In log only mode, and when a request is too large to
	 * be checked completely, it is only logged.
	 */
	public static function inspect() {
		$matches = self::evaluate();
		if ( ! $matches ) {
			return;
		}

		$ip = Ip::client( (string) Settings::get( 'ip_source' ) );
		if ( self::is_exempt( $ip, 'unfiltered_html' ) ) {
			return;
		}

		$request = self::request();
		foreach ( $matches as $match ) {
			$entry = $request->entry( $ip, $match['id'], $match['category'], $match['location'], $match['excerpt'] );
			if ( Rules::BLOCK !== $match['action'] ) {
				// Ordinary requests can cause these, so they must not fill the log.
				Log::add_for_each_target( $entry, MINUTE_IN_SECONDS, Rules::RECORD === $match['action'] ? Log::RECORDED : Log::REFUSED );
				continue;
			}
			$log_only = (bool) Settings::get( 'firewall_log_only' );
			Log::add( $entry, $log_only ? Log::LOG_ONLY : Log::REFUSED );
			if ( ! $log_only ) {
				self::block( 'attack' );
			}
		}
	}

	/**
	 * The current request as it was sent. WordPress adds slashes to it.
	 *
	 * @return Request
	 */
	private static function request() {
		// phpcs:disable WordPress.Security.NonceVerification, WordPress.Security.ValidatedSanitizedInput -- compared with the rules, which need the original; Log::sanitize() cleans what is stored.
		return new Request(
			wp_unslash( array_intersect_key( $_SERVER, array_flip( array( 'REQUEST_METHOD', 'REQUEST_URI', 'HTTP_USER_AGENT', 'CONTENT_TYPE' ) ) ) ),
			wp_unslash( $_GET ),
			wp_unslash( $_POST )
		);
		// phpcs:enable WordPress.Security.NonceVerification, WordPress.Security.ValidatedSanitizedInput
	}

	/**
	 * Compares the current request with the rules. A match that an exception covers does not count.
	 *
	 * @return array[] See Inspection::run().
	 */
	public static function evaluate() {
		$request    = self::request();
		$exceptions = null; // Read once, and only when a rule matched.
		$inspection = new Inspection(
			RuleSet::active()['rules'],
			function ( $rule, $location ) use ( $request, &$exceptions ) {
				if ( null === $exceptions ) {
					$exceptions = Exceptions::for_request( $request->server( 'REQUEST_URI' ), $request->target() );
				}
				return Exceptions::cover( $exceptions, $rule, $location );
			}
		);
		return $inspection->run( $request->parts() );
	}

	/**
	 * Whether the request must not be blocked: allowlisted IP or a user with the given capability.
	 *
	 * @param string $ip         Client IP.
	 * @param string $capability Capability.
	 * @return bool
	 */
	private static function is_exempt( $ip, $capability ) {
		if ( '' !== $ip && Ip::in_ranges( $ip, (array) Settings::get( 'allowlist_ips' ) ) ) {
			return true;
		}
		return function_exists( 'current_user_can' ) && current_user_can( $capability );
	}

	/**
	 * Sends the block response and ends the request.
	 *
	 * @param string $why  "attack" when the request looks like one, "address" when its address is blocked, "rate" when there
	 *                     were too many requests.
	 * @param int    $wait Seconds after which to try again, 0 for never.
	 */
	private static function block( $why, $wait = 0 ) {
		$status = 'rate' === $why ? 429 : 403;
		Traffic::mark_blocked();
		// A page cache must not keep this answer and show it to everyone else.
		if ( ! defined( 'DONOTCACHEPAGE' ) ) {
			define( 'DONOTCACHEPAGE', true ); // phpcs:ignore WordPress.NamingConventions.PrefixAllGlobals.NonPrefixedConstantFound -- the name that cache plugins look for.
		}
		if ( ! headers_sent() ) {
			nocache_headers();
			status_header( $status ); // wp_die() leaves the status alone for XML-RPC requests.
			if ( $wait > 0 ) {
				header( 'Retry-After: ' . $wait );
			}
		}
		// The firewall runs before "init". Translating here would load the text domain too early (WordPress 6.7+
		// reports that as a notice), so the response uses the translation only once WordPress allows it.
		$title    = 'Request blocked';
		$messages = array(
			'attack'  => 'This request was blocked by the site firewall because it looks like an attack. If you believe this is a mistake, contact the site administrator.',
			'address' => 'Your address was blocked by the administrator of this site. If you believe this is a mistake, contact the site administrator.',
			'rate'    => 'Too many requests came from your address. Please wait a few minutes and try again.',
		);
		if ( did_action( 'after_setup_theme' ) ) {
			$title    = __( 'Request blocked', 'towerhound' );
			$messages = array(
				'attack'  => __( 'This request was blocked by the site firewall because it looks like an attack. If you believe this is a mistake, contact the site administrator.', 'towerhound' ),
				'address' => __( 'Your address was blocked by the administrator of this site. If you believe this is a mistake, contact the site administrator.', 'towerhound' ),
				'rate'    => __( 'Too many requests came from your address. Please wait a few minutes and try again.', 'towerhound' ),
			);
		}
		wp_die( esc_html( $messages[ $why ] ), esc_html( $title ), array( 'response' => (int) $status ) );
	}
}
