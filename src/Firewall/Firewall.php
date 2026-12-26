<?php
/**
 * Request firewall.
 *
 * @package TowerHound
 */

namespace TowerHound\Firewall;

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
 * The rules have to see the request as it was sent: sanitizing removes the very payloads they look for. Raw values are
 * therefore only compared with the rules and never used for anything else. What is kept of them, the log entry, is
 * sanitized in Log::sanitize() before it is stored.
 */
final class Firewall {

	/** Bytes of a JSON body that is decoded. */
	const MAX_JSON = 2097152;

	/** Stands in the log for what a field with the name of a secret holds. */
	const HIDDEN = '***';

	/** Bytes of the target of a request that are kept. */
	const MAX_TARGET = 255;

	/**
	 * Parameters that choose the code that gets a request, whatever its path is: WordPress takes "rest_route" on every
	 * page, and admin-ajax.php has one path for the actions of all plugins.
	 */
	const TARGETS = array( 'rest_route', 'action', 'wc-ajax', 'wc-api' );

	/**
	 * Exceptions for the current request, null until a rule matched.
	 *
	 * @var array[]|null See Exceptions::for_request().
	 */
	private static $exceptions = null;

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
		if ( $inspect ) {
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
		Log::add_once( self::entry( $ip, 'ip.blocked', 'address', '', $range ), MINUTE_IN_SECONDS );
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
		Log::add_once( self::entry( $counted, 'rate.limit', 'rate', '', $excerpt ), MINUTE_IN_SECONDS, $log_only ? Log::LOG_ONLY : Log::REFUSED );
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

		foreach ( $matches as $match ) {
			$entry = self::entry( $ip, $match['id'], $match['category'], $match['location'], $match['excerpt'] );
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
	 * Log entry for the current request.
	 *
	 * @param string $ip       Client IP.
	 * @param string $rule     Rule ID.
	 * @param string $category Category.
	 * @param string $location Part of the request that matched.
	 * @param string $excerpt  Text that matched.
	 * @return array See Log::add().
	 */
	private static function entry( $ip, $rule, $category, $location, $excerpt ) {
		return array(
			'ip'         => $ip,
			'rule_id'    => $rule,
			'category'   => $category,
			'method'     => self::raw_server( 'REQUEST_METHOD' ),
			'uri'        => self::address(),
			'target'     => self::target(),
			'location'   => $location,
			'excerpt'    => $excerpt,
			'user_agent' => self::raw_server( 'HTTP_USER_AGENT' ),
		);
	}

	/**
	 * What the parameters in TARGETS say about the current request, URL-encoded. Query and form fields are kept apart,
	 * because plugins do not agree on which one counts when both are sent.
	 *
	 * @return string Empty when there are none.
	 */
	private static function target() {
		$names  = array_flip( self::TARGETS );
		$target = http_build_query(
			array(
				// phpcs:ignore WordPress.Security.NonceVerification.Recommended -- compared and logged only, encoded here.
				'query' => self::hide_secrets( array_intersect_key( $_GET, $names ) ),
				// phpcs:ignore WordPress.Security.NonceVerification.Missing -- compared and logged only, encoded here.
				'body'  => self::hide_secrets( array_intersect_key( $_POST, $names ) ),
			),
			'',
			'&'
		);
		return substr( $target, 0, self::MAX_TARGET );
	}

	/**
	 * Compares the current request with the rules. A match that an exception covers does not count.
	 *
	 * @return array[] See Inspection::run().
	 */
	public static function evaluate() {
		self::$exceptions = null;

		$json       = self::json_body();
		$inspection = new Inspection(
			RuleSet::active()['rules'],
			function ( $rule, $location ) {
				return self::is_excepted( $rule, $location );
			}
		);
		return $inspection->run(
			array(
				'agent'  => self::raw_server( 'HTTP_USER_AGENT' ),
				// Not parsed as a URL: for "//.env/x" that would give "/x".
				'path'   => explode( '?', self::raw_server( 'REQUEST_URI' ), 2 )[0],
				// phpcs:ignore WordPress.Security.NonceVerification.Recommended -- compared with the rules only, sanitized before it is logged.
				'query'  => wp_unslash( $_GET ),
				// phpcs:ignore WordPress.Security.NonceVerification.Missing -- compared with the rules only, sanitized before it is logged.
				'body'   => wp_unslash( $_POST ),
				'json'   => null === $json ? array() : $json,
				'is_cut' => null === $json,
			)
		);
	}

	/**
	 * Replaces what is below the name of a secret.
	 *
	 * @param array $fields Fields.
	 * @return array
	 */
	private static function hide_secrets( array $fields ) {
		foreach ( $fields as $key => $value ) {
			if ( is_string( $key ) && Rules::is_secret( $key ) ) {
				$fields[ $key ] = self::HIDDEN;
			} elseif ( is_array( $value ) ) {
				$fields[ $key ] = self::hide_secrets( $value );
			}
		}
		return $fields;
	}

	/**
	 * Address of the current request for the log, without the values of parameters that hold a secret.
	 *
	 * @return string
	 */
	private static function address() {
		$parts = explode( '?', self::raw_server( 'REQUEST_URI' ), 2 );
		if ( ! isset( $parts[1] ) ) {
			return $parts[0];
		}
		$query = preg_replace_callback(
			'/([^&;=]++)=[^&;]*+/',
			function ( $found ) {
				foreach ( explode( '[', urldecode( $found[1] ) ) as $name ) {
					if ( Rules::is_secret( rtrim( $name, ']' ) ) ) {
						return $found[1] . '=' . self::HIDDEN;
					}
				}
				return $found[0];
			},
			$parts[1]
		);
		return $parts[0] . '?' . $query;
	}

	/**
	 * Whether an exception covers a rule that matched. The exceptions are read once per request.
	 *
	 * @param string $rule     Rule ID.
	 * @param string $location Part of the request.
	 * @return bool
	 */
	private static function is_excepted( $rule, $location ) {
		if ( null === self::$exceptions ) {
			self::$exceptions = Exceptions::for_request( self::raw_server( 'REQUEST_URI' ), self::target() );
		}
		return Exceptions::cover( self::$exceptions, $rule, $location );
	}

	/**
	 * Decoded JSON request body. Like the form fields it is only compared with the rules.
	 *
	 * @return array|null Null when it is too large.
	 */
	private static function json_body() {
		if ( false === stripos( self::raw_server( 'CONTENT_TYPE' ), 'json' ) ) {
			return array();
		}
		$body = (string) file_get_contents( 'php://input', false, null, 0, self::MAX_JSON + 1 ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents -- request body.
		$data = strlen( $body ) > self::MAX_JSON ? null : json_decode( $body, true );
		if ( strlen( $body ) > self::MAX_JSON || JSON_ERROR_DEPTH === json_last_error() ) {
			return null;
		}
		return is_scalar( $data ) ? array( $data ) : (array) $data;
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

	/**
	 * Reads a $_SERVER value as it was sent, for matching. Sanitize it before any other use.
	 *
	 * @param string $key Key.
	 * @return string
	 */
	private static function raw_server( $key ) {
		return isset( $_SERVER[ $key ] ) && is_string( $_SERVER[ $key ] ) ? wp_unslash( $_SERVER[ $key ] ) : ''; // phpcs:ignore WordPress.Security.ValidatedSanitizedInput -- compared with the rules, which need the original; Log::sanitize() cleans what is stored.
	}
}
