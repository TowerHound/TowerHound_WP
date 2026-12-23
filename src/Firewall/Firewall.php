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
 * Inspects incoming requests and blocks the ones that carry known attack patterns.
 *
 * Runs at the very start of "plugins_loaded", before other plugins act on the request. Nothing is read from the
 * database for a clean request: settings, the allowlist and the current user are only looked up after a rule
 * matched. Logged-in users who may post unfiltered HTML (administrators, editors) are never blocked, because
 * their normal work (custom HTML, code snippets) looks like the payloads these rules detect.
 *
 * The rules have to see the request as it was sent: sanitizing removes the very payloads they look for. Raw values are
 * therefore only compared with the rules and never used for anything else. What is kept of them, the log entry, is
 * sanitized in Log::sanitize() before it is stored.
 */
final class Firewall {

	const MAX_VALUES = 500;
	const MAX_DEPTH  = 6;
	const MAX_JSON   = 65536;

	/**
	 * Number of values inspected in the current request.
	 *
	 * @var int
	 */
	private static $inspected = 0;

	/**
	 * Registers the request hook.
	 */
	public static function register() {
		if ( defined( 'TOWERHOUND_DISABLE_FIREWALL' ) && TOWERHOUND_DISABLE_FIREWALL ) {
			return;
		}
		if ( ( defined( 'WP_CLI' ) && WP_CLI ) || 'cli' === PHP_SAPI ) {
			return;
		}
		add_action( 'plugins_loaded', array( __CLASS__, 'inspect' ), -99999 );
	}

	/**
	 * Inspects the current request and blocks it on a match.
	 */
	public static function inspect() {
		$hit = self::evaluate();
		if ( null === $hit ) {
			return;
		}

		$ip = Ip::client( (string) Settings::get( 'ip_source' ) );
		if ( self::is_exempt( $ip ) ) {
			return;
		}

		Log::add(
			array(
				'ip'         => $ip,
				'rule_id'    => $hit['id'],
				'category'   => $hit['category'],
				'method'     => self::raw_server( 'REQUEST_METHOD' ),
				'uri'        => self::raw_server( 'REQUEST_URI' ),
				'location'   => $hit['location'],
				'excerpt'    => $hit['excerpt'],
				'user_agent' => self::raw_server( 'HTTP_USER_AGENT' ),
			)
		);
		self::block();
	}

	/**
	 * Returns the first rule match of the current request, or null.
	 *
	 * @return array|null {id, category, excerpt, location}
	 */
	public static function evaluate() {
		self::$inspected = 0;

		$agent = self::raw_server( 'HTTP_USER_AGENT' );
		$hit   = Rules::match( $agent, Rules::agent_rules() );
		if ( $hit ) {
			return $hit + array( 'location' => 'header:user-agent' );
		}

		$path = (string) wp_parse_url( self::raw_server( 'REQUEST_URI' ), PHP_URL_PATH );
		$hit  = Rules::match( $path, Rules::path_rules() );
		if ( $hit ) {
			return $hit + array( 'location' => 'path' );
		}

		$rules = Rules::parameter_rules();

		// phpcs:ignore WordPress.Security.NonceVerification.Recommended -- compared with the rules only, sanitized before it is logged.
		$hit = self::walk( wp_unslash( $_GET ), 'query', $rules, 0 );
		if ( $hit ) {
			return $hit;
		}

		// phpcs:ignore WordPress.Security.NonceVerification.Missing -- compared with the rules only, sanitized before it is logged.
		$hit = self::walk( wp_unslash( $_POST ), 'body', $rules, 0 );
		if ( $hit ) {
			return $hit;
		}

		$json = self::json_body();
		if ( is_array( $json ) ) {
			$hit = self::walk( $json, 'json', $rules, 0 );
			if ( $hit ) {
				return $hit;
			}
		}
		return null;
	}

	/**
	 * Recursively matches keys and values.
	 *
	 * @param mixed   $data   Data.
	 * @param string  $prefix Location prefix.
	 * @param array[] $rules  Rules.
	 * @param int     $depth  Depth.
	 * @return array|null
	 */
	private static function walk( $data, $prefix, array $rules, $depth ) {
		if ( ! is_array( $data ) || $depth > self::MAX_DEPTH ) {
			return null;
		}
		foreach ( $data as $key => $value ) {
			if ( ++self::$inspected > self::MAX_VALUES ) {
				return null;
			}
			$key      = (string) $key;
			$location = $prefix . ':' . $key;

			$hit = Rules::match( $key, $rules );
			if ( $hit ) {
				return $hit + array( 'location' => $location );
			}
			if ( self::is_secret_field( $key ) ) {
				continue;
			}
			if ( is_array( $value ) ) {
				$hit = self::walk( $value, $location, $rules, $depth + 1 );
			} elseif ( is_scalar( $value ) ) {
				$hit = Rules::match( (string) $value, $rules );
				if ( $hit ) {
					$hit += array( 'location' => $location );
				}
			}
			if ( $hit ) {
				return $hit;
			}
		}
		return null;
	}

	/**
	 * Password fields are neither inspected nor logged: a password may legitimately contain any character.
	 *
	 * @param string $key Field name.
	 * @return bool
	 */
	private static function is_secret_field( $key ) {
		$key = strtolower( $key );
		return 'pwd' === $key || false !== strpos( $key, 'pass' ) || false !== strpos( $key, 'secret' ) || false !== strpos( $key, 'token' );
	}

	/**
	 * Decoded JSON request body, or null. Like the form fields it is only compared with the rules.
	 *
	 * @return array|null
	 */
	private static function json_body() {
		$type   = strtolower( self::raw_server( 'CONTENT_TYPE' ) );
		$length = (int) self::raw_server( 'CONTENT_LENGTH' );
		if ( false === strpos( $type, 'json' ) || $length <= 0 || $length > self::MAX_JSON ) {
			return null;
		}
		$body = file_get_contents( 'php://input' ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents -- request body.
		$data = is_string( $body ) ? json_decode( $body, true ) : null;
		return is_array( $data ) ? $data : null;
	}

	/**
	 * Whether the request must not be blocked: allowlisted IP or a user who may post unfiltered HTML.
	 *
	 * @param string $ip Client IP.
	 * @return bool
	 */
	private static function is_exempt( $ip ) {
		if ( '' !== $ip && Ip::in_ranges( $ip, (array) Settings::get( 'allowlist_ips' ) ) ) {
			return true;
		}
		return function_exists( 'current_user_can' ) && current_user_can( 'unfiltered_html' );
	}

	/**
	 * Sends the block response and ends the request.
	 */
	private static function block() {
		if ( ! headers_sent() ) {
			nocache_headers();
		}
		// The firewall runs before "init". Translating here would load the text domain too early (WordPress 6.7+
		// reports that as a notice), so the response uses the translation only once WordPress allows it.
		$title   = 'Request blocked';
		$message = 'This request was blocked by the site firewall because it looks like an attack. If you believe this is a mistake, contact the site administrator.';
		if ( did_action( 'after_setup_theme' ) ) {
			$title   = __( 'Request blocked', 'towerhound' );
			$message = __( 'This request was blocked by the site firewall because it looks like an attack. If you believe this is a mistake, contact the site administrator.', 'towerhound' );
		}
		wp_die( esc_html( $message ), esc_html( $title ), array( 'response' => 403 ) );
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
