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
 * Refuses blocked addresses, inspects the other requests and blocks the ones that carry known attack patterns.
 *
 * Runs at the very start of "plugins_loaded", before other plugins act on the request. Nothing is read from the
 * database for a clean request: the blocked addresses and the source of the visitor's address are autoloaded options,
 * and settings, exceptions, the allowlist and the current user are only looked up after a block or a rule matched.
 * Logged-in users who may post unfiltered HTML (administrators, editors) are never blocked, because their normal work
 * (custom HTML, code snippets) looks like the payloads these rules detect.
 *
 * In log only mode a request that matches a rule is logged and let through. Blocked addresses are refused all the same.
 *
 * The rules have to see the request as it was sent: sanitizing removes the very payloads they look for. Raw values are
 * therefore only compared with the rules and never used for anything else. What is kept of them, the log entry, is
 * sanitized in Log::sanitize() before it is stored.
 */
final class Firewall {

	/**
	 * How much of a request is looked at: bytes of text, not counting files that are encoded in it, and values that are
	 * more than a plain word or number. The rest of a larger request is let through, because imports and other software
	 * send such requests as well, but it is logged: an attack could hide behind the first part.
	 */
	const MAX_BYTES  = 2097152;
	const MAX_VALUES = 50000;

	/** Bytes of a JSON body that is decoded. */
	const MAX_JSON = 2097152;

	/** Bytes of the name of a field that are kept. */
	const MAX_NAME = 191;

	/** Bytes of the target of a request that are kept. */
	const MAX_TARGET = 255;

	/**
	 * Parameters that choose the code that gets a request, whatever its path is: WordPress takes "rest_route" on every
	 * page, and admin-ajax.php has one path for the actions of all plugins.
	 */
	const TARGETS = array( 'rest_route', 'action', 'wc-ajax', 'wc-api' );

	/**
	 * Bytes inspected in the current request.
	 *
	 * @var int
	 */
	private static $bytes = 0;

	/**
	 * Number of values inspected in the current request.
	 *
	 * @var int
	 */
	private static $values = 0;

	/**
	 * First part of the current request that was not checked completely.
	 *
	 * @var array|null {id, category, excerpt, location}
	 */
	private static $limit = null;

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
	 */
	public static function register( $inspect ) {
		if ( defined( 'TOWERHOUND_DISABLE_FIREWALL' ) && TOWERHOUND_DISABLE_FIREWALL ) {
			return;
		}
		if ( ( defined( 'WP_CLI' ) && WP_CLI ) || 'cli' === PHP_SAPI ) {
			return;
		}
		add_action( 'plugins_loaded', array( __CLASS__, 'check_address' ), -100000 );
		if ( $inspect ) {
			add_action( 'plugins_loaded', array( __CLASS__, 'inspect' ), -99999 );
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
		self::block( false );
	}

	/**
	 * Inspects the current request and blocks it on a match. In log only mode, and when a request is too large to be
	 * checked completely, it is only logged.
	 */
	public static function inspect() {
		$hit = self::evaluate();
		if ( null === $hit ) {
			return;
		}

		$ip = Ip::client( (string) Settings::get( 'ip_source' ) );
		if ( self::is_exempt( $ip, 'unfiltered_html' ) ) {
			return;
		}

		$entry = self::entry( $ip, $hit['id'], $hit['category'], $hit['location'], $hit['excerpt'] );
		if ( Rules::LIMIT === $hit['category'] ) {
			Log::add_once( $entry, MINUTE_IN_SECONDS );
			return;
		}

		$log_only = (bool) Settings::get( 'firewall_log_only' );
		Log::add( $entry, $log_only );
		if ( ! $log_only ) {
			self::block( true );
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
			'uri'        => self::raw_server( 'REQUEST_URI' ),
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
				'query' => array_intersect_key( $_GET, $names ),
				// phpcs:ignore WordPress.Security.NonceVerification.Missing -- compared and logged only, encoded here.
				'body'  => array_intersect_key( $_POST, $names ),
			),
			'',
			'&'
		);
		return substr( $target, 0, self::MAX_TARGET );
	}

	/**
	 * Returns the first rule match of the current request that no exception covers. Without one, returns what was not
	 * checked completely, or null.
	 *
	 * @return array|null {id, category, excerpt, location}
	 */
	public static function evaluate() {
		self::$bytes      = 0;
		self::$values     = 0;
		self::$limit      = null;
		self::$exceptions = null;

		$path  = (string) wp_parse_url( self::raw_server( 'REQUEST_URI' ), PHP_URL_PATH );
		$rules = Rules::parameter_rules();

		$hit = self::check( self::raw_server( 'HTTP_USER_AGENT' ), 'header:user-agent', Rules::agent_rules() );
		$hit = $hit ? $hit : self::check( $path, 'path', Rules::path_rules() );
		// phpcs:ignore WordPress.Security.NonceVerification.Recommended -- compared with the rules only, sanitized before it is logged.
		$hit = $hit ? $hit : self::walk( wp_unslash( $_GET ), 'query', $rules );
		// phpcs:ignore WordPress.Security.NonceVerification.Missing -- compared with the rules only, sanitized before it is logged.
		$hit = $hit ? $hit : self::walk( wp_unslash( $_POST ), 'body', $rules );
		$hit = $hit ? $hit : self::walk( self::json_body(), 'json', $rules );
		return $hit ? $hit : self::$limit;
	}

	/**
	 * Recursively matches keys and values.
	 *
	 * @param array   $data   Data.
	 * @param string  $prefix Location prefix.
	 * @param array[] $rules  Rules.
	 * @return array|null
	 */
	private static function walk( array $data, $prefix, array $rules ) {
		foreach ( $data as $key => $value ) {
			$location = substr( $prefix . ':' . self::name( $key ), 0, self::MAX_NAME );
			if ( is_string( $key ) ) {
				$hit = self::inspect_value( $key, $location, $rules );
				if ( $hit ) {
					return $hit;
				}
				if ( self::is_secret_field( substr( $key, 0, self::MAX_NAME ) ) ) {
					continue;
				}
			}
			$hit = null;
			if ( is_array( $value ) ) {
				$hit = self::walk( $value, $location, $rules );
			} elseif ( is_string( $value ) ) {
				$hit = self::inspect_value( $value, $location, $rules );
			}
			if ( $hit ) {
				return $hit;
			}
			if ( self::is_exhausted() ) {
				return null;
			}
		}
		return null;
	}

	/**
	 * Name of a field for the log. No two fields may look the same there, because exceptions are made from it: what the
	 * log would remove or change, and the ":" between the parts, is written as a backslash and two hexadecimal digits.
	 *
	 * @param int|string $key Name.
	 * @return string
	 */
	private static function name( $key ) {
		$key  = substr( (string) $key, 0, self::MAX_NAME );
		$text = preg_match( '//u', $key ) ? '' : '\x80-\xFF';
		return (string) preg_replace_callback(
			'/[\x00-\x1F\x7F%:\\\\\[\]' . $text . ']|^ | $|(?<= ) /D',
			function ( $found ) {
				return sprintf( '\\%02X', ord( $found[0] ) );
			},
			$key
		);
	}

	/**
	 * Matches a key or value, as long as there was not too much before it.
	 *
	 * @param string  $value    Text.
	 * @param string  $location Part of the request.
	 * @param array[] $rules    Rules.
	 * @return array|null
	 */
	private static function inspect_value( $value, $location, array $rules ) {
		$text          = Rules::reduce( $value );
		self::$bytes  += '' === $text ? strlen( $value ) >> 4 : strlen( $text ); // The check of a plain value takes little time.
		self::$values += '' === $text ? 0 : 1;
		if ( self::is_exhausted() ) {
			return self::judge( Rules::limit( 'More than the firewall looks at' ), $location );
		}
		$hit = Rules::find_code( $value );
		if ( $hit && ! self::is_excepted( $hit['id'], $location ) ) {
			return self::judge( $hit, $location );
		}
		return self::check( $text, $location, $rules );
	}

	/**
	 * Matches a text. A rule that an exception covers is passed over, the others still count.
	 *
	 * @param string  $text     Text.
	 * @param string  $location Part of the request.
	 * @param array[] $rules    Rules.
	 * @return array|null
	 */
	private static function check( $text, $location, array $rules ) {
		$skip = function ( $rule ) use ( $location ) {
			return self::is_excepted( $rule, $location );
		};
		return self::judge( Rules::match( $text, $rules, $skip ), $location );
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
	 * Whether the rest of the request is not looked at.
	 *
	 * @return bool
	 */
	private static function is_exhausted() {
		return self::$bytes > self::MAX_BYTES || self::$values > self::MAX_VALUES;
	}

	/**
	 * Adds the location to a match. What was not checked completely is set aside, because an attack may still follow.
	 *
	 * @param array|null $hit      Result of a check, see Rules::match().
	 * @param string     $location Part of the request.
	 * @return array|null
	 */
	private static function judge( $hit, $location ) {
		if ( ! $hit ) {
			return null;
		}
		$hit['location'] = $location;
		if ( Rules::LIMIT !== $hit['category'] ) {
			return $hit;
		}
		self::$limit = self::$limit ? self::$limit : $hit;
		return null;
	}

	/**
	 * Password fields are neither inspected nor logged: a password may legitimately contain any character. Words that only
	 * contain "pass", such as "passenger", are not one.
	 *
	 * @param string $key Field name.
	 * @return bool
	 */
	private static function is_secret_field( $key ) {
		$words = (string) preg_replace( '/(?<=[a-z0-9])(?=[A-Z])/', '_', $key ); // From newPass to new_Pass.
		return 1 === preg_match( '/passw(?:or)?[dt]|passphrase|passcode|(?:^|[^a-z])(?:user|login|new|old|re)?(?:pass|pwd|secret|token)(?:$|[^a-z])|(?:csrf|xsrf|access|refresh|auth|api|client)(?:token|secret)$/i', $words );
	}

	/**
	 * Decoded JSON request body. Like the form fields it is only compared with the rules.
	 *
	 * @return array
	 */
	private static function json_body() {
		if ( false === stripos( self::raw_server( 'CONTENT_TYPE' ), 'json' ) ) {
			return array();
		}
		$body = (string) file_get_contents( 'php://input', false, null, 0, self::MAX_JSON + 1 ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents -- request body.
		$data = strlen( $body ) > self::MAX_JSON ? null : json_decode( $body, true );
		if ( strlen( $body ) > self::MAX_JSON || JSON_ERROR_DEPTH === json_last_error() ) {
			self::judge( Rules::limit( 'More than the firewall looks at' ), 'json' );
		}
		return is_string( $data ) ? array( $data ) : ( is_array( $data ) ? $data : array() );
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
	 * @param bool $is_attack Whether the request looked like an attack; otherwise its address is blocked.
	 */
	private static function block( $is_attack ) {
		Traffic::mark_blocked();
		// A page cache must not keep this answer and show it to everyone else.
		if ( ! defined( 'DONOTCACHEPAGE' ) ) {
			define( 'DONOTCACHEPAGE', true ); // phpcs:ignore WordPress.NamingConventions.PrefixAllGlobals.NonPrefixedConstantFound -- the name that cache plugins look for.
		}
		if ( ! headers_sent() ) {
			nocache_headers();
			status_header( 403 ); // wp_die() leaves the status alone for XML-RPC requests.
		}
		// The firewall runs before "init". Translating here would load the text domain too early (WordPress 6.7+
		// reports that as a notice), so the response uses the translation only once WordPress allows it.
		$title   = 'Request blocked';
		$message = $is_attack
			? 'This request was blocked by the site firewall because it looks like an attack. If you believe this is a mistake, contact the site administrator.'
			: 'Your address was blocked by the administrator of this site. If you believe this is a mistake, contact the site administrator.';
		if ( did_action( 'after_setup_theme' ) ) {
			$title   = __( 'Request blocked', 'towerhound' );
			$message = $is_attack
				? __( 'This request was blocked by the site firewall because it looks like an attack. If you believe this is a mistake, contact the site administrator.', 'towerhound' )
				: __( 'Your address was blocked by the administrator of this site. If you believe this is a mistake, contact the site administrator.', 'towerhound' );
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
