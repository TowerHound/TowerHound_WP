<?php
/**
 * Request firewall.
 *
 * @package TowerHound
 */

namespace TowerHound\Firewall;

use TowerHound\Connect\Wake;
use TowerHound\Early\Guard;
use TowerHound\Login\LoginGuard;
use TowerHound\Support\Ip;
use TowerHound\Support\Network;
use TowerHound\Support\Settings;

defined( 'ABSPATH' ) || exit;

/**
 * Refuses blocked addresses, known bad ones, those from blocked countries and those that send too many requests, inspects the other requests and blocks the ones
 * that carry known attack patterns.
 *
 * Runs at the very start of "plugins_loaded", before other plugins act on the request. Nothing is read from the
 * database for a clean request: the blocked addresses, the rules and the source of the visitor's address are autoloaded options,
 * and settings, exceptions, the allowlist and the current user are only looked up after a block or a rule matched. The
 * list of known bad addresses and the country data are files of which a few bytes are read; both are off by default, and so is the request limit. When that is on, a site without a persistent object cache counts in the database.
 * Logged-in users who may post unfiltered HTML (administrators, editors) are never blocked, because their normal work
 * (custom HTML, code snippets) looks like the payloads these rules detect.
 *
 * In log only mode a request that matches a rule, is over the limit or comes from a known bad address or a blocked country is logged and let through. Blocked addresses are refused all the same.
 * A rule can also be one that only records. That does not keep the others from blocking the same request.
 *
 * What is compared and what is kept of a request is up to Request.
 */
final class Firewall {

	/** Actions of wp-login.php that are not about a login: the password of a post, the confirmation of a request about own data, and leaving. */
	const NO_LOGIN = array( 'postpass', 'confirmaction', 'logout' );

	/**
	 * User who came with a valid login cookie, 0 for none. The current user can be another one: plugins that log somebody in set it first.
	 *
	 * @var int
	 */
	private static $visitor = 0;

	/**
	 * Users that were created in this request.
	 *
	 * @var int[]
	 */
	private static $created = array();

	/**
	 * Registers the request hooks. Blocked addresses are refused even when the inspection is switched off.
	 *
	 * @param bool $inspect Whether to inspect requests for attack patterns.
	 * @param bool $limit   Whether to limit the requests of an address.
	 * @param bool $logins  Whether logins from some countries are refused.
	 */
	public static function register( $inspect, $limit, $logins = false ) {
		if ( defined( 'TOWERHOUND_DISABLE_FIREWALL' ) && TOWERHOUND_DISABLE_FIREWALL ) {
			return;
		}
		if ( ( defined( 'WP_CLI' ) && WP_CLI ) || 'cli' === PHP_SAPI ) {
			return;
		}
		add_action( 'plugins_loaded', array( __CLASS__, 'check_address' ), -100000 );
		if ( $logins ) {
			add_action( 'login_init', array( __CLASS__, 'check_login' ), -100000 );
			add_filter( 'authenticate', array( __CLASS__, 'check_credentials' ), 98 ); // After WordPress, which would overwrite the result, and before LoginGuard.
			add_action( 'wp_authenticate_application_password_errors', array( __CLASS__, 'check_application_password' ) );
			add_action( 'auth_cookie_valid', array( __CLASS__, 'remember_visitor' ), 10, 2 );
			add_action( 'user_register', array( __CLASS__, 'remember_created' ) );
			add_action( 'set_auth_cookie', array( __CLASS__, 'check_cookie' ), -100000, 4 );
		}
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
		if ( '' === $range ) {
			if ( $boot['ip_list'] ) {
				self::check_list( $ip );
			}
			// The wake-up request does nothing and carries nothing, whoever sends it.
			if ( 'site' === $boot['country'] && ! Wake::is_plain() && self::is_refused_country( $ip, $boot['countries'] ) ) {
				self::block( 'country' );
			}
			return;
		}
		if ( self::is_exempt( $ip, Network::capability() ) ) {
			return;
		}
		// One entry per minute shows that the address is still trying. A flood must not push everything else out.
		Log::add_once( self::request()->entry( $ip, 'ip.blocked', 'address', '', $range ), MINUTE_IN_SECONDS );
		self::block( 'address' );
	}

	/**
	 * Ends the request if its address is on the list of TowerHound. The site itself, always allowed addresses, logged-in
	 * administrators and browsers in which one was logged in get through. That is only looked up for an address on the list.
	 *
	 * @param string $ip Client IP.
	 */
	private static function check_list( $ip ) {
		if ( ! IpList::has( IpList::file(), $ip ) || Ip::in_ranges( $ip, Ip::own() ) || self::is_exempt( $ip, Network::capability() ) || AdminCookie::is_there() ) {
			return;
		}
		$log_only = (bool) Settings::get( 'firewall_log_only' );
		Log::add_once( self::request()->entry( $ip, 'ip.listed', 'list', '', '' ), HOUR_IN_SECONDS, $log_only ? Log::LOG_ONLY : Log::REFUSED );
		if ( ! $log_only ) {
			IpList::count();
			self::block( 'listed' );
		}
	}

	/**
	 * Whether a request is refused because of its country, which is then logged and counted. Without the data, or for an address whose
	 * country is not known, it is not. The exemptions are those of check_list(), and only looked up for a blocked country.
	 *
	 * @param string   $ip           Client IP.
	 * @param string[] $countries    Blocked countries.
	 * @param bool     $can_ask_user Whether WordPress knows the current user already.
	 * @return bool
	 */
	private static function is_refused_country( $ip, array $countries, $can_ask_user = true ) {
		$country = CountryList::code_of( CountryList::file(), $ip );
		if ( ! in_array( $country, $countries, true ) || Ip::in_ranges( $ip, Ip::own() ) || self::is_exempt( $ip, $can_ask_user ? Network::capability() : '' ) || AdminCookie::is_there() ) {
			return false;
		}
		$log_only = (bool) Settings::get( 'firewall_log_only' );
		Log::add_once( self::request()->entry( $ip, 'ip.country', 'country', '', $country ), HOUR_IN_SECONDS, $log_only ? Log::LOG_ONLY : Log::REFUSED, 0, Log::MAX_COUNTRY );
		if ( $log_only ) {
			return false;
		}
		CountryList::count();
		return true;
	}

	/**
	 * Ends a request for the login screen if logins from its country are refused. Plugins that move this screen use the same hook.
	 */
	public static function check_login() {
		$action = isset( $_REQUEST['action'] ) && ! isset( $_GET['key'] ) ? $_REQUEST['action'] : ''; // phpcs:ignore WordPress.Security.NonceVerification, WordPress.Security.ValidatedSanitizedInput -- only compared. With "key", WordPress resets a password whatever the action is.
		if ( ! in_array( $action, self::NO_LOGIN, true ) && self::is_refused_login() ) {
			self::block( 'country' );
		}
	}

	/**
	 * Refuses a user name and password from a blocked country, for the ways to log in that do not use the login screen: XML-RPC and
	 * the forms of shops and themes.
	 *
	 * @param \WP_User|\WP_Error|null $user Result so far.
	 * @return \WP_User|\WP_Error|null
	 */
	public static function check_credentials( $user ) {
		if ( ! self::is_refused_login() ) {
			return $user;
		}
		remove_action( 'wp_login_failed', array( LoginGuard::class, 'login_failed' ) ); // It does not matter how often they try.
		return new \WP_Error( 'towerhound_country', self::login_error() );
	}

	/**
	 * Refuses an application password from a blocked country.
	 *
	 * @param \WP_Error $error Error to add to.
	 */
	public static function check_application_password( $error ) {
		// WordPress is finding out who the user is, so it must not be asked for that.
		if ( self::is_refused_login( false ) ) {
			$error->add( 'towerhound_country', self::login_error(), array( 'status' => 403 ) );
		}
	}

	/**
	 * Remembers who came with a valid login cookie.
	 *
	 * @param array    $elements Parts of the cookie.
	 * @param \WP_User $user     User.
	 */
	public static function remember_visitor( $elements, $user ) {
		self::$visitor = (int) $user->ID;
	}

	/**
	 * Remembers a user that was created in this request.
	 *
	 * @param int $id User.
	 */
	public static function remember_created( $id ) {
		self::$created[] = (int) $id;
	}

	/**
	 * Ends a request that is about to log somebody in from a blocked country. That covers the ways without a password, such as links in
	 * an email or another service, and comes before the browser gets the cookie.
	 *
	 * Not a login is a new cookie for who is logged in already, for example after they changed their password, or one for an account that
	 * was just created: a shop does that at the checkout, and the order would be lost.
	 *
	 * @param string $cookie     Cookie.
	 * @param int    $expire     When the browser forgets it.
	 * @param int    $expiration When it is no longer valid.
	 * @param int    $id         User who is logged in.
	 */
	public static function check_cookie( $cookie, $expire, $expiration, $id ) {
		$id = (int) $id;
		if ( $id === self::$visitor || in_array( $id, self::$created, true ) ) {
			return;
		}
		// An administrator who switches to another user.
		$visitor = self::$visitor ? get_userdata( self::$visitor ) : false;
		if ( $visitor && user_can( $visitor, Network::capability() ) ) {
			return;
		}
		// The current user is the one who is being logged in, so their rights do not count yet.
		if ( self::is_refused_login( false ) ) {
			self::block( 'country' );
		}
	}

	/**
	 * Whether a login is refused because of its country.
	 *
	 * @param bool $can_ask_user See is_refused_country().
	 * @return bool
	 */
	private static function is_refused_login( $can_ask_user = true ) {
		$boot = Settings::boot();
		return self::is_refused_country( Ip::client( $boot['ip_source'] ), $boot['countries'], $can_ask_user );
	}

	/**
	 * Message for a refused login.
	 *
	 * @return string
	 */
	private static function login_error() {
		return __( '<strong>Error:</strong> This site does not allow logins from the country your address belongs to.', 'towerhound' );
	}

	/**
	 * Counts the request and ends it if there were too many from its address. The site itself, always allowed addresses and
	 * logged-in administrators get through. Who that is costs queries, so it is only looked up when the limit is reached.
	 */
	public static function limit_rate() {
		$boot    = Settings::boot();
		$ip      = Ip::client( $boot['ip_source'] );
		$seconds = $boot['rate_minutes'] * MINUTE_IN_SECONDS;
		if ( ! RateLimit::is_exceeded( $ip, $boot['rate_limit'], $seconds ) || Ip::in_ranges( $ip, Ip::own() ) || self::is_exempt( $ip, Network::capability() ) ) {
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
		// In a network a right that somebody has on one site must not count for what all sites share.
		if ( self::is_exempt( $ip, Network::is_on() ? Network::capability() : 'unfiltered_html' ) ) {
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
	 * @param string $capability Capability, empty to leave out the user.
	 * @return bool
	 */
	private static function is_exempt( $ip, $capability ) {
		if ( '' !== $ip && Ip::in_ranges( $ip, (array) Settings::get( 'allowlist_ips' ) ) ) {
			return true;
		}
		return '' !== $capability && function_exists( 'current_user_can' ) && current_user_can( $capability );
	}

	/**
	 * Sends the block response and ends the request.
	 *
	 * @param string $why  "attack" when the request looks like one, "address" when its address is blocked, "listed" when it is
	 *                     on the list of TowerHound, "country" when its country is blocked, "rate" when there were too many
	 *                     requests.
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
		$translate = (bool) did_action( 'after_setup_theme' );
		$texts     = $translate ? BlockPage::translated( $why ) : BlockPage::texts( $why );
		$head      = 'country' === $why ? CountryList::head() : null;
		$source    = $head ? $head['sources'][0] : null;
		// Only the answer for browsers is a page. wp_die() answers AJAX, JSON and XML-RPC requests in their own format.
		add_filter(
			'wp_die_handler',
			static function () use ( $why, $status, $texts, $translate, $source ) {
				return static function () use ( $why, $status, $texts, $translate, $source ) {
					if ( ! headers_sent() ) {
						header( 'Content-Type: text/html; charset=UTF-8' );
					}
					$site = wp_specialchars_decode( (string) get_option( 'blogname' ), ENT_QUOTES ); // Stored with entities.
					// phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- BlockPage escapes what it is given.
					echo BlockPage::html( $why, $status, $texts, $site, $translate ? get_bloginfo( 'language' ) : 'en', $translate && is_rtl(), $source );
					exit;
				};
			},
			PHP_INT_MAX
		);
		wp_die( esc_html( $texts['reason'] . ' ' . $texts['advice'] ), esc_html( $texts['title'] ), array( 'response' => (int) $status ) );
	}
}
