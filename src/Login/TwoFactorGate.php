<?php
/**
 * Second step of a login.
 *
 * @package TowerHound
 */

namespace TowerHound\Login;

use TowerHound\Activity\Logins;

defined( 'ABSPATH' ) || exit;

/**
 * Makes sure that a password alone does not open an account that has or needs a second factor.
 *
 * WordPress makes a session when somebody logs in, whichever form or plugin that was. A session of such an account counts only
 * if it carries the mark of the second step. Without it the browser is treated as logged out everywhere: pages, admin-ajax.php and
 * the REST API. All it can do is to open the page that asks for the code, see TwoFactorPages, and that only for a short time. So it
 * does not matter what other plugins do during the login.
 *
 * Ways in without a session:
 * - Programs that send the password with each request, over XML-RPC or to a plugin that accepts it for the REST API, are refused.
 *   Nobody is there who could type a code.
 * - Application passwords are accepted. Only who is logged in completely can make one, they are long and random, and a stolen login
 *   password is no help in finding one. The security tweak "Block application passwords" turns them off for everybody.
 * - Plugins that let somebody in with something else than the password, such as a token of their own, decide that themselves. If
 *   they make a session of WordPress, as single sign-on usually does, the second step is asked for.
 */
final class TwoFactorGate {

	/** Session information: when the second factor was set up with which the login was completed. */
	const MARK = 'towerhound_two_factor';

	/** Session information: when somebody really logged in, if the second step has to follow. */
	const LOGIN = 'towerhound_login';

	/** Seconds in which the second step has to follow the password. Setting it up takes longer than typing a code. */
	const PATIENCE = 1800;

	/**
	 * Session whose cookie WordPress found valid last: {user ID, token}.
	 *
	 * @var array|null
	 */
	private static $cookie = null;

	/**
	 * Sessions whose cookies were valid in this request: user ID => token.
	 *
	 * @var string[]
	 */
	private static $sessions = array();

	/**
	 * User whose password was just right.
	 *
	 * @var int
	 */
	private static $by_password = 0;

	/**
	 * Login of this request that waits for the second step: {user, token, session}.
	 *
	 * @var array|null
	 */
	private static $waiting = null;

	/**
	 * User who completed the second step in the session of this request.
	 *
	 * @var int
	 */
	private static $passed = 0;

	/**
	 * Whether the password that is being checked comes from wp_signon(), which makes a session.
	 *
	 * @var bool
	 */
	private static $makes_session = false;

	/**
	 * User whose application password was right.
	 *
	 * @var int
	 */
	private static $by_application = 0;

	/**
	 * Whether a right password was just refused.
	 *
	 * @var bool
	 */
	private static $is_refused = false;

	/**
	 * Registers the hooks.
	 */
	public static function register() {
		if ( ! TwoFactor::is_active() ) {
			return;
		}
		add_action( 'auth_cookie_valid', array( __CLASS__, 'remember_cookie' ), 10, 2 );
		add_filter( 'determine_current_user', array( __CLASS__, 'current_user' ), PHP_INT_MAX );
		add_filter( 'attach_session_information', array( __CLASS__, 'mark_session' ), 10, 2 );

		add_filter( 'secure_signon_cookie', array( __CLASS__, 'remember_signon' ), PHP_INT_MAX );
		add_action( 'application_password_did_authenticate', array( __CLASS__, 'remember_application' ) );
		add_filter( 'authenticate', array( __CLASS__, 'authenticate' ), PHP_INT_MAX, 3 );
		add_filter( 'xmlrpc_login_error', array( __CLASS__, 'explain' ), 10, 2 );

		add_action( 'wp_login', array( __CLASS__, 'after_password' ), PHP_INT_MAX, 2 );
		add_action( 'login_init', array( __CLASS__, 'on_login_page' ) );
		add_action( 'auth_redirect', array( __CLASS__, 'check_cookie' ), -100000 );
		add_action( 'admin_init', array( __CLASS__, 'ask' ), -100000, 0 );
		add_action( 'template_redirect', array( __CLASS__, 'ask' ), -100000, 0 );
		add_action( 'login_form_' . TwoFactorPages::ACTION, array( TwoFactorPages::class, 'handle' ) );

		// A plugin that was loaded before this one may have asked already who the user is. WordPress has to find out again.
		if ( ! did_action( 'plugins_loaded' ) && ! empty( $GLOBALS['current_user'] ) ) {
			$GLOBALS['current_user'] = null; // phpcs:ignore WordPress.WP.GlobalVariablesOverride.Prohibited -- see above.
		}
	}

	/* ---- Sessions ---- */

	/**
	 * Notes which session a valid cookie belongs to. It is taken from the cookie that was checked, because a browser can send cookies
	 * of several sessions.
	 *
	 * @param array    $cookie Parts of the cookie.
	 * @param \WP_User $user   User.
	 */
	public static function remember_cookie( $cookie, $user ) {
		self::$cookie = array( (int) $user->ID, isset( $cookie['token'] ) ? (string) $cookie['token'] : '' );

		self::$sessions[ self::$cookie[0] ] = self::$cookie[1];
	}

	/**
	 * Treats a visitor as logged out as long as the second step of the login is missing.
	 *
	 * @param int|false $id User so far.
	 * @return int|false
	 */
	public static function current_user( $id ) {
		$cookie        = self::$cookie;
		self::$cookie  = null;
		self::$waiting = null;
		if ( ! $id || ! $cookie || (int) $id !== $cookie[0] ) {
			return $id; // Not logged in, or not by a cookie.
		}
		$user = get_userdata( $cookie[0] );
		if ( ! $user || ! TwoFactor::concerns( $user ) ) {
			return $id;
		}
		$sessions = \WP_Session_Tokens::get_instance( $user->ID );
		$session  = (array) $sessions->get( $cookie[1] );
		if ( self::is_complete( $session, $user->ID ) ) {
			self::$passed = $user->ID;
			return $id;
		}
		if ( isset( $session[ self::LOGIN ] ) && $session[ self::LOGIN ] > time() - self::PATIENCE ) {
			self::$waiting = array(
				'user'    => $user,
				'token'   => $cookie[1],
				'session' => $session,
			);
		} else {
			$sessions->destroy( $cookie[1] );
			unset( self::$sessions[ $user->ID ] );
		}
		return false;
	}

	/**
	 * Whether the second step of a session was completed with the second factor that the user has now.
	 *
	 * @param array $session Session information.
	 * @param int   $id      User.
	 * @return bool
	 */
	private static function is_complete( array $session, $id ) {
		$since = TwoFactor::since( $id );
		return $since > 0 && isset( $session[ self::MARK ] ) && (int) $session[ self::MARK ] === $since;
	}

	/**
	 * Marks a new session of somebody who completed the second step. WordPress makes one not only after a login, but also when
	 * somebody who is logged in changes their password or opens the login page.
	 *
	 * Otherwise it notes the time of the login, if the second step has to follow. A session that WordPress makes only because of the
	 * cookie of another one is no login: it takes over the time of that one. If that has none, because the second step was not needed
	 * then, the user has to log in again. A copied cookie must not be enough to set up a second factor.
	 *
	 * @param array $session Session information.
	 * @param int   $id      User.
	 * @return array
	 */
	public static function mark_session( $session, $id ) {
		if ( self::$passed > 0 && self::$passed === (int) $id ) {
			$session[ self::MARK ] = TwoFactor::since( $id );
			return $session;
		}
		$user = get_userdata( $id );
		if ( ! $user || ! TwoFactor::concerns( $user ) ) {
			return $session;
		}
		if ( self::$by_password === (int) $id || ! isset( self::$sessions[ $id ] ) ) {
			$session[ self::LOGIN ] = time();
			return $session;
		}
		$old = (array) \WP_Session_Tokens::get_instance( $id )->get( self::$sessions[ $id ] );
		if ( isset( $old[ self::LOGIN ] ) ) {
			$session[ self::LOGIN ] = $old[ self::LOGIN ];
			if ( isset( $old[ Logins::ENTRY ] ) ) {
				$session[ Logins::ENTRY ] = $old[ Logins::ENTRY ];
			}
		}
		return $session;
	}

	/**
	 * Whether a login of a user is not finished, because the second step has to follow.
	 *
	 * @param \WP_User $user User who just entered the password.
	 * @return bool
	 */
	public static function needs_code( $user ) {
		return self::$passed !== (int) $user->ID && TwoFactor::concerns( $user );
	}

	/**
	 * Whether a session lets its user in. A session that waits for the second step does not.
	 *
	 * @param array    $session Session information.
	 * @param \WP_User $user    User.
	 * @return bool
	 */
	public static function lets_in( array $session, $user ) {
		return self::is_complete( $session, $user->ID ) || ! TwoFactor::concerns( $user );
	}

	/**
	 * Login that waits for the second step.
	 *
	 * @return array|null {user, token, session}
	 */
	public static function waiting() {
		wp_get_current_user(); // Finds it.
		return self::$waiting;
	}

	/**
	 * Completes a login. The browser gets a new session, so that whoever knew the old one has nothing from it.
	 *
	 * @param \WP_User $user       User.
	 * @param bool     $end_others Whether all other sessions of the user end.
	 */
	public static function complete( $user, $end_others = false ) {
		$is_login = null !== self::$waiting;
		$sessions = \WP_Session_Tokens::get_instance( $user->ID );
		$token    = self::$waiting ? self::$waiting['token'] : wp_get_session_token();
		$session  = (array) $sessions->get( $token );
		// WordPress keeps a login for two days, or for two weeks if the user wants to be remembered.
		$remember = isset( $session['expiration'], $session['login'] ) && $session['expiration'] - $session['login'] > 3 * DAY_IN_SECONDS;
		if ( $end_others ) {
			$sessions->destroy_all();
		} else {
			$sessions->destroy( $token );
		}
		self::$waiting = null;
		self::$passed  = (int) $user->ID;
		// What this request prints afterwards, such as the nonces of a page, belongs to the new session.
		$use = function ( $cookie ) {
			$_COOKIE[ LOGGED_IN_COOKIE ] = $cookie;
		};
		add_action( 'set_logged_in_cookie', $use );
		wp_set_auth_cookie( $user->ID, $remember );
		remove_action( 'set_logged_in_cookie', $use );
		wp_set_current_user( $user->ID );
		if ( $is_login ) {
			Logins::completed( $user, $session );
		}
	}

	/**
	 * Gives up a login that waits for the second step.
	 */
	public static function cancel() {
		if ( self::$waiting ) {
			\WP_Session_Tokens::get_instance( self::$waiting['user']->ID )->destroy( self::$waiting['token'] );
			self::$waiting = null;
			wp_clear_auth_cookie();
		}
	}

	/* ---- Passwords ---- */

	/**
	 * Notes that the password that is checked next will make a session.
	 *
	 * @param bool $secure Left as it is.
	 * @return bool
	 */
	public static function remember_signon( $secure ) {
		self::$makes_session = true;
		return $secure;
	}

	/**
	 * Notes that an application password was right.
	 *
	 * @param \WP_User $user User.
	 */
	public static function remember_application( $user ) {
		self::$by_application = (int) $user->ID;
	}

	/**
	 * Refuses a right password where nobody can be asked for the code. Where a session is made, that one waits for the second step.
	 *
	 * @param \WP_User|\WP_Error|null $user     Result so far.
	 * @param string                  $name     User name, empty when WordPress looks for a cookie.
	 * @param string                  $password Password.
	 * @return \WP_User|\WP_Error|null
	 */
	public static function authenticate( $user, $name = '', $password = '' ) {
		$makes_session       = self::$makes_session;
		self::$makes_session = false;
		self::$is_refused    = false;
		self::$by_password   = $user instanceof \WP_User && ! empty( $name ) && ! empty( $password ) ? (int) $user->ID : 0;
		if ( ! $user instanceof \WP_User || ! TwoFactor::concerns( $user ) || in_array( (int) $user->ID, array( self::$passed, self::$by_application ), true ) ) {
			return $user;
		}
		// What is called over an interface can hand out a token of its own after that.
		$is_interface = ( defined( 'XMLRPC_REQUEST' ) && XMLRPC_REQUEST ) || ( defined( 'REST_REQUEST' ) && REST_REQUEST );
		if ( $makes_session && ! $is_interface ) {
			return $user;
		}
		self::$is_refused = true;
		return new \WP_Error( 'towerhound_two_factor', self::message() );
	}

	/**
	 * The same as was_refused(), without ending it.
	 *
	 * @return bool
	 */
	public static function is_refused() {
		return self::$is_refused;
	}

	/**
	 * Whether the failed login that is being reported had the right password. It must not lock out the address: programs of the user
	 * try again and again. Reading it ends it.
	 *
	 * @return bool
	 */
	public static function was_refused() {
		$is_refused       = self::$is_refused;
		self::$is_refused = false;
		return $is_refused;
	}

	/**
	 * Tells a program why XML-RPC does not accept the password. WordPress would say that it is wrong.
	 *
	 * @param \IXR_Error $error  Error for the program.
	 * @param \WP_Error  $reason Error of the login.
	 * @return \IXR_Error
	 */
	public static function explain( $error, $reason ) {
		return is_wp_error( $reason ) && 'towerhound_two_factor' === $reason->get_error_code() ? new \IXR_Error( 403, wp_strip_all_tags( self::message() ) ) : $error;
	}

	/**
	 * Says what to do instead.
	 *
	 * @return string
	 */
	private static function message() {
		return __( '<strong>Error:</strong> This account uses two-factor login, so its password is not accepted here. Log in on the login page of the site. For a program, make an application password in your profile.', 'towerhound' );
	}

	/* ---- The way to the code ---- */

	/**
	 * Goes on with the second step after the password was entered on the login page. Other forms lead to some page, and that one asks.
	 *
	 * @param string   $login User name.
	 * @param \WP_User $user  User.
	 */
	public static function after_password( $login, $user = null ) {
		if ( ! did_action( 'login_init' ) || ! $user instanceof \WP_User || self::$passed === (int) $user->ID || ! TwoFactor::concerns( $user ) ) {
			return;
		}
		if ( isset( $_POST['testcookie'] ) && empty( $_COOKIE[ TEST_COOKIE ] ) ) { // phpcs:ignore WordPress.Security.NonceVerification.Missing -- changes nothing.
			return; // WordPress tells the user that the browser does not accept cookies.
		}
		TwoFactorPages::open( TwoFactorPages::requested() );
	}

	/**
	 * Opens the second step instead of the login form, if that is what is missing.
	 */
	public static function on_login_page() {
		global $action;
		$is_form = ! isset( $action ) || in_array( $action, array( 'login', '' ), true );
		if ( $is_form && ! self::is_post() && self::waiting() ) {
			TwoFactorPages::open( TwoFactorPages::requested() );
		}
	}

	/**
	 * Opens the second step instead of a page, if that is what is missing. Afterwards the user gets to the page.
	 */
	public static function ask() {
		if ( wp_doing_ajax() || ! self::waiting() || ( self::is_post() && ! is_admin() ) ) {
			return;
		}
		TwoFactorPages::open( array( 'redirect_to' => self::address() ) );
	}

	/**
	 * The same where a plugin or WordPress calls auth_redirect(). That looks only at a cookie and not at the current user, so the
	 * session of this cookie has to be complete, whatever kind of request it is.
	 *
	 * @param int $id User of the cookie.
	 */
	public static function check_cookie( $id ) {
		$cookie       = self::$cookie;
		self::$cookie = null;
		$user         = get_userdata( $id );
		if ( ! $cookie || (int) $id !== $cookie[0] || ! $user || ! TwoFactor::concerns( $user ) || self::is_complete( (array) \WP_Session_Tokens::get_instance( $id )->get( $cookie[1] ), $id ) ) {
			return;
		}
		if ( self::waiting() ) {
			TwoFactorPages::open( array( 'redirect_to' => self::address() ) );
		}
		nocache_headers();
		wp_safe_redirect( wp_login_url( self::address(), true ) );
		exit;
	}

	/**
	 * Where to go on after the login: this page. What a form in the admin area sent is lost, so that leads to the dashboard.
	 *
	 * @return string
	 */
	private static function address() {
		$host = isset( $_SERVER['HTTP_HOST'] ) ? sanitize_text_field( wp_unslash( $_SERVER['HTTP_HOST'] ) ) : '';
		$path = isset( $_SERVER['REQUEST_URI'] ) ? esc_url_raw( wp_unslash( $_SERVER['REQUEST_URI'] ) ) : '';
		return self::is_post() && is_admin() ? admin_url() : set_url_scheme( 'http://' . $host . $path );
	}

	/**
	 * Whether the request sends a form.
	 *
	 * @return bool
	 */
	private static function is_post() {
		return isset( $_SERVER['REQUEST_METHOD'] ) && 'POST' === $_SERVER['REQUEST_METHOD'];
	}
}
