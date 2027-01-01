<?php
/**
 * Logins for the activity log.
 *
 * @package TowerHound
 */

namespace TowerHound\Activity;

use TowerHound\Login\TwoFactorGate;

defined( 'ABSPATH' ) || exit;

/**
 * Notices who logs in, in whatever way, and who tries to.
 *
 * WordPress calls "wp_login" also when somebody who is logged in opens the login page, and makes a new session when they change
 * their password. Neither is a login. On the other hand a plugin, or malicious code, can make a session without that hook. So this
 * class looks at the sessions that are made, the cookies that came with the request and the passwords that were checked.
 *
 * Some of these hooks run while WordPress finds out who the current user is. Asking for rights then can end in a loop, so they only
 * take notes, and finish() writes the entries at the end of the request.
 */
final class Logins {

	/** Session information: address of the visitor. WordPress stores only that of the connection, which can be a proxy. */
	const ADDRESS = 'towerhound_ip';

	/** Session information: entry of a login that waits for the second step. */
	const ENTRY = 'towerhound_entry';

	/**
	 * Users who came with a valid cookie: ID => true.
	 *
	 * @var bool[]
	 */
	private static $by_cookie = array();

	/**
	 * User whose password was checked last and was right.
	 *
	 * @var int
	 */
	private static $by_password = 0;

	/**
	 * Users whose password was right, without an entry so far: ID => user.
	 *
	 * @var \WP_User[]
	 */
	private static $accepted = array();

	/**
	 * Users who got a session, without an entry so far: ID => true.
	 *
	 * @var bool[]
	 */
	private static $sessions = array();

	/**
	 * Sessions that were made in this request: user ID => token of the last one.
	 *
	 * @var string[]
	 */
	private static $tokens = array();

	/**
	 * Application passwords that were used: {user, name}.
	 *
	 * @var array[]
	 */
	private static $apps = array();

	/**
	 * Accounts for which a wrong application password was sent.
	 *
	 * @var \WP_User[]
	 */
	private static $wrong_apps = array();

	/**
	 * Registers the hooks. Comes after TwoFactorGate, because that one may still refuse a right password.
	 */
	public static function register() {
		add_action( 'auth_cookie_valid', array( __CLASS__, 'remember_cookie' ), 10, 2 );
		add_filter( 'authenticate', array( __CLASS__, 'remember_password' ), PHP_INT_MAX, 3 );
		add_filter( 'attach_session_information', array( __CLASS__, 'remember_session' ), PHP_INT_MAX, 2 );
		add_action( 'set_logged_in_cookie', array( __CLASS__, 'remember_token' ), 10, 4 );
		add_action( 'application_password_did_authenticate', array( __CLASS__, 'remember_app' ), 10, 2 );
		add_action( 'application_password_failed_authentication', array( __CLASS__, 'remember_wrong_app' ) );
		add_action( 'wp_login', array( __CLASS__, 'logged_in' ), -100000, 2 );
		add_action( 'wp_login_failed', array( __CLASS__, 'failed' ), 1, 2 ); // Before LoginGuard, which ends TwoFactorGate::is_refused().
		add_action( 'shutdown', array( __CLASS__, 'finish' ), 0 );
	}

	/**
	 * Notes whose cookie is valid.
	 *
	 * @param array    $cookie Parts of the cookie.
	 * @param \WP_User $user   User.
	 */
	public static function remember_cookie( $cookie, $user ) {
		self::$by_cookie[ (int) $user->ID ] = true;
	}

	/**
	 * Notes whose password is right.
	 *
	 * @param \WP_User|\WP_Error|null $user     Result.
	 * @param string                  $name     User name.
	 * @param string                  $password Password.
	 * @return \WP_User|\WP_Error|null The same.
	 */
	public static function remember_password( $user, $name = '', $password = '' ) {
		self::$by_password = 0;
		if ( $user instanceof \WP_User && '' !== (string) $name && '' !== (string) $password && ! self::used_app( $user ) ) {
			self::$by_password           = (int) $user->ID;
			self::$accepted[ $user->ID ] = $user;
		}
		return $user;
	}

	/**
	 * Notes who gets a session, unless it only takes the place of the one that came with the request.
	 *
	 * @param array $session Session information.
	 * @param int   $id      User.
	 * @return array
	 */
	public static function remember_session( $session, $id ) {
		$id = (int) $id;
		if ( 'cli' !== Journal::via() && ( self::$by_password === $id || ! isset( self::$by_cookie[ $id ] ) ) ) { // WP-CLI makes one for itself.
			self::$sessions[ $id ] = true;
		}
		$session[ self::ADDRESS ] = Journal::ip();
		return $session;
	}

	/**
	 * Notes the token of a new session. Old versions of WordPress have it only in the cookie.
	 *
	 * @param string $cookie     Cookie.
	 * @param int    $expire     Unused.
	 * @param int    $expiration Unused.
	 * @param int    $id         User.
	 */
	public static function remember_token( $cookie, $expire = 0, $expiration = 0, $id = 0 ) {
		$parts = wp_parse_auth_cookie( $cookie, 'logged_in' );

		self::$tokens[ (int) $id ] = isset( $parts['token'] ) ? $parts['token'] : '';
	}

	/**
	 * Notes that an application password was used.
	 *
	 * @param \WP_User $user User.
	 * @param array    $item Application password. Only its name is kept.
	 */
	public static function remember_app( $user, $item = array() ) {
		$name = isset( $item['name'] ) ? (string) $item['name'] : '';

		self::$apps[ $user->ID . '|' . $name ] = array( $user, $name );
	}

	/**
	 * Whether the user came with an application password.
	 *
	 * @param \WP_User $user User.
	 * @return bool
	 */
	private static function used_app( $user ) {
		foreach ( self::$apps as $app ) {
			if ( $app[0]->ID === $user->ID ) {
				return true;
			}
		}
		return false;
	}

	/**
	 * Notes that an application password was wrong. XML-RPC tries each password as an application password first and then as the
	 * normal one, and sites behind a password of the web server send that one along. Neither is an attempt on an account.
	 *
	 * @param \WP_Error $error Error.
	 */
	public static function remember_wrong_app( $error ) {
		$name = isset( $_SERVER['PHP_AUTH_USER'] ) ? sanitize_text_field( wp_unslash( $_SERVER['PHP_AUTH_USER'] ) ) : '';
		if ( ( defined( 'XMLRPC_REQUEST' ) && XMLRPC_REQUEST ) || ! is_wp_error( $error ) || 'incorrect_password' !== $error->get_error_code() ) {
			return;
		}
		$user = self::account( $name );
		if ( $user ) {
			self::$wrong_apps[ $user->ID ] = $user;
		}
	}

	/**
	 * Adds a login, or the first half of one when the code is still missing.
	 *
	 * @param string        $login User name.
	 * @param \WP_User|null $user  User. Some plugins leave it out.
	 */
	public static function logged_in( $login, $user = null ) {
		$user = $user instanceof \WP_User ? $user : get_user_by( 'login', $login );
		if ( ! $user ) {
			return;
		}
		$is_password = self::$by_password === (int) $user->ID;
		unset( self::$sessions[ $user->ID ], self::$accepted[ $user->ID ] );
		if ( isset( self::$by_cookie[ $user->ID ] ) && ! $is_password ) {
			return; // Was logged in already.
		}
		self::add( $user, $is_password ? 'login' : 'login_other' );
	}

	/**
	 * Adds an entry for somebody who got a session.
	 *
	 * @param \WP_User $user  User.
	 * @param string   $event Key of Journal::EVENTS.
	 */
	private static function add( $user, $event ) {
		$entry = array(
			'user' => $user,
			'pool' => Rights::pool_of( $user ),
		);
		if ( TwoFactorGate::needs_code( $user ) ) {
			self::link( $user->ID, Journal::add_own( 'login_waiting', $user, $entry ) );
			return;
		}
		// Somebody else was logged in before, for example an administrator with a plugin that switches between users.
		$others = array_diff( array_keys( self::$by_cookie ), array( (int) $user->ID ) );
		if ( 'login_other' === $event && $others ) {
			$other            = get_userdata( reset( $others ) );
			$entry['subject'] = $other ? $other->user_login : '';
		}
		Journal::add_own( $event, $user, $entry );
	}

	/**
	 * Notes in a new session which entry it has, so that the code completes only that one. Somebody else may know the password and be
	 * waiting at the same address.
	 *
	 * @param int $id  User.
	 * @param int $row Entry, 0 for none.
	 */
	private static function link( $id, $row ) {
		$sessions = \WP_Session_Tokens::get_instance( $id );
		$session  = $row > 0 && ! empty( self::$tokens[ $id ] ) ? $sessions->get( self::$tokens[ $id ] ) : null;
		if ( $session ) {
			$session[ self::ENTRY ] = $row;
			$sessions->update( self::$tokens[ $id ], $session );
		}
	}

	/**
	 * Completes the entry of a login after the code. Called by TwoFactorGate.
	 *
	 * @param \WP_User $user    User.
	 * @param array    $session Information of the session that waited.
	 */
	public static function completed( $user, array $session = array() ) {
		$row = isset( $session[ self::ENTRY ] ) ? (int) $session[ self::ENTRY ] : 0;
		if ( $row > 0 ) {
			if ( ! Journal::is_too_much( 'login', $user ) && Journal::change( $row, 'login', array(), 'login_waiting' ) ) {
				return;
			}
			Journal::remove( $row, 'login_waiting' );
		}
		$entry = array(
			'user' => $user,
			'pool' => Rights::pool_of( $user ),
		);
		Journal::add_own( 'login', $user, $entry );
	}

	/**
	 * Counts a failed login.
	 *
	 * @param string         $name  What was typed as the user name. It is not stored, see Journal.
	 * @param \WP_Error|null $error Why it failed. WordPress says so since 5.4.
	 */
	public static function failed( $name, $error = null ) {
		$event = 'login_failed';
		if ( TwoFactorGate::is_refused() ) {
			$event = 'login_refused';
		} elseif ( is_wp_error( $error ) && 'towerhound_code' === $error->get_error_code() ) {
			$event = 'code_failed';
		}
		Journal::add_failed( $event, self::account( (string) $name ) );
	}

	/**
	 * Finds the account that somebody tries to log in to.
	 *
	 * @param string $name User name or email address.
	 * @return \WP_User|null
	 */
	private static function account( $name ) {
		$user = '' === $name ? false : get_user_by( 'login', sanitize_user( $name ) );
		if ( ! $user && is_email( $name ) ) {
			$user = get_user_by( 'email', $name );
		}
		return $user ? $user : null;
	}

	/**
	 * Adds what is only clear at the end of the request.
	 */
	public static function finish() {
		foreach ( array_keys( self::$sessions ) as $id ) {
			$user = get_userdata( $id );
			if ( $user ) {
				self::add( $user, 'login_other' );
			}
			unset( self::$accepted[ $id ] );
		}
		foreach ( self::$accepted as $id => $user ) {
			if ( ! isset( self::$by_cookie[ $id ] ) ) { // Otherwise somebody who is logged in confirmed something.
				self::used( 'login_program', $user, '' );
			}
		}
		foreach ( self::$apps as $app ) {
			self::used( 'login_app', $app[0], $app[1] );
		}
		foreach ( self::$wrong_apps as $user ) {
			Journal::add_failed( 'app_failed', $user );
		}
		self::$sessions   = array();
		self::$accepted   = array();
		self::$apps       = array();
		self::$wrong_apps = array();
	}

	/**
	 * Adds that a program logged in. Programs do so with every request, so that is one entry per hour, and no more than a read for
	 * the other requests.
	 *
	 * @param string   $event   Key of Journal::EVENTS.
	 * @param \WP_User $user    User.
	 * @param string   $subject Name of the application password.
	 */
	private static function used( $event, $user, $subject ) {
		if ( 0 === Journal::find( $event, $user, $subject, HOUR_IN_SECONDS ) ) {
			$entry = array(
				'user'    => $user,
				'subject' => $subject,
				'pool'    => Rights::pool_of( $user ),
			);
			Journal::add_own( $event, $user, $entry );
		}
	}
}
