<?php
/**
 * Logins that the firewall does not check.
 *
 * @package TowerHound
 */

namespace TowerHound\Early;

use TowerHound\Support\Network;
use TowerHound\Support\Options;

defined( 'ABSPATH' ) || exit;

/**
 * Users who may post unfiltered HTML are not checked by the firewall. Without WordPress nobody can tell who sent a
 * request, so WordPress notes the logins of these users when they open an admin page.
 *
 * Only checksums of the login cookie and of the session in it are stored. They are no use for logging in, and all they do is
 * what being logged in does for the rest of the firewall.
 */
final class Passes {

	const OPTION = 'towerhound_early_passes'; // Checksum => {time it ends, whether the user may manage the site, user ID, checksum of the session}.
	const HOURS  = 12;
	const MAX    = 50;

	/** User meta in which WordPress keeps the sessions. */
	const SESSIONS = 'session_tokens';

	/**
	 * Registers the hooks.
	 */
	public static function register() {
		add_action( 'admin_init', array( __CLASS__, 'grant' ) );
		add_action( 'clear_auth_cookie', array( __CLASS__, 'drop' ) );
		foreach ( array( 'set_user_role', 'profile_update', 'delete_user', 'after_password_reset', 'wpmu_delete_user', 'revoked_super_admin' ) as $hook ) {
			add_action( $hook, array( __CLASS__, 'drop_user' ) );
		}
		foreach ( array( 'updated_user_meta', 'deleted_user_meta' ) as $hook ) {
			add_action( $hook, array( __CLASS__, 'drop_ended' ), 10, 3 );
		}
	}

	/**
	 * Notes the login of the current user, or notes it for longer.
	 */
	public static function grant() {
		$is_admin = current_user_can( Network::capability() );
		// In a network a right that somebody has on one site must not count for the files that all sites share.
		if ( ! $is_admin && ( Network::is_on() || ! current_user_can( 'unfiltered_html' ) ) ) {
			return;
		}
		$cookie = self::cookie();
		$login  = '' === $cookie ? false : wp_parse_auth_cookie( $cookie, 'logged_in' );
		if ( ! $login || get_current_user_id() !== wp_validate_auth_cookie( $cookie, 'logged_in' ) ) {
			return; // Logged in some other way, for example with an application password.
		}
		$list  = self::stored();
		$key   = hash( 'sha256', $cookie );
		$until = min( time() + self::HOURS * HOUR_IN_SECONDS, (int) $login['expiration'] );
		$pass  = array( $until, $is_admin, get_current_user_id(), hash( 'sha256', $login['token'] ) );
		if ( ! self::is_open( $pass ) ) {
			return; // Another plugin keeps the sessions somewhere else, so nobody would notice the end of this one.
		}
		// Once an hour is enough.
		if ( isset( $list[ $key ] ) && $list[ $key ][0] > $until - HOUR_IN_SECONDS && array_slice( $list[ $key ], 1 ) === array_slice( $pass, 1 ) ) {
			return;
		}
		unset( $list[ $key ] );
		$list[ $key ] = $pass;
		self::save( $list );
	}

	/**
	 * Forgets the login that ends now.
	 */
	public static function drop() {
		$list = self::stored();
		$key  = hash( 'sha256', self::cookie() );
		if ( isset( $list[ $key ] ) ) {
			unset( $list[ $key ] );
			self::save( $list );
		}
	}

	/**
	 * Forgets the logins of a user whose rights or password may have changed. The next admin page notes them again.
	 *
	 * @param int|\WP_User $user User or ID.
	 */
	public static function drop_user( $user ) {
		$id   = (int) ( is_object( $user ) ? $user->ID : $user );
		$list = self::stored();
		$rest = array_filter(
			$list,
			function ( $pass ) use ( $id ) {
				return $pass[2] !== $id;
			}
		);
		if ( count( $rest ) !== count( $list ) ) {
			self::save( $rest );
		}
	}

	/**
	 * Forgets the logins whose sessions are over, for example after "Log Out Everywhere Else".
	 *
	 * @param int|int[] $ids     IDs of the rows.
	 * @param int       $user_id User ID, 0 for all users.
	 * @param string    $name    What has changed about the user.
	 */
	public static function drop_ended( $ids, $user_id, $name ) {
		if ( self::SESSIONS !== $name ) {
			return;
		}
		$list = self::stored();
		$rest = array_filter( $list, array( __CLASS__, 'is_open' ) );
		if ( count( $rest ) !== count( $list ) ) {
			self::save( $rest );
		}
	}

	/**
	 * Whether the session of a login is still there. WordPress keeps the checksums of the sessions with the user.
	 *
	 * @param array $pass Login.
	 * @return bool
	 */
	private static function is_open( array $pass ) {
		$sessions = get_user_meta( $pass[2], self::SESSIONS, true );
		return is_array( $sessions ) && isset( $sessions[ $pass[3] ] );
	}

	/**
	 * What Snapshot needs.
	 *
	 * @return array[] Checksum => {time it ends, whether the user may manage the site}.
	 */
	public static function active() {
		$stored = self::stored();
		foreach ( array_unique( array_column( $stored, 2 ) ) as $user_id ) {
			wp_cache_delete( $user_id, 'user_meta' ); // Another request may have ended a session since this one read them.
		}
		$list = array();
		foreach ( array_filter( $stored, array( __CLASS__, 'is_open' ) ) as $key => $pass ) {
			$list[ $key ] = array( $pass[0], $pass[1] );
		}
		return $list;
	}

	/**
	 * Login cookie of the request.
	 *
	 * @return string Empty when there is none.
	 */
	private static function cookie() {
		return defined( 'LOGGED_IN_COOKIE' ) && isset( $_COOKIE[ LOGGED_IN_COOKIE ] ) && is_string( $_COOKIE[ LOGGED_IN_COOKIE ] ) ? wp_unslash( $_COOKIE[ LOGGED_IN_COOKIE ] ) : ''; // phpcs:ignore WordPress.Security.ValidatedSanitizedInput -- WordPress validates it, and only its checksum is stored.
	}

	/**
	 * Logins that have not ended.
	 *
	 * @return array[]
	 */
	private static function stored() {
		$list = Options::get( self::OPTION, array() );
		$now  = time();
		return array_filter(
			is_array( $list ) ? $list : array(),
			function ( $pass ) use ( $now ) {
				return is_array( $pass ) && isset( $pass[0], $pass[1], $pass[2], $pass[3] ) && $pass[0] > $now;
			}
		);
	}

	/**
	 * Writes the option.
	 *
	 * @param array[] $logins Logins, the latest last.
	 */
	private static function save( array $logins ) {
		Options::update( self::OPTION, array_slice( $logins, -self::MAX, null, true ), false );
	}
}
