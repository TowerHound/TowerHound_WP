<?php
/**
 * Logins that the firewall does not check.
 *
 * @package TowerHound
 */

namespace TowerHound\Early;

defined( 'ABSPATH' ) || exit;

/**
 * Users who may post unfiltered HTML are not checked by the firewall. Without WordPress nobody can tell who sent a
 * request, so WordPress notes the logins of these users when they open an admin page.
 *
 * Only a checksum of the login cookie is stored. It is no use for logging in, and all it does is what being logged in does
 * for the rest of the firewall.
 */
final class Passes {

	const OPTION = 'towerhound_early_passes'; // Checksum => {time it ends, whether the user may manage the site, user ID}.
	const HOURS  = 12;
	const MAX    = 50;

	/**
	 * Registers the hooks.
	 */
	public static function register() {
		add_action( 'admin_init', array( __CLASS__, 'grant' ) );
		add_action( 'clear_auth_cookie', array( __CLASS__, 'drop' ) );
		foreach ( array( 'set_user_role', 'profile_update', 'delete_user', 'after_password_reset' ) as $hook ) {
			add_action( $hook, array( __CLASS__, 'drop_user' ) );
		}
	}

	/**
	 * Notes the login of the current user, or notes it for longer.
	 */
	public static function grant() {
		if ( ! current_user_can( 'unfiltered_html' ) && ! current_user_can( 'manage_options' ) ) {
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
		$pass  = array( $until, current_user_can( 'manage_options' ), get_current_user_id() );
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
	 * What Snapshot needs.
	 *
	 * @return array[] Checksum => {time it ends, whether the user may manage the site}.
	 */
	public static function active() {
		$list = array();
		foreach ( self::stored() as $key => $pass ) {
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
		$list = get_option( self::OPTION, array() );
		$now  = time();
		return array_filter(
			is_array( $list ) ? $list : array(),
			function ( $pass ) use ( $now ) {
				return is_array( $pass ) && isset( $pass[0], $pass[1], $pass[2] ) && $pass[0] > $now;
			}
		);
	}

	/**
	 * Writes the option.
	 *
	 * @param array[] $logins Logins, the latest last.
	 */
	private static function save( array $logins ) {
		update_option( self::OPTION, array_slice( $logins, -self::MAX, null, true ), false );
	}
}
