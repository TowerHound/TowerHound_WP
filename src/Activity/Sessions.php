<?php
/**
 * Open sessions.
 *
 * @package TowerHound
 */

namespace TowerHound\Activity;

use TowerHound\Login\TwoFactorGate;

defined( 'ABSPATH' ) || exit;

/**
 * Lists who is logged in: everybody with a session that did not end or expire. WordPress does not note when somebody was last here.
 */
final class Sessions {

	/** Users that are read from the database at a time, and at most. */
	const BATCH     = 500;
	const MAX_USERS = 2000;

	/**
	 * Whether sessions are where WordPress keeps them. A plugin can store them elsewhere, and then there is no way to list them.
	 *
	 * @return bool
	 */
	public static function can_list() {
		return 'WP_User_Meta_Session_Tokens' === apply_filters( 'session_token_manager', 'WP_User_Meta_Session_Tokens' ); // phpcs:ignore WordPress.NamingConventions.PrefixAllGlobals.NonPrefixedHooknameFound -- a hook of WordPress.
	}

	/**
	 * Lists open sessions, latest login first.
	 *
	 * @param string $search Part of a user name or an address, empty for all.
	 * @return array {sessions: {user, login, expires, ip, user_agent}[], is_cut: whether there are more users than are read}
	 */
	public static function open( $search = '' ) {
		global $wpdb;
		$found = array();
		$last  = PHP_INT_MAX;
		$read  = 0;
		do {
			$rows = (array) $wpdb->get_results( $wpdb->prepare( "SELECT umeta_id, user_id, meta_value FROM {$wpdb->usermeta} WHERE meta_key = 'session_tokens' AND umeta_id < %d ORDER BY umeta_id DESC LIMIT %d", $last, self::BATCH ), ARRAY_A ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery -- WordPress has no function for the sessions of all users.
			cache_users( array_map( 'intval', array_column( $rows, 'user_id' ) ) );
			foreach ( $rows as $row ) {
				$last = (int) $row['umeta_id'];
				$user = get_userdata( (int) $row['user_id'] );
				if ( $user ) {
					$found = array_merge( $found, self::of_user( $user, maybe_unserialize( $row['meta_value'] ), $search ) );
				}
			}
			$size  = count( $rows );
			$read += $size;
		} while ( self::BATCH === $size && $read < self::MAX_USERS );
		usort(
			$found,
			function ( $a, $b ) {
				return $b['login'] - $a['login'];
			}
		);
		return array(
			'sessions' => $found,
			'is_cut'   => $read >= self::MAX_USERS,
		);
	}

	/**
	 * Open sessions of a user. Those that wait for the second step of the login open nothing, so they do not count.
	 *
	 * @param \WP_User $user   User.
	 * @param mixed    $stored Sessions as WordPress stores them.
	 * @param string   $search See open().
	 * @return array[]
	 */
	public static function of_user( $user, $stored, $search = '' ) {
		$found = array();
		foreach ( is_array( $stored ) ? $stored : array() as $session ) {
			if ( ! is_array( $session ) || empty( $session['expiration'] ) || $session['expiration'] < time() || ! TwoFactorGate::lets_in( $session, $user ) ) {
				continue;
			}
			$text = function ( $key ) use ( $session ) {
				return isset( $session[ $key ] ) && is_scalar( $session[ $key ] ) ? (string) $session[ $key ] : '';
			};
			$ip   = '' !== $text( Logins::ADDRESS ) ? $text( Logins::ADDRESS ) : $text( 'ip' );
			if ( '' === $search || false !== stripos( $user->user_login, $search ) || false !== stripos( $ip, $search ) ) {
				$found[] = array(
					'user'       => $user,
					'login'      => (int) $text( 'login' ),
					'expires'    => (int) $session['expiration'],
					'ip'         => $ip,
					'user_agent' => $text( 'ua' ),
				);
			}
		}
		return $found;
	}
}
