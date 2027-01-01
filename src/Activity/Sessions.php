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

	/** Users with an open session that are listed at most. */
	const MAX_USERS = 2000;

	/** Users that are read from the database at most, and at a time. Many have only sessions that expired long ago. */
	const MAX_READ = 20000;
	const BATCH    = 500;

	/**
	 * Whether sessions are where WordPress keeps them. A plugin can store them elsewhere, and then there is no way to list them.
	 *
	 * @return bool
	 */
	public static function can_list() {
		return 'WP_User_Meta_Session_Tokens' === apply_filters( 'session_token_manager', 'WP_User_Meta_Session_Tokens' ); // phpcs:ignore WordPress.NamingConventions.PrefixAllGlobals.NonPrefixedHooknameFound -- a hook of WordPress.
	}

	/**
	 * Lists open sessions, latest login first. If there are too many, those of administrators are among them in any case, and then those
	 * of others who can write.
	 *
	 * @param string $search Part of a user name or an address, empty for all.
	 * @return array {sessions: {user, login, expires, ip, user_agent}[], is_cut: whether some were not looked at}
	 */
	public static function open( $search = '' ) {
		global $wpdb;
		$rows  = self::find( $search );
		$count = count( $rows );
		$found = array();
		$users = 0;
		$next  = 0;
		while ( $next < min( $count, self::MAX_READ ) && $users < self::MAX_USERS ) {
			$batch  = array_slice( $rows, $next, self::BATCH );
			$next  += count( $batch );
			$ids    = implode( ',', array_map( 'intval', array_column( $batch, 'umeta_id' ) ) );
			$stored = array();
			foreach ( (array) $wpdb->get_results( "SELECT user_id, meta_value FROM {$wpdb->usermeta} WHERE umeta_id IN ({$ids})", ARRAY_A ) as $row ) { // phpcs:ignore WordPress.DB.DirectDatabaseQuery, WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- numbers, and WordPress has no function for the sessions of all users.
				$sessions = self::unexpired( maybe_unserialize( $row['meta_value'] ) );
				if ( $sessions ) {
					$stored[ (int) $row['user_id'] ] = $sessions;
				}
			}
			cache_users( array_keys( $stored ) );
			foreach ( $batch as $row ) {
				$user     = isset( $stored[ (int) $row['user_id'] ] ) ? get_userdata( (int) $row['user_id'] ) : false;
				$sessions = $user ? self::of_user( $user, $stored[ $user->ID ], $row['is_name'] ? '' : $search ) : array();
				if ( $sessions && ++$users <= self::MAX_USERS ) {
					$found = array_merge( $found, $sessions );
				}
			}
		}
		usort(
			$found,
			function ( $a, $b ) {
				return $b['login'] - $a['login'];
			}
		);
		return array(
			'sessions' => $found,
			'is_cut'   => $next < $count || $users > self::MAX_USERS,
		);
	}

	/**
	 * Finds users who have sessions, expired ones included: first who can take over the site, then others who can write, then the rest.
	 *
	 * @param string $search See open(). An address is looked for in everything that is known about a session, so open() checks again.
	 * @return array[] {umeta_id, user_id, is_name: whether the user name matches}[], one more than MAX_READ if there are more.
	 */
	private static function find( $search ) {
		global $wpdb;
		list( $rights, $top ) = Rights::ranking();

		$like  = '%' . $wpdb->esc_like( $search ) . '%';
		$name  = $wpdb->prepare( 'u.user_login LIKE %s', $like );
		$both  = $wpdb->prepare( '(u.user_login LIKE %s OR s.meta_value LIKE %s)', $like, $like );
		$limit = self::MAX_READ + 1;
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery, WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- the parts are prepared above.
		return (array) $wpdb->get_results( "SELECT s.umeta_id, s.user_id, {$name} AS is_name FROM {$wpdb->usermeta} s INNER JOIN {$wpdb->users} u ON u.ID = s.user_id LEFT JOIN ({$rights}) r ON r.user_id = s.user_id WHERE s.meta_key = 'session_tokens' AND {$both} ORDER BY {$top} DESC, r.level DESC, s.umeta_id DESC LIMIT {$limit}", ARRAY_A );
	}

	/**
	 * Sessions that did not expire.
	 *
	 * @param mixed $stored Sessions as WordPress stores them.
	 * @return array[]
	 */
	private static function unexpired( $stored ) {
		return array_filter(
			is_array( $stored ) ? $stored : array(),
			function ( $session ) {
				return is_array( $session ) && ! empty( $session['expiration'] ) && $session['expiration'] >= time();
			}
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
		foreach ( self::unexpired( $stored ) as $session ) {
			if ( ! TwoFactorGate::lets_in( $session, $user ) ) {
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
