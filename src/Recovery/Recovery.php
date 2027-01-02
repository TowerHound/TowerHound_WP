<?php
/**
 * Locks out an attacker after the site was cleaned.
 *
 * @package TowerHound
 */

namespace TowerHound\Recovery;

use TowerHound\Activity\Journal;
use TowerHound\Activity\Recorder;
use TowerHound\Activity\Rights;
use TowerHound\Login\TwoFactor;
use TowerHound\Support\Network;

defined( 'ABSPATH' ) || exit;

/**
 * Ends sessions, sets new passwords, deletes application passwords and renews the security keys.
 *
 * Who does this stays logged in, with a new session: theirs may have been stolen as well. Their own password is changed first, if they
 * entered a new one, because an attacker who knows the old one would log in again at once.
 * What was done is not taken back when a later step fails, because every step is useful on its own.
 */
final class Recovery {

	/** Users that are listed, and that can get a new password at once. Each takes a moment, and there is a mail for each. */
	const MAX_USERS = 100;

	/** Seconds after which no more mails are sent. Some servers give up on a page after a minute. */
	const MAIL_SECONDS = 20;

	/**
	 * Requests that were let in before the sessions ended go on, and what they write comes after everything that was done here. So it is
	 * looked at again after some seconds, until nothing changed any more, but not for ever.
	 */
	const WAIT   = 3;
	const ROUNDS = 4;

	/** User meta in which WordPress keeps the application passwords. Before WordPress 5.6 a plugin used the same name. */
	const APPS = '_application_passwords';

	/**
	 * Cookies of the new session: {token, expiration, remember}.
	 *
	 * @var array|null
	 */
	private static $session = null;

	/**
	 * Passwords that were set: user => {password, hash: what the database had right after that, is_checked: whether it belongs to the
	 * password}.
	 *
	 * @var array[]
	 */
	private static $passwords = array();

	/**
	 * Users who can write or administrate, those with the most rights first. On a network those of all sites.
	 *
	 * @return array {users: \WP_User[], is_cut: whether there are more}
	 */
	public static function users() {
		global $wpdb;
		list( $rights, $top ) = Rights::ranking();

		$limit = self::MAX_USERS + 1;
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery, WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- the parts are prepared there.
		$ids = array_map( 'intval', (array) $wpdb->get_col( "SELECT u.ID FROM {$wpdb->users} u LEFT JOIN ({$rights}) r ON r.user_id = u.ID WHERE r.level > 0 OR {$top} ORDER BY {$top} DESC, r.level DESC, u.user_login LIMIT {$limit}" ) );
		$cut = count( $ids ) > self::MAX_USERS;
		$ids = array_slice( $ids, 0, self::MAX_USERS );
		cache_users( $ids );
		return array(
			'users'  => array_values( array_filter( array_map( 'get_userdata', $ids ) ) ),
			'is_cut' => $cut,
		);
	}

	/**
	 * Number of users who have application passwords.
	 *
	 * @return int
	 */
	public static function count_apps() {
		global $wpdb;
		// WordPress leaves an empty list behind when somebody deletes their last one.
		return (int) $wpdb->get_var( $wpdb->prepare( "SELECT COUNT(DISTINCT user_id) FROM {$wpdb->usermeta} WHERE meta_key = %s AND meta_value NOT IN ('', 'a:0:{}')", self::APPS ) ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery -- WordPress has no function for that.
	}

	/**
	 * Does what was asked for. The caller has checked that the current user may do this to each of the users.
	 *
	 * @param array $wish {sessions: bool, apps: bool, keys: bool, two_factor: bool, users: \WP_User[] who get a new password, own: new
	 *                    password of the current user with slashes, as WordPress wants it, or empty}.
	 * @return array What was asked for => how it went: own: bool, sessions: bool, apps: bool, keys: see Keys::renew(), passwords: {done,
	 *               failed, without_mail: names}, others: see watch().
	 */
	public static function run( array $wish ) {
		ignore_user_abort( true );
		if ( function_exists( 'set_time_limit' ) ) {
			@set_time_limit( 300 ); // phpcs:ignore WordPress.PHP.NoSilencedErrors, Squiz.PHP.DiscouragedFunctions.Discouraged -- being stopped half way would be worse.
		}
		$result = array();
		if ( $wish['keys'] ) {
			$result['keys']   = Keys::get_ready(); // Needs the cookies that are still valid now.
			$wish['sessions'] = $wish['sessions'] || '' === $result['keys'];
		}
		if ( '' !== $wish['own'] ) {
			$result['own'] = self::set_password( get_current_user_id(), $wish['own'] );
		}

		$result += self::lock_out( $wish );
		if ( $wish['users'] ) {
			$result['passwords'] = self::new_passwords( $wish['users'], $wish['two_factor'] );
			// It took a while. Somebody who still knew an old password could log in until theirs was changed.
			$result = array_merge( $result, self::lock_out( $wish ) );
		}
		if ( ! empty( $result['apps'] ) ) {
			Journal::add( 'all_apps_deleted' );
		}
		if ( ! empty( $result['sessions'] ) ) {
			Journal::add( 'sessions_ended' );
		}
		if ( $wish['keys'] && '' === $result['keys'] ) {
			$result['keys'] = Keys::renew( array( __CLASS__, 'sign' ) );
			if ( '' === $result['keys'] ) {
				Journal::add( 'keys_renewed' );
			}
		}
		$result = array_merge( $result, self::watch( $wish, ! empty( $result['apps'] ) ) );
		if ( self::$session ) {
			wp_set_auth_cookie( get_current_user_id(), self::$session['remember'], '', self::$session['token'] );
		}
		if ( $wish['users'] ) {
			$result['passwords']['without_mail'] = self::send_mails( $wish['users'], $result['passwords']['done'] );
		}
		return $result;
	}

	/**
	 * Waits for requests that were already running, and does once more what they undid.
	 *
	 * @param array $wish              See run().
	 * @param bool  $were_apps_deleted Whether the application passwords were gone before.
	 * @return array {others: what somebody else did in the meantime: "" for nothing, "stopped" or "going_on"; apps and sessions: see
	 *               lock_out(), if they were asked for}
	 */
	private static function watch( array $wish, $were_apps_deleted ) {
		if ( ! $wish['sessions'] && ! $wish['apps'] && ! self::$passwords ) {
			return array( 'others' => '' );
		}
		$done = array();
		for ( $round = 1; $round <= self::ROUNDS; $round++ ) {
			sleep( self::WAIT );
			$is_quiet = ! self::set_passwords_again();
			$is_quiet = ! ( $wish['apps'] && $were_apps_deleted && self::count_apps() > 0 ) && $is_quiet;
			$done     = self::lock_out( $wish ); // Somebody may have logged in with an old password in the last moment.

			$were_apps_deleted = ! empty( $done['apps'] );
			if ( $is_quiet ) {
				return $done + array( 'others' => 1 === $round ? '' : 'stopped' );
			}
		}
		return $done + array( 'others' => 'going_on' );
	}

	/**
	 * Deletes all application passwords and ends all sessions, as far as that was asked for. Who got a new password has no session in any
	 * case.
	 *
	 * @param array $wish See run().
	 * @return bool[] Whether it worked.
	 */
	private static function lock_out( array $wish ) {
		$done   = array();
		$is_new = $wish['sessions'] || isset( self::$passwords[ get_current_user_id() ] );
		if ( $is_new && ! self::$session ) {
			self::read_session();
		}
		if ( $wish['apps'] ) { // First, because with one of them somebody could set a password and log in.
			delete_metadata( 'user', 0, self::APPS, '', true );
			$done['apps'] = 0 === self::count_apps();
		}
		if ( $wish['sessions'] ) {
			self::delete_links();
			\WP_Session_Tokens::destroy_all_for_all_users();
			$done['sessions'] = true;
		}
		foreach ( array_keys( $wish['sessions'] ? array() : self::$passwords ) as $id ) {
			\WP_Session_Tokens::get_instance( $id )->destroy_all();
		}
		if ( $is_new ) {
			self::new_session();
		}
		return $done;
	}

	/**
	 * Takes the validity from links for a new password that were sent by email. Who could write to the database can have made one that
	 * is valid for years.
	 */
	private static function delete_links() {
		global $wpdb;
		// phpcs:disable WordPress.DB.DirectDatabaseQuery -- WordPress has no function for that.
		$ids = (array) $wpdb->get_col( "SELECT ID FROM {$wpdb->users} WHERE user_activation_key <> ''" );
		if ( $ids ) {
			$wpdb->query( "UPDATE {$wpdb->users} SET user_activation_key = '' WHERE user_activation_key <> ''" );
		}
		// phpcs:enable WordPress.DB.DirectDatabaseQuery
		foreach ( $ids as $id ) {
			wp_cache_delete( (int) $id, 'users' );
		}
	}

	/**
	 * Makes a new session for the current user, after all others were ended.
	 */
	private static function new_session() {
		$id       = get_current_user_id();
		$sessions = \WP_Session_Tokens::get_instance( $id );

		self::$session['token'] = $sessions->create( self::$session['expiration'] );
		self::sign();
	}

	/**
	 * Notes how long the login of the current user is meant to last, as long as their session is still there.
	 */
	private static function read_session() {
		$id  = get_current_user_id();
		$old = (array) \WP_Session_Tokens::get_instance( $id )->get( wp_get_session_token() );
		// WordPress keeps a login for two days, or for two weeks if the user wants to be remembered.
		$remember      = isset( $old['expiration'], $old['login'] ) && $old['expiration'] - $old['login'] > 3 * DAY_IN_SECONDS;
		self::$session = array(
			'token'      => '',
			'remember'   => $remember,
			'expiration' => time() + (int) apply_filters( 'auth_cookie_expiration', ( $remember ? 14 : 2 ) * DAY_IN_SECONDS, $id, $remember ), // phpcs:ignore WordPress.NamingConventions.PrefixAllGlobals.NonPrefixedHooknameFound -- a hook of WordPress.
		);
	}

	/**
	 * Lets the rest of this request use the new session: the nonces of the page belong to it, and so do the requests that check whether
	 * the site works. The browser gets its cookies at the end.
	 */
	public static function sign() {
		$schemes = array(
			'auth'        => AUTH_COOKIE,
			'secure_auth' => SECURE_AUTH_COOKIE,
			'logged_in'   => LOGGED_IN_COOKIE,
		);
		foreach ( self::$session ? $schemes : array() as $scheme => $name ) {
			$_COOKIE[ $name ] = wp_generate_auth_cookie( get_current_user_id(), self::$session['expiration'], $scheme, self::$session['token'] );
		}
	}

	/**
	 * Gives users a password that nobody knows.
	 *
	 * @param \WP_User[] $users      Users.
	 * @param bool       $two_factor Whether their second factor is reset as well.
	 * @return array {done: names, failed: names}
	 */
	private static function new_passwords( array $users, $two_factor ) {
		$done   = array();
		$failed = array();
		foreach ( $users as $user ) {
			// WordPress cuts off spaces at the ends before it stores a password, and the password can have some.
			if ( ! self::set_password( $user->ID, trim( wp_generate_password( 32, true, true ) ) ) ) {
				$failed[] = $user->user_login;
				continue;
			}
			\WP_Session_Tokens::get_instance( $user->ID )->destroy_all();
			if ( $two_factor ) {
				TwoFactor::reset( $user->ID );
			}
			$done[] = $user->user_login;
		}
		return array(
			'done'   => $done,
			'failed' => $failed,
		);
	}

	/**
	 * Sets a password.
	 *
	 * @param int    $id       User.
	 * @param string $password Password.
	 * @return bool False if it is still the old one, because a plugin keeps the passwords elsewhere.
	 */
	private static function set_password( $id, $password ) {
		$before = self::hashes( array( $id ) );
		wp_set_password( $password, $id ); // Also ends links from earlier emails.
		$now = self::hashes( array( $id ) );
		if ( ! $now || $now === $before ) {
			return false;
		}
		self::$passwords[ $id ] = array(
			'password'   => $password,
			'hash'       => $now[ $id ],
			'is_checked' => false,
		);
		Recorder::password_changed( $id, array( 'how' => 'recovery' ) );
		return true;
	}

	/**
	 * What the database has as passwords. The cache may not know what another request wrote.
	 *
	 * @param int[] $ids Users.
	 * @return string[] User => hash.
	 */
	private static function hashes( array $ids ) {
		global $wpdb;
		$ids  = implode( ', ', array_map( 'intval', $ids ) );
		$rows = (array) $wpdb->get_results( "SELECT ID, user_pass FROM {$wpdb->users} WHERE ID IN ({$ids})", ARRAY_A ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery, WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- numbers.
		return array_column( $rows, 'user_pass', 'ID' );
	}

	/**
	 * Sets the passwords again that somebody else changed since they were set here.
	 *
	 * @return bool Whether there was one.
	 */
	private static function set_passwords_again() {
		$is_changed = false;
		foreach ( self::$passwords ? self::hashes( array_keys( self::$passwords ) ) : array() as $id => $hash ) {
			$entry   = self::$passwords[ $id ];
			$is_same = $hash === $entry['hash'];
			if ( $is_same && ! $entry['is_checked'] ) { // The other password may have come between writing and reading, so once it is tried.
				$is_same = wp_check_password( $entry['password'], $hash, $id );

				self::$passwords[ $id ]['is_checked'] = true;
			}
			if ( $is_same ) {
				continue;
			}
			self::set_password( $id, $entry['password'] );
			// If the new one does not fit either, a plugin checks passwords in its own way, and nobody did anything.
			$is_odd     = $hash === $entry['hash'] && ! wp_check_password( $entry['password'], self::$passwords[ $id ]['hash'], $id );
			$is_changed = $is_changed || ! $is_odd;

			self::$passwords[ $id ]['is_checked'] = $is_odd;
		}
		return $is_changed;
	}

	/**
	 * Sends users a link with which they choose a new password.
	 *
	 * @param \WP_User[] $users Users.
	 * @param string[]   $names Names of those who need one.
	 * @return string[] Names of those who did not get one.
	 */
	private static function send_mails( array $users, array $names ) {
		$without = array();
		$end     = time() + self::MAIL_SECONDS;
		foreach ( $users as $user ) {
			if ( in_array( $user->user_login, $names, true ) && ( time() >= $end || ! self::send_mail( $user ) ) ) {
				$without[] = $user->user_login;
			}
		}
		return $without;
	}

	/**
	 * Sends one of them.
	 *
	 * @param \WP_User $user User.
	 * @return bool
	 */
	private static function send_mail( $user ) {
		$key = is_email( $user->user_email ) ? get_password_reset_key( get_userdata( $user->ID ) ) : '';
		if ( '' === $key || is_wp_error( $key ) ) {
			return false;
		}
		$is_switched = switch_to_locale( get_user_locale( $user ) );
		$site        = wp_specialchars_decode( Network::is_on() ? get_network()->site_name : get_option( 'blogname' ), ENT_QUOTES );
		$link        = network_site_url( 'wp-login.php?action=rp&key=' . $key . '&login=' . rawurlencode( $user->user_login ), 'login' );
		/* translators: %s: name of the site. */
		$subject = sprintf( __( '[%s] Choose a new password', 'towerhound' ), $site );
		$text    = array(
			/* translators: 1: name of the site, 2: its address. */
			sprintf( __( 'After a security problem, an administrator of %1$s (%2$s) reset your password. The old one does not work any more.', 'towerhound' ), $site, network_home_url( '/' ) ),
			/* translators: %s: user name. */
			sprintf( __( 'User name: %s', 'towerhound' ), $user->user_login ),
			__( 'Choose a new password here. Take one that you use nowhere else:', 'towerhound' ),
			$link,
			__( 'If you used the old password on other websites, change it there too.', 'towerhound' ),
		);
		$is_sent = wp_mail( $user->user_email, $subject, implode( "\n\n", $text ) . "\n" );
		if ( $is_switched ) {
			restore_previous_locale();
		}
		return (bool) $is_sent;
	}
}
