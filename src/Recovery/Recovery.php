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
 * Who does this stays logged in, with a new session: theirs may have been stolen as well. Their own password is never changed here.
 * What was done is not taken back when a later step fails, because every step is useful on its own.
 */
final class Recovery {

	/** Users that are listed, and that can get a new password at once. Each takes a moment, and there is a mail for each. */
	const MAX_USERS = 100;

	/** Seconds after which no more mails are sent. Some servers give up on a page after a minute. */
	const MAIL_SECONDS = 20;

	/** User meta in which WordPress keeps the application passwords. Before WordPress 5.6 a plugin used the same name. */
	const APPS = '_application_passwords';

	/**
	 * Cookies of the new session: {token, expiration, remember}.
	 *
	 * @var array|null
	 */
	private static $session = null;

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
	 * @param array $wish {sessions: bool, apps: bool, keys: bool, two_factor: bool, users: \WP_User[] who get a new password}.
	 * @return array What was asked for => how it went: sessions: bool, apps: bool, keys: see Keys::renew(), passwords: {done, failed,
	 *               without_mail: names}.
	 */
	public static function run( array $wish ) {
		ignore_user_abort( true );
		if ( function_exists( 'set_time_limit' ) ) {
			@set_time_limit( 300 ); // phpcs:ignore WordPress.PHP.NoSilencedErrors, Squiz.PHP.DiscouragedFunctions.Discouraged -- being stopped half way would be worse.
		}
		$result = array();
		if ( $wish['keys'] ) {
			$result['keys']   = Keys::prepare(); // Needs the cookies that are still valid now.
			$wish['sessions'] = $wish['sessions'] || '' === $result['keys'];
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
		if ( self::$session ) {
			wp_set_auth_cookie( get_current_user_id(), self::$session['remember'], '', self::$session['token'] );
		}
		if ( $wish['users'] ) {
			$result['passwords']['without_mail'] = self::send_mails( $wish['users'], $result['passwords']['done'] );
		}
		return $result;
	}

	/**
	 * Deletes all application passwords and ends all sessions, as far as that was asked for.
	 *
	 * @param array $wish See run().
	 * @return bool[] Whether it worked.
	 */
	private static function lock_out( array $wish ) {
		$done = array();
		if ( $wish['apps'] ) { // First, because with one of them somebody could set a password and log in.
			delete_metadata( 'user', 0, self::APPS, '', true );
			$done['apps'] = 0 === self::count_apps();
		}
		if ( $wish['sessions'] ) {
			self::end_sessions();
			$done['sessions'] = true;
		}
		return $done;
	}

	/**
	 * Ends the sessions of everybody and makes a new one for the current user.
	 */
	private static function end_sessions() {
		$id       = get_current_user_id();
		$sessions = \WP_Session_Tokens::get_instance( $id );
		if ( ! self::$session ) {
			$old = (array) $sessions->get( wp_get_session_token() );
			// WordPress keeps a login for two days, or for two weeks if the user wants to be remembered.
			$remember      = isset( $old['expiration'], $old['login'] ) && $old['expiration'] - $old['login'] > 3 * DAY_IN_SECONDS;
			self::$session = array(
				'remember'   => $remember,
				'expiration' => time() + (int) apply_filters( 'auth_cookie_expiration', ( $remember ? 14 : 2 ) * DAY_IN_SECONDS, $id, $remember ), // phpcs:ignore WordPress.NamingConventions.PrefixAllGlobals.NonPrefixedHooknameFound -- a hook of WordPress.
			);
		}
		\WP_Session_Tokens::destroy_all_for_all_users();
		self::$session['token'] = $sessions->create( self::$session['expiration'] );
		self::sign();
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
			wp_set_password( wp_generate_password( 32, true, true ), $user->ID ); // Also ends links from earlier emails.
			$now = get_userdata( $user->ID );
			if ( ! $now || $now->user_pass === $user->user_pass ) {
				$failed[] = $user->user_login; // A plugin can keep the passwords elsewhere.
				continue;
			}
			\WP_Session_Tokens::get_instance( $user->ID )->destroy_all();
			Recorder::password_changed( $user->ID, array( 'how' => 'recovery' ) );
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
