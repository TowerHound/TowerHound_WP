<?php
/**
 * Password confirmation.
 *
 * @package TowerHound
 */

namespace TowerHound\Admin;

use TowerHound\Support\Lock;

defined( 'ABSPATH' ) || exit;

/**
 * Asks for the password of the current user before files are changed, so that a stolen login is not enough. The same goes
 * for connecting and disconnecting the site, because whoever owns the connection can change files from the panel.
 *
 * A correct password counts for 15 minutes and only for the login it was entered in.
 */
final class Confirm {

	const MINUTES   = 15;
	const MAX_TRIES = 5;

	/**
	 * Whether the password has to be entered.
	 *
	 * @return bool
	 */
	public static function is_needed() {
		$key = self::key();
		return '' === $key || ! get_transient( $key );
	}

	/**
	 * Checks the password that was sent, unless it was confirmed a short while ago.
	 *
	 * @return string Notice code, empty when the action may go on.
	 */
	public static function check() {
		if ( ! self::is_needed() ) {
			return '';
		}
		// One password at a time, so that requests at the same moment do not get more tries.
		$lock = new Lock( 'confirm_' . get_current_user_id(), MINUTE_IN_SECONDS );
		if ( ! $lock->take() ) {
			return 'password_busy';
		}
		$code = self::check_password();
		$lock->release();
		return $code;
	}

	/**
	 * Counts a try and checks the password that was sent.
	 *
	 * @return string Notice code, empty when it is correct.
	 */
	private static function check_password() {
		$user  = wp_get_current_user();
		$tries = 'towerhound_confirm_tries_' . (int) $user->ID;
		$count = (int) get_transient( $tries );
		if ( $count >= self::MAX_TRIES ) {
			return 'password_wait';
		}
		set_transient( $tries, $count + 1, self::MINUTES * MINUTE_IN_SECONDS );

		// WordPress stores the hash of the password as it arrives, with slashes. Tools such as WP-CLI store it without.
		$password = isset( $_POST['password'] ) && is_string( $_POST['password'] ) ? trim( $_POST['password'] ) : ''; // phpcs:ignore WordPress.Security.NonceVerification.Missing,WordPress.Security.ValidatedSanitizedInput -- called after the nonce was verified; a password must not be altered.
		if ( '' === $password || ( ! wp_check_password( $password, $user->user_pass, $user->ID ) && ! wp_check_password( wp_unslash( $password ), $user->user_pass, $user->ID ) ) ) {
			return 'password_wrong';
		}
		delete_transient( $tries );
		$key = self::key();
		if ( '' !== $key ) {
			set_transient( $key, 1, self::MINUTES * MINUTE_IN_SECONDS );
		}
		return '';
	}

	/**
	 * Name of the transient that remembers the confirmation of the current login.
	 *
	 * @return string Empty when the user is not logged in with a session.
	 */
	private static function key() {
		$token = wp_get_session_token();
		return '' === $token ? '' : 'towerhound_confirm_' . md5( get_current_user_id() . '|' . $token );
	}

	/**
	 * Prints the password field, if it is needed.
	 *
	 * @param string $id ID of the field, different for each form of a page.
	 */
	public static function field( $id = 'th-password' ) {
		if ( ! self::is_needed() ) {
			return;
		}
		/* translators: %s: number of minutes. */
		$help = sprintf( __( 'You are not asked again for the next %s minutes.', 'towerhound' ), self::MINUTES );
		echo '<div class="th-field"><label for="' . esc_attr( $id ) . '">' . esc_html__( 'Your WordPress password', 'towerhound' ) . '</label><input type="password" class="th-input th-input-text" id="' . esc_attr( $id ) . '" name="password" required autocomplete="current-password" aria-describedby="' . esc_attr( $id . '-help' ) . '"><p class="th-muted" id="' . esc_attr( $id . '-help' ) . '">' . esc_html( $help ) . '</p></div>';
	}
}
