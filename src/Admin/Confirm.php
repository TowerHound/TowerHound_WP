<?php
/**
 * Password confirmation.
 *
 * @package TowerHound
 */

namespace TowerHound\Admin;

use TowerHound\Support\Store;

defined( 'ABSPATH' ) || exit;

/**
 * Asks for the password of the current user before files are changed. The same goes for connecting and disconnecting the
 * site, because whoever owns the connection can change files from the panel.
 *
 * This makes a stolen login harder to misuse, no more: WordPress itself lets an administrator create other
 * administrators without a password. A correct password counts for 15 minutes and only for the login it was entered in.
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
		return '' === $key || '' === Store::get( $key );
	}

	/**
	 * Checks the password that was sent, unless it was confirmed a short while ago.
	 *
	 * @param bool $always Whether it has to be there even then.
	 * @return string Notice code, empty when the action may go on.
	 */
	public static function check( $always = false ) {
		if ( ! $always && ! self::is_needed() ) {
			return '';
		}
		$user  = wp_get_current_user();
		$tries = 'confirm_tries_' . (int) $user->ID;
		$until = time() + self::MINUTES * MINUTE_IN_SECONDS;
		if ( ! Store::count( $tries, self::MAX_TRIES, $until ) ) { // Before the password is checked.
			return 'password_wait';
		}

		// WordPress stores the hash of the password as it arrives, with slashes. Tools such as WP-CLI store it without.
		$password = isset( $_POST['password'] ) && is_string( $_POST['password'] ) ? trim( $_POST['password'] ) : ''; // phpcs:ignore WordPress.Security.NonceVerification.Missing,WordPress.Security.ValidatedSanitizedInput -- called after the nonce was verified; a password must not be altered.
		if ( '' === $password || ( ! wp_check_password( $password, $user->user_pass, $user->ID ) && ! wp_check_password( wp_unslash( $password ), $user->user_pass, $user->ID ) ) ) {
			return 'password_wrong';
		}
		Store::delete( $tries );
		$key = self::key();
		if ( '' !== $key ) {
			Store::set( $key, '1', $until );
		}
		return '';
	}

	/**
	 * Name of the value that remembers the confirmation of the current login.
	 *
	 * @return string Empty when the user is not logged in with a session.
	 */
	private static function key() {
		$token = wp_get_session_token();
		return '' === $token ? '' : 'confirm_' . md5( get_current_user_id() . '|' . $token );
	}

	/**
	 * Prints the password field, if it is needed.
	 *
	 * @param string $id     ID of the field, different for each form of a page.
	 * @param bool   $always Whether it is needed even if the password was confirmed a short while ago.
	 */
	public static function field( $id = 'th-password', $always = false ) {
		if ( ! $always && ! self::is_needed() ) {
			return;
		}
		/* translators: %s: number of minutes. */
		$help = $always ? __( 'The one you have now, not a new one. This page asks for it every time.', 'towerhound' ) : sprintf( __( 'You are not asked again for the next %s minutes.', 'towerhound' ), self::MINUTES );
		echo '<div class="th-field"><label for="' . esc_attr( $id ) . '">' . esc_html__( 'Your WordPress password', 'towerhound' ) . '</label><input type="password" class="th-input th-input-text" id="' . esc_attr( $id ) . '" name="password" required autocomplete="current-password" aria-describedby="' . esc_attr( $id . '-help' ) . '"><p class="th-muted" id="' . esc_attr( $id . '-help' ) . '">' . esc_html( $help ) . '</p></div>';
	}
}
