<?php
/**
 * Browsers of administrators.
 *
 * @package TowerHound
 */

namespace TowerHound\Firewall;

use TowerHound\Support\Network;

defined( 'ABSPATH' ) || exit;

/**
 * Lets an administrator reach the login screen although their address is on the list of known bad addresses, for example
 * because somebody else had it before, or belongs to a country that is blocked, for example on a journey.
 *
 * A browser in which an administrator was logged in gets a cookie. All it does is to let requests past these two. It is only
 * made while one of them is switched on, and it ends with the password of the user, their rights, or after 90 days.
 */
final class AdminCookie {

	const DAYS = 90;

	/**
	 * Registers the hooks. The cookie is made on the pages that administrators see.
	 */
	public static function register() {
		add_action( 'admin_init', array( __CLASS__, 'give' ) );
	}

	/**
	 * Gives the current browser the cookie, or a new one when half of its time is over.
	 */
	public static function give() {
		if ( headers_sent() || ! current_user_can( Network::capability() ) ) {
			return;
		}
		$user = wp_get_current_user();
		$rest = self::rest();
		if ( $rest && $rest['user'] === $user->ID && $rest['until'] > time() + self::DAYS * DAY_IN_SECONDS / 2 ) {
			return;
		}
		$until = time() + self::DAYS * DAY_IN_SECONDS;
		setcookie(
			self::name(),
			$user->ID . '.' . $until . '.' . self::sign( $user, $until ),
			array(
				'expires'  => $until,
				'path'     => COOKIEPATH ? COOKIEPATH : '/',
				'domain'   => (string) COOKIE_DOMAIN,
				'secure'   => is_ssl(),
				'httponly' => true,
				'samesite' => 'Lax',
			)
		);
	}

	/**
	 * Whether the request comes from such a browser.
	 *
	 * @return bool
	 */
	public static function is_there() {
		return null !== self::rest();
	}

	/**
	 * Reads and checks the cookie.
	 *
	 * @return array|null {user, until}
	 */
	private static function rest() {
		$name  = self::name();
		$value = isset( $_COOKIE[ $name ] ) && is_string( $_COOKIE[ $name ] ) ? $_COOKIE[ $name ] : ''; // phpcs:ignore WordPress.Security.ValidatedSanitizedInput -- only accepted in the form below.
		if ( ! preg_match( '/^([1-9][0-9]{0,18})\.([0-9]{10})\.([a-f0-9]{64})$/D', $value, $parts ) || (int) $parts[2] <= time() ) {
			return null;
		}
		$user = get_userdata( (int) $parts[1] );
		if ( ! $user || ! hash_equals( self::sign( $user, (int) $parts[2] ), $parts[3] ) || ! user_can( $user, Network::capability() ) ) {
			return null;
		}
		return array(
			'user'  => $user->ID,
			'until' => (int) $parts[2],
		);
	}

	/**
	 * Signature of a cookie. A new password makes it another one.
	 *
	 * @param \WP_User $user  User.
	 * @param int      $until Unix time.
	 * @return string
	 */
	private static function sign( $user, $until ) {
		return hash_hmac( 'sha256', 'towerhound-admin|' . $user->ID . '|' . $until . '|' . $user->user_pass, wp_salt( 'auth' ) );
	}

	/**
	 * Name of the cookie.
	 *
	 * @return string
	 */
	private static function name() {
		return 'towerhound_admin_' . COOKIEHASH;
	}
}
