<?php
/**
 * Wake-up request.
 *
 * @package TowerHound
 */

namespace TowerHound\Connect;

use TowerHound\Firewall\Traffic;
use TowerHound\Support\Lock;
use TowerHound\Support\Network;

defined( 'ABSPATH' ) || exit;

/**
 * WP-Cron only runs when somebody visits the site. So that a command does not have to wait for that, TowerHound sends
 * the site an empty request when there is one.
 *
 * Anyone can send this request, so it says nothing and is answered in the same way every time. All it does is let the
 * site ask TowerHound what there is to do, at most once every few seconds.
 */
final class Wake {

	const ARG   = 'towerhound-wake';
	const EVERY = 10;

	/**
	 * Registers the handler if this is such a request.
	 */
	public static function register() {
		if ( self::is_asked() ) {
			add_action( 'init', array( __CLASS__, 'handle' ), 0 );
		}
	}

	/**
	 * Whether this is such a request, which only the main site of a network gets. It ends with "init", so none of the pages, forms and interfaces of WordPress can be reached
	 * with it.
	 *
	 * @return bool
	 */
	public static function is_asked() {
		return isset( $_GET[ self::ARG ], $_SERVER['REQUEST_METHOD'] ) && 'POST' === $_SERVER['REQUEST_METHOD'] && Network::is_main_site(); // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- carries no input, see above.
	}

	/**
	 * Whether this is the request exactly as TowerHound sends it: to the address of the site, with nothing else in it. Other plugins
	 * run before "init", so a visitor whom the firewall refuses must not get anything to them by calling it a wake-up.
	 *
	 * @return bool
	 */
	public static function is_plain() {
		// phpcs:disable WordPress.Security.NonceVerification, WordPress.Security.ValidatedSanitizedInput -- only compared.
		if ( ! self::is_asked() || $_POST || $_FILES || $_COOKIE || ! empty( $_SERVER['CONTENT_LENGTH'] ) || ! empty( $_SERVER['HTTP_TRANSFER_ENCODING'] ) ) {
			return false;
		}
		$path = (string) wp_parse_url( Address::current(), PHP_URL_PATH );
		return array( self::ARG => '1' ) === $_GET && isset( $_SERVER['REQUEST_URI'] ) && $path . '/?' . self::ARG . '=1' === $_SERVER['REQUEST_URI'];
		// phpcs:enable WordPress.Security.NonceVerification, WordPress.Security.ValidatedSanitizedInput
	}

	/**
	 * Answers the request and asks TowerHound afterwards.
	 */
	public static function handle() {
		Traffic::skip();
		self::answer();
		if ( Connection::is_active() && ! Connection::is_elsewhere() ) {
			$lock = new Lock( 'wake', self::EVERY ); // Not given back: it ends by itself.
			if ( $lock->take() ) {
				Sync::run();
			} else {
				Sync::soon();
			}
		}
		exit;
	}

	/**
	 * Sends the answer and goes on without the other side.
	 */
	private static function answer() {
		status_header( 204 );
		nocache_headers();
		if ( ! self::hang_up() ) {
			if ( ! headers_sent() ) {
				header( 'Connection: close' );
			}
			while ( ob_get_level() > 0 && ob_end_flush() ) {
				continue;
			}
			flush();
		}
	}

	/**
	 * Ends the answer where PHP can do that before it ends itself. What comes after it does not keep the visitor waiting,
	 * nor their next request, which could need the session.
	 *
	 * @return bool Whether the other side is gone.
	 */
	public static function hang_up() {
		ignore_user_abort( true );
		if ( function_exists( 'session_status' ) && PHP_SESSION_ACTIVE === session_status() ) {
			session_write_close();
		}
		if ( function_exists( 'fastcgi_finish_request' ) ) {
			fastcgi_finish_request();
			return true;
		}
		if ( function_exists( 'litespeed_finish_request' ) ) {
			litespeed_finish_request();
			return true;
		}
		return false;
	}
}
