<?php
/**
 * Wake-up request.
 *
 * @package TowerHound
 */

namespace TowerHound\Connect;

use TowerHound\Firewall\Traffic;
use TowerHound\Support\Lock;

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
		if ( isset( $_GET[ self::ARG ], $_SERVER['REQUEST_METHOD'] ) && 'POST' === $_SERVER['REQUEST_METHOD'] ) { // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- carries no input, see above.
			add_action( 'init', array( __CLASS__, 'handle' ), 0 );
		}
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
		ignore_user_abort( true );
		status_header( 204 );
		nocache_headers();
		if ( function_exists( 'fastcgi_finish_request' ) ) {
			fastcgi_finish_request();
		} elseif ( function_exists( 'litespeed_finish_request' ) ) {
			litespeed_finish_request();
		} else {
			if ( ! headers_sent() ) {
				header( 'Connection: close' );
			}
			while ( ob_get_level() > 0 && ob_end_flush() ) {
				continue;
			}
			flush();
		}
	}
}
