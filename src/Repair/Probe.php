<?php
/**
 * Checks whether the site still works.
 *
 * @package TowerHound
 */

namespace TowerHound\Repair;

use TowerHound\Admin\AdminPage;
use TowerHound\Support\Network;

defined( 'ABSPATH' ) || exit;

/**
 * Opens pages of the own site before and after a file is changed.
 *
 * The TowerHound page is opened with the login of the current user, because it is where a change can be taken back.
 * WordPress does the same after an edit in its plugin and theme editor. A command from the panel has no user; then
 * admin-ajax.php is opened without a login instead, which loads the plugins for the admin pages as well.
 */
final class Probe {

	/** The page is broken or did not answer. */
	const BROKEN = 0;

	/** Something answered, but not with a complete page. */
	const ANSWERS = 1;

	/** The page is complete. */
	const COMPLETE = 2;

	/** Action of admin-ajax.php that shows that WordPress and all plugins were loaded, and its answer. */
	const ACTION = 'towerhound_check';
	const ANSWER = 'towerhound-complete';

	/**
	 * Answers the request to admin-ajax.php. WordPress itself would answer "0", which its HTTP functions take for an
	 * empty answer.
	 */
	public static function answer() {
		wp_die( esc_html( self::ANSWER ), '', array( 'response' => 200 ) );
	}

	/**
	 * Opens the pages.
	 *
	 * @param bool $has_user Whether a user is logged in who can open the TowerHound page.
	 * @return int[]|null Page => state, or null when the first page does not open. Nothing can be said about the site
	 *                    then.
	 */
	public static function run( $has_user = true ) {
		$states = array();
		$first  = $has_user ? 'admin' : 'ajax';
		foreach ( array( $first, 'home', 'login' ) as $page ) {
			$states[ $page ] = self::open( $page );
			if ( $first === $page && self::COMPLETE !== $states[ $page ] ) {
				return null;
			}
		}
		return $states;
	}

	/**
	 * Whether every page is at least as good as before. A page that fails gets a second chance, so that a hiccup of
	 * the server does not count as damage.
	 *
	 * @param int[] $before See run().
	 * @return bool
	 */
	public static function still_works( array $before ) {
		foreach ( $before as $page => $state ) {
			if ( self::open( $page ) >= $state ) {
				continue;
			}
			sleep( 1 );
			if ( self::open( $page ) < $state ) {
				return false;
			}
		}
		return true;
	}

	/**
	 * Opens one page.
	 *
	 * @param string $page admin, ajax, home or login.
	 * @return int State.
	 */
	private static function open( $page ) {
		$check = array( 'towerhound_check' => bin2hex( random_bytes( 8 ) ) ); // Not in any page cache.
		$args  = array( 'redirection' => in_array( $page, array( 'admin', 'ajax' ), true ) ? 0 : 3 );
		if ( 'admin' === $page ) {
			if ( PHP_SESSION_ACTIVE === session_status() ) {
				session_write_close(); // The other request would wait for this one.
			}
			$url             = AdminPage::url( 'settings', $check );
			$args['cookies'] = array_filter( wp_unslash( $_COOKIE ), array( __CLASS__, 'is_plain' ), ARRAY_FILTER_USE_BOTH );
		} elseif ( 'ajax' === $page ) {
			$url = add_query_arg( array( 'action' => self::ACTION ) + $check, Network::handler_url( 'admin-ajax.php' ) );
		} else {
			$url = add_query_arg( $check, 'home' === $page ? home_url( '/' ) : wp_login_url() );
		}
		$response = self::fetch( $url, $args, 'admin' === $page );
		return self::state( $page, (int) wp_remote_retrieve_response_code( $response ), (string) wp_remote_retrieve_body( $response ) );
	}

	/**
	 * Sends a request to the own site.
	 *
	 * @param string $url      Address.
	 * @param array  $args     More arguments for wp_remote_get().
	 * @param bool   $has_auth Whether to send the password of the web server, for sites behind one.
	 * @return array|\WP_Error
	 */
	public static function fetch( $url, array $args = array(), $has_auth = true ) {
		$args += array(
			'timeout'     => 15,
			'redirection' => 3,
			'sslverify'   => apply_filters( 'https_local_ssl_verify', false ), // phpcs:ignore WordPress.NamingConventions.PrefixAllGlobals.NonPrefixedHooknameFound -- WordPress core filter for requests to the own site.
			'headers'     => array( 'Cache-Control' => 'no-cache' ),
		);
		if ( $has_auth && isset( $_SERVER['PHP_AUTH_USER'], $_SERVER['PHP_AUTH_PW'] ) ) {
			$args['headers']['Authorization'] = 'Basic ' . base64_encode( wp_unslash( $_SERVER['PHP_AUTH_USER'] ) . ':' . wp_unslash( $_SERVER['PHP_AUTH_PW'] ) ); // phpcs:ignore WordPress.PHP.DiscouragedPHPFunctions.obfuscation_base64_encode,WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- sent back to the same site unchanged.
		}
		return wp_remote_get( $url, $args );
	}

	/**
	 * Whether a cookie can be sent. PHP decodes line breaks in cookies, which would start another header.
	 *
	 * @param mixed      $value Value.
	 * @param int|string $name  Name.
	 * @return bool
	 */
	private static function is_plain( $value, $name ) {
		return is_string( $value ) && ! preg_match( '/[\x00-\x1F\x7F]/', $name . $value );
	}

	/**
	 * Judges an answer. PHP can stop in the middle of a page and still report success, so the end of the page counts.
	 *
	 * @param string $page   Page.
	 * @param int    $status HTTP status, 0 without an answer.
	 * @param string $body   Body.
	 * @return int State.
	 */
	public static function state( $page, $status, $body ) {
		if ( $status < 100 || $status >= 500 ) {
			return self::BROKEN;
		}
		if ( 'ajax' === $page ) {
			return 200 === $status && self::ANSWER === trim( $body ) ? self::COMPLETE : self::ANSWERS;
		}
		$is_complete = 200 === $status && false !== stripos( $body, '</html>' );
		if ( 'admin' === $page ) {
			$is_complete = $is_complete && false !== strpos( $body, 'id="th-main"' );
		}
		return $is_complete ? self::COMPLETE : self::ANSWERS;
	}
}
