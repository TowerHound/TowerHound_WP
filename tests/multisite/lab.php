<?php
/**
 * Must-use plugin of the test network. Requests of WordPress to its own sites go to the test server. This file answers those to
 * TowerHound, and there are no others.
 *
 * @package TowerHound
 */

define( 'LAB', getenv( 'LAB' ) );
define( 'LAB_SITE_ID', '01J9Z3V8QK4T6W2XH5M7N0PRSB' );

add_action(
	'http_api_curl',
	function ( $handle ) {
		curl_setopt( $handle, CURLOPT_CONNECT_TO, array( '::127.0.0.1:' . ( getenv( 'LAB_PORT' ) + 1 ) ) );
	}
);

// A request that was let in before the sessions ended, and that writes two seconds after her password was reset: see "After an attack".
add_filter(
	'query',
	function ( $query ) {
		static $since = 0;
		if ( ! is_file( LAB . '/late.txt' ) ) {
			return $query;
		}
		$id = (int) file_get_contents( LAB . '/late.txt' );
		if ( 0 === $since && 0 === strpos( $query, 'UPDATE' ) && false !== strpos( $query, '`user_pass`' ) && preg_match( "/`ID` = '?$id'?$/D", trim( $query ) ) ) {
			$since = microtime( true );
		} elseif ( $since > 0 && microtime( true ) - $since > 2 ) {
			unlink( LAB . '/late.txt' );
			$GLOBALS['wpdb']->update( $GLOBALS['wpdb']->users, array( 'user_pass' => md5( 'late-pass' ) ), array( 'ID' => $id ) );
			update_user_meta( $id, '_application_passwords', array( array( 'uuid' => 'late', 'name' => 'late', 'password' => 'x' ) ) );
		}
		return $query;
	}
);

add_filter(
	'pre_http_request',
	function ( $answer, $args, $url ) {
		$host = (string) parse_url( $url, PHP_URL_HOST );
		if ( preg_match( '/(^|\.)network\.test$/D', $host ) ) {
			return $answer;
		}
		if ( 'core.svn.wordpress.org' === $host && is_file( LAB . '/original.txt' ) ) {
			return array( 'headers' => array(), 'body' => file_get_contents( LAB . '/original.txt' ), 'response' => array( 'code' => 200, 'message' => '' ), 'cookies' => array(), 'filename' => null );
		}
		if ( 'api.towerhound.com' !== $host ) {
			return new WP_Error( 'http_request_failed', 'There is no internet in this test.' );
		}
		$path = substr( (string) parse_url( $url, PHP_URL_PATH ), strlen( '/site/v1' ) );
		$body = json_decode( (string) $args['body'], true );
		file_put_contents( LAB . '/api.log', wp_json_encode( array( 'path' => $path, 'body' => $body, 'blog' => get_current_blog_id() ) ) . "\n", FILE_APPEND | LOCK_EX );

		$plan = array( 'plan' => 'paid', 'findings' => true, 'remote_actions' => true );
		$data = array();
		if ( '/register' === $path ) {
			$data = array( 'site_id' => LAB_SITE_ID, 'state' => 'active', 'license' => array( 'plan' => 'paid', 'hint' => 'th_lic_0123' ), 'entitlements' => $plan );
		} elseif ( '/sync' === $path ) {
			$queue = is_file( LAB . '/commands.json' ) ? json_decode( file_get_contents( LAB . '/commands.json' ), true ) : array();
			@unlink( LAB . '/commands.json' );
			$data = array( 'address' => array( 'state' => 'confirmed', 'registered_url' => $body['site']['url'] ), 'entitlements' => $plan, 'commands' => $queue, 'settings' => array( 'attack_statistics' => true ) );
		} elseif ( '/rules' !== $path ) {
			$data = array( 'state' => 'none' );
		}
		return array( 'headers' => array(), 'body' => wp_json_encode( $data ), 'response' => array( 'code' => '/register' === $path ? 201 : 200, 'message' => '' ), 'cookies' => array(), 'filename' => null );
	},
	10,
	3
);
