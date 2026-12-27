<?php
/**
 * WordPress functions that the admin actions call before they do anything. What they answer is set by the test in
 * $GLOBALS['th_test']; functions that end the request throw.
 *
 * @package TowerHound
 */

class TowerHound_Request_Ended extends Exception {}

function add_action( $hook, $callback ) {
	$GLOBALS['th_test']['hooks'][] = $hook;
}
if ( ! function_exists( 'add_filter' ) ) { // Some tests load both files.
	function add_filter( $hook, $callback, $priority = 10, $args = 1 ) {}
}
function current_action() {
	return $GLOBALS['th_test']['hook'];
}
function wp_doing_ajax() {
	return $GLOBALS['th_test']['ajax'];
}
function current_user_can( $capability ) {
	return 'manage_options' === $capability && $GLOBALS['th_test']['can'];
}
function check_ajax_referer( $action, $field, $stop ) {
	$GLOBALS['th_test']['asked'][] = $action;
	return $GLOBALS['th_test']['nonce'];
}
function check_admin_referer( $action ) {
	$GLOBALS['th_test']['asked'][] = $action;
	if ( ! $GLOBALS['th_test']['nonce'] ) {
		throw new TowerHound_Request_Ended( 'referer' );
	}
}
function wp_send_json_error( $data, $status = 200 ) {
	throw new TowerHound_Request_Ended( 'json ' . $status );
}
function wp_die( $text, $status = 500 ) {
	throw new TowerHound_Request_Ended( 'die ' . $status );
}
function sanitize_key( $key ) {
	return preg_replace( '/[^a-z0-9_\-]/', '', strtolower( $key ) );
}
function absint( $value ) {
	return abs( (int) $value );
}
function esc_html( $text ) {
	return htmlspecialchars( (string) $text, ENT_QUOTES );
}
