<?php
/**
 * WordPress functions that the security tweaks inside WordPress use.
 *
 * @package TowerHound
 */

$GLOBALS['th_hooks']     = array(); // Hook => callbacks.
$GLOBALS['th_logged_in'] = false;

class WP_Error {
	private $code;
	private $message;
	private $data;
	public function __construct( $code, $message = '', $data = '' ) {
		$this->code    = $code;
		$this->message = $message;
		$this->data    = $data;
	}
	public function get_error_code() {
		return $this->code;
	}
	public function get_error_message() {
		return $this->message;
	}
	public function get_error_data() {
		return $this->data;
	}
}
function is_wp_error( $value ) {
	return $value instanceof WP_Error;
}
function add_filter( $hook, $callback, $priority = 10, $args = 1 ) {
	$GLOBALS['th_hooks'][ $hook ][] = $callback;
}
function add_action( $hook, $callback, $priority = 10, $args = 1 ) {
	add_filter( $hook, $callback );
}
function remove_action( $hook, $callback ) {
	$GLOBALS['th_hooks'][ '-' . $hook ][] = $callback;
}
function is_user_logged_in() {
	return $GLOBALS['th_logged_in'];
}
function is_admin() {
	return false;
}
function get_bloginfo( $what ) {
	return 'Site';
}
function home_url( $path ) {
	return 'http://site.test' . $path;
}
