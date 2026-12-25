<?php
/**
 * WordPress functions that the login protection uses.
 *
 * @package TowerHound
 */

if ( ! class_exists( 'WP_Error' ) ) {
	class WP_Error {}
}
function sanitize_user( $name ) {
	return $name;
}
function human_time_diff( $from, $to ) {
	return ( $to - $from ) . ' s';
}
