<?php
/**
 * The function of WordPress that puts the security keys together, with the filter of the class Keys.
 *
 * @package TowerHound
 */

/**
 * Like the original: takes a constant unless it is the placeholder or used twice, and an option otherwise.
 */
function wp_salt( $scheme ) {
	$salt = '';
	foreach ( array( 'KEY', 'SALT' ) as $type ) {
		$name  = strtoupper( $scheme ) . '_' . $type;
		$value = defined( $name ) ? constant( $name ) : '';
		if ( '' === $value || 'put your unique phrase here' === $value ) {
			$value = get_site_option( strtolower( $name ) );
			if ( ! $value ) {
				$value = 'made by WordPress ' . bin2hex( random_bytes( 8 ) );
				update_site_option( strtolower( $name ), $value );
			}
		}
		$salt .= $value;
	}
	$salt = TowerHound\Recovery\Keys::salt( $salt, $scheme ); // Does nothing before new keys are in use and after they were taken back.
	return $GLOBALS['th_salt'] ? call_user_func( $GLOBALS['th_salt'], $salt ) : $salt;
}
function get_site_option( $name ) {
	return get_option( $name );
}
function update_site_option( $name, $value ) {
	return update_option( $name, $value, true );
}
function remove_filter( $hook, $callback, $priority = 10 ) {}
