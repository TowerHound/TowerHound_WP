<?php
/**
 * PHPUnit bootstrap: loads the WordPress-independent classes (rules, signature engine, helpers).
 *
 * @package TowerHound
 */

define( 'ABSPATH', sys_get_temp_dir() . '/' );
require dirname( __DIR__ ) . '/src/autoload.php';

// Texts are translated by WordPress at run time; the tests read the originals.
if ( ! function_exists( '__' ) ) {
	function __( $text, $domain = 'default' ) {
		return $text;
	}
}
