<?php
/**
 * What the checks of the test network share.
 *
 * @package TowerHound
 */

$GLOBALS['lab_failed'] = 0;

function lab_check( $what, $is_good, $seen = null ) {
	echo $is_good ? 'ok   ' : 'FAIL ', $what, $is_good ? '' : ': ' . wp_json_encode( $seen ), "\n";
	$GLOBALS['lab_failed'] += $is_good ? 0 : 1;
}

function lab_same( $what, $expected, $seen ) {
	lab_check( $what, $expected === $seen, $seen );
}

function lab_end() {
	if ( $GLOBALS['lab_failed'] ) {
		echo $GLOBALS['lab_failed'], " failed\n";
		exit( 1 );
	}
}

/** Sites of the network: name => ID. */
function lab_sites() {
	return array(
		'main' => 1,
		'one'  => 2,
		'two'  => 3,
	);
}

/** Rows of the options tables of all sites and of the network that belong to the plugin. */
function lab_options() {
	global $wpdb;
	$found = array();
	foreach ( lab_sites() as $name => $id ) {
		$found[ $name ] = $wpdb->get_col( 'SELECT option_name FROM ' . $wpdb->get_blog_prefix( $id ) . "options WHERE option_name LIKE '%towerhound%'" );
	}
	$found['network'] = $wpdb->get_col( "SELECT meta_key FROM {$wpdb->sitemeta} WHERE meta_key LIKE '%towerhound%'" );
	return $found;
}

/** Scheduled events of the plugin: site => hook => how many. */
function lab_events() {
	$found = array();
	foreach ( lab_sites() as $name => $id ) {
		wp_cache_delete( $id . ':cron', 'options' );
		$found[ $name ] = array();
		foreach ( (array) get_blog_option( $id, 'cron' ) as $hooks ) {
			foreach ( is_array( $hooks ) ? $hooks : array() as $hook => $events ) {
				if ( 0 === strpos( $hook, 'towerhound' ) ) {
					$found[ $name ][ $hook ] = ( isset( $found[ $name ][ $hook ] ) ? $found[ $name ][ $hook ] : 0 ) + count( $events );
				}
			}
		}
	}
	return $found;
}
