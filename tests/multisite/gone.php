<?php
/**
 * Checks what is left after the plugin was deactivated or deleted.
 *
 * @package TowerHound
 */

require __DIR__ . '/helpers.php';
global $wpdb;
wp_cache_flush();
lab_same( 'no events are left', array( 'main' => array(), 'one' => array(), 'two' => array() ), lab_events() );
$tables = $wpdb->get_col( "SHOW TABLES LIKE '%th\\_%'" );
$second = (int) $wpdb->get_var( "SELECT COUNT(*) FROM {$wpdb->usermeta} WHERE meta_key LIKE '%towerhound%'" );
if ( 'deactivated' === $args[0] ) {
	lab_check( 'the data stays when the plugin is only deactivated', count( $tables ) > 10 && get_site_option( 'towerhound_settings' ) && $second > 10, array( $tables, $second ) );
} else {
	lab_same( 'no second factors are left', 0, $second );
	lab_same( 'no tables are left', array(), $tables );
	lab_same( 'no options are left', array( 'main' => array(), 'one' => array(), 'two' => array(), 'network' => array() ), lab_options() );
	lab_same( 'no files are left', array(), array_merge( glob( WP_CONTENT_DIR . '/uploads/towerhound*' ), glob( WP_CONTENT_DIR . '/uploads/sites/*/towerhound*' ), glob( WP_CONTENT_DIR . '/plugins/towerhound' ) ) );
	$log = array_map( 'json_decode', file( LAB . '/api.log' ) );
	lab_same( 'the panel was told', '/deregister', end( $log )->path );
}
lab_end();
