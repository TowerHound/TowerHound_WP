<?php
/**
 * A network with the sites 4 (main), 5 and 6, and what WordPress keeps for each of them. $GLOBALS['th_net']:
 * {current, stack, network: options, sites: ID => {options, events}, cache, global_groups}.
 *
 * @package TowerHound
 */

class TowerHound_Network_Database {
	public $prefix   = 'wp_5_';
	public $sitemeta = 'wp_sitemeta';
	public $queries  = array();

	public function __get( $name ) { // $wpdb->options is that of the current site.
		return $this->get_blog_prefix( get_current_blog_id() ) . $name;
	}
	public function get_blog_prefix( $id = null ) {
		return 1 === $id ? 'wp_' : 'wp_' . $id . '_';
	}
	public function prepare( $sql, ...$args ) {
		return vsprintf( str_replace( '%s', "'%s'", $sql ), $args );
	}
	public function esc_like( $text ) {
		return addcslashes( $text, '_%\\' );
	}
	public function query( $sql ) {
		$this->queries[] = $sql;
		return 1;
	}
	public function get_var( $sql ) {
		$this->queries[] = $sql;
		return '';
	}
	public function get_col( $sql ) {
		$this->queries[] = $sql;
		preg_match( "/ LIKE '([^']+)%'/", $sql, $start );
		$names = array_keys( false !== strpos( $sql, 'wp_sitemeta' ) ? $GLOBALS['th_net']['network'] : $GLOBALS['th_net']['sites'][ get_current_blog_id() ]['options'] );
		return array_values( array_filter( $names, function ( $name ) use ( $start ) { return 0 === strpos( $name, stripslashes( $start[1] ) ); } ) );
	}
	public function get_results( $sql ) {
		$this->queries[] = $sql;
		preg_match( '/FROM wp_(\d+)_options/', $sql, $site );
		$rows = array();
		foreach ( $GLOBALS['th_net']['sites'][ (int) $site[1] ]['options'] as $name => $value ) {
			$rows[ $name ] = (object) array( 'option_name' => $name, 'option_value' => is_array( $value ) ? serialize( $value ) : $value );
		}
		return $rows;
	}
}

define( 'OBJECT_K', 'OBJECT_K' );
define( 'HOUR_IN_SECONDS', 3600 );

function is_multisite() {
	return true;
}
function get_network() {
	return (object) array( 'id' => 1, 'blog_id' => '4' );
}
function get_current_network_id() {
	return 1;
}
function get_current_blog_id() {
	return $GLOBALS['th_net']['current'];
}
function switch_to_blog( $id ) {
	$GLOBALS['th_net']['stack'][] = $GLOBALS['th_net']['current'];
	$GLOBALS['th_net']['current'] = $id;
}
function restore_current_blog() {
	$GLOBALS['th_net']['current'] = array_pop( $GLOBALS['th_net']['stack'] );
}
function get_sites( $query ) {
	return array_keys( $GLOBALS['th_net']['sites'] );
}
function esc_sql( $text ) {
	return $text;
}

function &th_site_options() {
	return $GLOBALS['th_net']['sites'][ get_current_blog_id() ]['options'];
}
function get_option( $name, $fallback = false ) {
	$options = th_site_options();
	return isset( $options[ $name ] ) ? $options[ $name ] : $fallback;
}
function delete_option( $name ) {
	$options = &th_site_options();
	unset( $options[ $name ] );
}
function get_network_option( $network, $name, $fallback = false ) {
	return array_key_exists( $name, $GLOBALS['th_net']['network'] ) ? $GLOBALS['th_net']['network'][ $name ] : $fallback;
}
function add_network_option( $network, $name, $value ) {
	$GLOBALS['th_net']['network'] += array( $name => $value );
}
function update_network_option( $network, $name, $value ) {
	$GLOBALS['th_net']['network'][ $name ] = $value;
	return true;
}
function delete_network_option( $network, $name ) {
	unset( $GLOBALS['th_net']['network'][ $name ] );
}
function get_site_transient( $name ) {
	return get_network_option( null, '_site_transient_' . $name );
}
function set_site_transient( $name, $value, $seconds ) {
	update_network_option( null, '_site_transient_' . $name, $value );
}
function delete_site_transient( $name ) {
	delete_network_option( null, '_site_transient_' . $name );
}

/** A persistent object cache. The sites share only what is in a global group. */
function th_cache_key( $key, $group ) {
	return ( in_array( $group, $GLOBALS['th_net']['global_groups'], true ) ? '' : get_current_blog_id() . ':' ) . $group . ':' . $key;
}
function wp_using_ext_object_cache() {
	return true;
}
function wp_cache_add_global_groups( $groups ) {
	$GLOBALS['th_net']['global_groups'] = array_unique( array_merge( $GLOBALS['th_net']['global_groups'], (array) $groups ) );
}
function wp_cache_get( $key, $group ) {
	$key = th_cache_key( $key, $group );
	return isset( $GLOBALS['th_net']['cache'][ $key ] ) ? $GLOBALS['th_net']['cache'][ $key ] : false;
}
function wp_cache_set( $key, $value, $group, $seconds ) {
	$GLOBALS['th_net']['cache'][ th_cache_key( $key, $group ) ] = $value;
	return true;
}
function wp_cache_add( $key, $value, $group, $seconds ) {
	return false === wp_cache_get( $key, $group ) && wp_cache_set( $key, $value, $group, $seconds );
}
function wp_cache_incr( $key, $by, $group ) {
	return $GLOBALS['th_net']['cache'][ th_cache_key( $key, $group ) ] += $by;
}

function wp_next_scheduled( $hook ) {
	$events = $GLOBALS['th_net']['sites'][ get_current_blog_id() ]['events'];
	return isset( $events[ $hook ] ) ? $events[ $hook ] : false;
}
function wp_schedule_single_event( $time, $hook ) {
	$GLOBALS['th_net']['sites'][ get_current_blog_id() ]['events'][ $hook ] = $time;
}
function wp_schedule_event( $time, $recurrence, $hook ) {
	wp_schedule_single_event( $time, $hook );
}
function wp_clear_scheduled_hook( $hook ) {
	unset( $GLOBALS['th_net']['sites'][ get_current_blog_id() ]['events'][ $hook ] );
}

function get_site_url( $id, $path = '' ) {
	return 'https://site' . $id . '.example/' . ltrim( $path, '/' );
}
function get_admin_url( $id, $path = '' ) {
	return get_site_url( $id, 'wp-admin/' . $path );
}
function network_admin_url( $path = '' ) {
	return get_site_url( 4, 'wp-admin/network/' . $path );
}

function get_plugins() {
	return array(
		'shop/shop.php'   => array( 'Name' => 'Shop', 'Version' => '1.0' ),
		'forum/forum.php' => array( 'Name' => 'Forum', 'Version' => '1.0' ),
		'old/old.php'     => array( 'Name' => 'Old', 'Version' => '1.0' ),
	);
}
function is_plugin_active( $file ) {
	return in_array( $file, (array) get_option( 'active_plugins', array() ), true );
}
class TowerHound_Theme {
	public function get( $field ) {
		return 'Version' === $field ? '1.0' : 'Theme';
	}
}
function wp_get_themes() {
	return array_fill_keys( array( 'garden', 'garden-child', 'plain', 'unused' ), new TowerHound_Theme() );
}
function get_stylesheet() {
	return get_option( 'stylesheet' );
}
function get_template() {
	return get_option( 'template' );
}
function get_bloginfo( $what ) {
	return '7.2';
}
