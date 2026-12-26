<?php
/**
 * Options and a database that count queries the way WordPress causes them: autoloaded options are in memory when a
 * plugin runs, any other option (also one that does not exist) is asked from the database.
 *
 * @package TowerHound
 */

if ( ! defined( 'HOUR_IN_SECONDS' ) ) {
	define( 'MINUTE_IN_SECONDS', 60 );
	define( 'HOUR_IN_SECONDS', 3600 );
	define( 'DAY_IN_SECONDS', 86400 );
	define( 'ARRAY_A', 'ARRAY_A' );
}

if ( ! defined( 'TOWERHOUND_VERSION' ) ) {
	define( 'TOWERHOUND_VERSION', 'test' );
}

/**
 * Records every call as a query.
 */
class TowerHound_Counting_Database {
	public $prefix    = 'wp_';
	public $queries   = array();
	public $var       = null;
	public $is_locked = false; // Whether options cannot be written.
	public $is_quiet  = false; // Whether errors are kept out of the log.

	public function suppress_errors( $suppress = true ) {
		$before         = $this->is_quiet;
		$this->is_quiet = $suppress;
		return $before;
	}

	public function prepare( $sql, ...$args ) {
		$args = isset( $args[0] ) && is_array( $args[0] ) ? $args[0] : $args; // WordPress takes both.
		return vsprintf( str_replace( '%s', "'%s'", $sql ), $args );
	}
	public function insert( $table, $row ) {
		$this->queries[] = 'INSERT ' . $table . ' ' . json_encode( $row );
	}
	public function get_var( $sql ) {
		$this->queries[] = $sql;
		return $this->var;
	}
	public function get_results( $sql ) {
		$this->queries[] = $sql;
		return array();
	}
	public function query( $sql ) {
		$this->queries[] = $sql;
	}
}

function get_option( $name, $fallback = false ) {
	if ( 'siteurl' === $name && isset( $GLOBALS['th_siteurl'] ) ) {
		return $GLOBALS['th_siteurl']; // WP_SITEURL in wp-config.php.
	}
	$store = $GLOBALS['th_options'];
	if ( empty( $store[ $name ]['autoload'] ) ) {
		$GLOBALS['wpdb']->queries[] = 'SELECT option ' . $name;
	}
	return isset( $store[ $name ] ) ? $store[ $name ]['value'] : $fallback;
}
function update_option( $name, $value, $autoload = null ) {
	$GLOBALS['wpdb']->queries[]     = 'UPDATE option ' . $name;
	if ( $GLOBALS['wpdb']->is_locked ) {
		return false;
	}
	$GLOBALS['th_options'][ $name ] = array(
		'value'    => $value,
		'autoload' => true === $autoload,
	);
	return true;
}
function wp_load_alloptions() {
	return array_map(
		function ( $option ) {
			return $option['value'];
		},
		array_filter(
			$GLOBALS['th_options'],
			function ( $option ) {
				return $option['autoload'];
			}
		)
	);
}
function add_option( $name, $value, $deprecated = '', $autoload = null ) {
	return ! isset( $GLOBALS['th_options'][ $name ] ) && update_option( $name, $value, $autoload );
}
function wp_json_encode( $value, $flags = 0 ) {
	return json_encode( $value, $flags );
}
function esc_sql( $value ) {
	return $value;
}
function wp_next_scheduled( $hook ) {
	return isset( $GLOBALS['th_events'][ $hook ] ) ? $GLOBALS['th_events'][ $hook ] : false;
}
function wp_schedule_single_event( $time, $hook ) {
	$GLOBALS['th_events'][ $hook ] = $time;
}
function did_action( $hook ) {
	return 0;
}
function nocache_headers() {}
function status_header( $status ) {}
