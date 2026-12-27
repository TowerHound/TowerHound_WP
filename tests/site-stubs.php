<?php
/**
 * WordPress functions, options and a database for the tests of the firewall and the login protection. The tables are real
 * ones in SQLite, made from the statements of the Schema class.
 *
 * @package TowerHound
 */

define( 'MINUTE_IN_SECONDS', 60 );
define( 'ARRAY_A', 'ARRAY_A' );

class TowerHound_Request_Ended extends Exception {}
class WP_Error {}

class TowerHound_Test_Database {
	public $prefix = 'wp_';

	private $pdo;

	public function __construct() {
		$this->pdo = new PDO( 'sqlite::memory:' );
		$this->pdo->setAttribute( PDO::ATTR_ERRMODE, PDO::ERRMODE_EXCEPTION );
		preg_match_all( "/CREATE TABLE \{\\\$t\['(firewall_log|login_failures|lockouts)'\]\} \((.*?)\n\) /s", file_get_contents( dirname( __DIR__ ) . '/src/Support/Schema.php' ), $tables, PREG_SET_ORDER );
		foreach ( $tables as $table ) {
			$columns = preg_replace( '/^\s*(?:PRIMARY |UNIQUE )?KEY .*$/m', '', $table[2] );
			$columns = str_replace( array( 'bigint(20) unsigned NOT NULL AUTO_INCREMENT', ' unsigned' ), array( 'INTEGER PRIMARY KEY', '' ), $columns );
			$this->pdo->exec( "CREATE TABLE wp_th_{$table[1]} (" . rtrim( $columns, ", \n" ) . ')' );
		}
	}
	public function prepare( $sql, ...$args ) {
		return vsprintf( str_replace( '%s', "'%s'", $sql ), $args );
	}
	public function insert( $table, $row ) {
		$this->pdo->prepare( "INSERT INTO $table (" . implode( ', ', array_keys( $row ) ) . ') VALUES (' . implode( ', ', array_fill( 0, count( $row ), '?' ) ) . ')' )->execute( array_values( $row ) );
	}
	public function query( $sql ) {
		return $this->pdo->exec( $sql );
	}
	public function get_var( $sql ) {
		return $this->pdo->query( $sql )->fetchColumn();
	}
}

function get_option( $name, $fallback = false ) {
	if ( 'siteurl' === $name && isset( $GLOBALS['th_siteurl'] ) ) {
		return $GLOBALS['th_siteurl']; // WP_SITEURL in wp-config.php.
	}
	return isset( $GLOBALS['th_options'][ $name ] ) ? $GLOBALS['th_options'][ $name ] : $fallback;
}
function update_option( $name, $value, $autoload = null ) {
	$GLOBALS['th_options'][ $name ] = $value;
	return true;
}
function wp_load_alloptions() {
	return $GLOBALS['th_options'];
}
function add_action( $hook, $callback ) {
	$GLOBALS['th_hooks'][] = $hook;
}
function did_action( $hook ) {
	return 0;
}
function current_user_can( $capability ) {
	return false;
}
function esc_sql( $value ) {
	return $value;
}
function esc_html( $text ) {
	return $text;
}
function nocache_headers() {}
function wp_die( $text ) {
	throw new TowerHound_Request_Ended( $text );
}
function sanitize_user( $name ) {
	return $name;
}
function human_time_diff( $from, $to ) {
	return ( $to - $from ) . ' s';
}
