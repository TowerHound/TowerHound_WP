<?php
/**
 * A site that talks to TowerHound: requests are recorded in $GLOBALS['th_site']['sent'] and answered by
 * $GLOBALS['th_site']['api'], and the database also understands the table of commands.
 *
 * @package TowerHound
 */

require_once __DIR__ . '/repair-stubs.php';

if ( ! defined( 'WEEK_IN_SECONDS' ) ) {
	define( 'WEEK_IN_SECONDS', 604800 );
	define( 'YEAR_IN_SECONDS', 31536000 );
}

class TowerHound_Command_Database extends TowerHound_Table_Database {
	public $commands = array();
	public $blocked  = array();

	public function query( $sql ) {
		if ( preg_match( "/^INSERT IGNORE INTO wp_th_commands .* VALUES \('(\w+)', (\d+), (\d+), '', 0\)$/", $sql, $m ) ) {
			if ( isset( $this->commands[ $m[1] ] ) ) {
				return 0;
			}
			$this->commands[ $m[1] ] = array( 'id' => $m[1], 'created_at' => $m[2], 'expires_at' => $m[3], 'result' => '', 'sent' => '0' );
			return 1;
		}
		if ( 'DELETE FROM wp_th_commands' === $sql ) {
			$this->commands = array();
			return 1;
		}
		return parent::query( $sql );
	}
	public function update( $table, $data, $where ) {
		if ( 'wp_th_commands' === $table && isset( $this->commands[ $where['id'] ] ) ) {
			$this->commands[ $where['id'] ] = $data + $this->commands[ $where['id'] ];
			return 1;
		}
		if ( 'wp_th_findings' === $table && $this->finding ) {
			$this->finding = $data + $this->finding;
			return 1;
		}
		return parent::update( $table, $data, $where );
	}
	public function get_row( $sql, $output = 'OBJECT' ) {
		if ( preg_match( "/wp_th_commands WHERE id = '(\w+)'/", $sql, $m ) ) {
			return isset( $this->commands[ $m[1] ] ) ? $this->commands[ $m[1] ] : null;
		}
		return strpos( $sql, 'th_scans' ) ? null : parent::get_row( $sql, $output );
	}
	public function get_results( $sql ) {
		if ( strpos( $sql, 'wp_th_commands' ) ) {
			return array_filter(
				$this->commands,
				function ( $row ) {
					return ! $row['sent'] && '' !== $row['result'];
				}
			);
		}
		if ( strpos( $sql, 'th_quarantine' ) && ! strpos( $sql, 'created_at <' ) ) {
			return array_values( $this->rows );
		}
		return strpos( $sql, 'created_at <' ) ? parent::get_results( $sql ) : array();
	}
}

function wp_cache_delete( $key, $group ) {}
function wp_clear_scheduled_hook( $hook ) {
	unset( $GLOBALS['th_events'][ $hook ] );
}
function is_email( $email ) {
	return filter_var( $email, FILTER_VALIDATE_EMAIL );
}
function wp_json_encode( $value, $flags = 0 ) {
	return json_encode( $value, $flags );
}
function add_filter( $hook, $callback, $priority = 10, $args = 1 ) {}
function remove_filter( $hook, $callback, $priority = 10 ) {}
function wp_remote_retrieve_header( $response, $name ) {
	return isset( $GLOBALS['th_site']['retry_after'] ) ? $GLOBALS['th_site']['retry_after'] : '';
}
function wp_remote_request( $url, $args ) {
	$GLOBALS['th_site']['sent'][] = array( 'url' => $url ) + $args;
	return call_user_func( $GLOBALS['th_site']['api'], substr( $url, strlen( TowerHound\Connect\Trust::API ) ), json_decode( (string) $args['body'], true ), $args );
}
