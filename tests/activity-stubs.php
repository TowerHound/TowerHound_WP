<?php
/**
 * A table for the activity log that is kept in memory, and what the log asks WordPress.
 *
 * @package TowerHound
 */

require_once __DIR__ . '/two-factor-stubs.php';
require_once __DIR__ . '/login-stubs.php';

/**
 * Keeps the rows of the table "activity". It knows the statements of Journal and fails for others on that table.
 */
class TowerHound_Activity_Database extends TowerHound_Store_Database {
	public $rows        = array(); // ID => row.
	public $insert_id   = 0;
	public $step        = 1; // By which IDs grow.
	public $base_prefix = 'wp_';
	public $options     = 'wp_options';
	public $refuses     = ''; // Pattern of the characters that the table cannot hold.

	public function insert( $table, $row ) {
		if ( 'wp_th_activity' !== $table ) {
			return parent::insert( $table, $row );
		}
		if ( '' !== $this->refuses && preg_grep( $this->refuses, $row ) ) {
			return false;
		}
		$this->insert_id += $this->step;

		$this->rows[ $this->insert_id ] = $row + array( 'hits' => 1 );
		return 1;
	}
	public function update( $table, $row, $where ) {
		if ( ! $this->has( $where ) ) {
			return 0;
		}
		$this->rows[ $where['id'] ] = $row + $this->rows[ $where['id'] ];
		return 1;
	}
	private function has( $where ) {
		$row = isset( $this->rows[ $where['id'] ] ) ? $this->rows[ $where['id'] ] : null;
		return $row && ( ! isset( $where['event'] ) || $where['event'] === $row['event'] );
	}
	public function delete( $table, $where ) {
		if ( 'wp_th_activity' === $table ) {
			if ( $this->has( $where ) ) {
				unset( $this->rows[ $where['id'] ] );
			}
		} else {
			parent::delete( $table, $where );
		}
	}
	public function query( $sql ) {
		if ( false === strpos( $sql, 'th_activity' ) ) {
			return parent::query( $sql );
		}
		if ( preg_match( '/^UPDATE wp_th_activity SET hits = hits \+ 1, last_at = (\d+) WHERE id = (\d+)$/', $sql, $m ) ) {
			if ( ! isset( $this->rows[ $m[2] ] ) ) {
				return 0;
			}
			++$this->rows[ $m[2] ]['hits'];
			$this->rows[ $m[2] ]['last_at'] = (int) $m[1];
			return 1;
		}
		if ( preg_match( '/^DELETE FROM wp_th_activity WHERE last_at < (\d+)$/', $sql, $m ) ) {
			$this->keep( function ( $row ) use ( $m ) { return $row['last_at'] >= $m[1]; } );
			return 1;
		}
		if ( preg_match( '/^DELETE FROM wp_th_activity WHERE pool = (\d) AND id <= (\d+)$/', $sql, $m ) ) {
			$this->keep( function ( $row, $id ) use ( $m ) { return (int) $m[1] !== $row['pool'] || $id > $m[2]; } );
			return 1;
		}
		throw new Exception( $sql );
	}
	public function get_var( $sql ) {
		if ( preg_match( "/^SELECT CASE option_name((?: WHEN '\w+' THEN '\w+')+) END FROM wp_options WHERE option_name = '(.*)' LIMIT 1$/", $sql, $m ) ) {
			$name = rtrim( strtr( $m[2], array( 'ô' => 'o', 'ü' => 'u' ) ) ); // As the database compares.
			return strpos( $m[1], "WHEN '$name' " ) ? $name : null;
		}
		if ( false === strpos( $sql, 'th_activity' ) ) {
			return parent::get_var( $sql );
		}
		if ( preg_match( "/^SELECT id FROM wp_th_activity WHERE ip = '(.*)' AND created_at > (\d+) AND event = '(\w+)' AND user_id = (\d+) AND subject = '(.*)' ORDER BY id DESC LIMIT 1$/", $sql, $m ) ) {
			return $this->last( function ( $row ) use ( $m ) { return array( $m[1], $m[3], (int) $m[4], $m[5] ) === array( $row['ip'], $row['event'], $row['user_id'], $row['subject'] ) && $row['created_at'] > $m[2]; } );
		}
		if ( preg_match( '/^SELECT COUNT\(\*\) FROM wp_th_activity WHERE pool = (\d) AND created_at > (\d+)$/', $sql, $m ) ) {
			return count( array_filter( $this->rows, function ( $row ) use ( $m ) { return (int) $m[1] === $row['pool'] && $row['created_at'] > $m[2]; } ) );
		}
		if ( preg_match( "/^SELECT COUNT\(\*\) FROM wp_th_activity WHERE user_id = (\d+) AND created_at > (\d+) AND event IN \('login_waiting', 'login_refused', 'code_failed'\)$/", $sql, $m ) ) {
			return count( array_filter( $this->rows, function ( $row ) use ( $m ) { return (int) $m[1] === $row['user_id'] && $row['created_at'] > $m[2] && in_array( $row['event'], array( 'login_waiting', 'login_refused', 'code_failed' ), true ); } ) );
		}
		if ( preg_match( "/^SELECT COUNT\(\*\) FROM wp_th_activity WHERE user_id IN \(0, (\d+)\) AND created_at > (\d+) AND event <> 'more' AND \(\(kind = 'login' AND user_id = (\d+)\) OR \(kind = 'user' AND subject = '(.*)'\)\)$/", $sql, $m ) ) {
			return count( array_filter( $this->rows, function ( $row ) use ( $m ) {
				return in_array( $row['user_id'], array( 0, (int) $m[1] ), true ) && $row['created_at'] > $m[2] && 'more' !== $row['event']
					&& ( ( 'login' === $row['kind'] && (int) $m[3] === $row['user_id'] ) || ( 'user' === $row['kind'] && $m[4] === $row['subject'] ) );
			} ) );
		}
		if ( preg_match( '/^SELECT id FROM wp_th_activity WHERE pool = (\d) ORDER BY id DESC LIMIT 1 OFFSET (\d+)$/', $sql, $m ) ) {
			$ids = array_reverse( array_keys( array_filter( $this->rows, function ( $row ) use ( $m ) { return (int) $m[1] === $row['pool']; } ) ) );
			return isset( $ids[ (int) $m[2] ] ) ? $ids[ (int) $m[2] ] : null;
		}
		throw new Exception( $sql );
	}
	private function keep( $which ) {
		$this->rows = array_filter( $this->rows, $which, ARRAY_FILTER_USE_BOTH );
	}
	private function last( $which ) {
		$found = array_keys( array_filter( $this->rows, $which ) );
		return $found ? end( $found ) : null;
	}
}

function get_user_by( $field, $value ) {
	foreach ( $GLOBALS['th_users'] as $user ) {
		if ( $value === ( 'login' === $field ? $user->user_login : $user->user_email ) ) {
			return $user;
		}
	}
	return false;
}
function is_email( $text ) {
	return false !== strpos( $text, '@' );
}
function wp_parse_auth_cookie( $cookie, $scheme ) {
	return array( 'token' => substr( $cookie, strlen( 'cookie ' ) ) );
}
function doing_filter( $hook ) {
	return in_array( $hook, $GLOBALS['th_filters'], true );
}
$GLOBALS['th_filters'] = array(); // Filters that are running.
function wp_installing() {
	return false;
}
function doing_action( $hook ) {
	return false;
}
define( 'WP_PLUGIN_DIR', '/nowhere/plugins' ); // So plugins and themes have the name of their files.
function get_theme_root( $folder ) {
	return '/nowhere/themes';
}
