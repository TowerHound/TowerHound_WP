<?php
/**
 * A small site for the tests that change files: the directory of the tests, one database table, and
 * pages whose state is set by the test in $GLOBALS['th_site'].
 *
 * @package TowerHound
 */

require_once __DIR__ . '/option-stubs.php';
require_once __DIR__ . '/admin-stubs.php';

define( 'WP_CONTENT_DIR', ABSPATH . 'wp-content' );
define( 'WP_PLUGIN_DIR', WP_CONTENT_DIR . '/plugins' );
define( 'TOWERHOUND_DIR', WP_PLUGIN_DIR . '/towerhound/' );
defined( 'TOWERHOUND_VERSION' ) || define( 'TOWERHOUND_VERSION', 'test' );

/**
 * Table that understands the queries of the Repairs class.
 */
class TowerHound_Table_Database extends TowerHound_Counting_Database {
	public $rows      = array();
	public $insert_id = 0;
	public $refuses   = false;
	public $options   = 'wp_options';
	public $locks     = array();
	public $finding   = null;
	public $store     = array(); // Rows of the table of the Store class.

	public function insert( $table, $row ) {
		if ( 'wp_th_quarantine' !== $table || $this->refuses ) {
			return false;
		}
		$this->rows[ ++$this->insert_id ] = array_map( 'strval', array( 'id' => $this->insert_id ) + $row );
		return 1;
	}
	public function update( $table, $data, $where ) {
		if ( 'wp_th_quarantine' === $table ) {
			$this->rows[ $where['id'] ] = $data + $this->rows[ $where['id'] ];
		}
	}
	public function replace( $table, $row ) {
		if ( 'wp_th_store' !== $table || $this->refuses ) {
			return false;
		}
		$this->store[ $row['name'] ] = $row;
		return 1;
	}
	public function delete( $table, $where ) {
		if ( 'wp_th_store' === $table ) {
			unset( $this->store[ $where['name'] ] );
			return;
		}
		unset( $this->rows[ $where['id'] ] );
	}
	// The statements of the Store class and the three of the Lock class.
	public function query( $sql ) {
		if ( preg_match( '/^DELETE FROM wp_th_store WHERE expires_at > 0 AND expires_at <= (\d+)$/', $sql, $m ) ) {
			foreach ( $this->store as $name => $row ) {
				if ( $row['expires_at'] && $row['expires_at'] <= $m[1] ) {
					unset( $this->store[ $name ] );
				}
			}
			return 0;
		}
		if ( preg_match( "/^INSERT IGNORE INTO wp_th_store .*VALUES \('(\w+)', '0', (\d+)\)$/", $sql, $m ) ) {
			$this->store += $this->refuses ? array() : array( $m[1] => array( 'name' => $m[1], 'value' => '0', 'expires_at' => (int) $m[2] ) );
			return 0;
		}
		if ( preg_match( "/^INSERT IGNORE INTO wp_th_store .*VALUES \('(\w+)', '(.+)', 0\)$/", $sql, $m ) ) {
			if ( $this->refuses || isset( $this->store[ $m[1] ] ) ) {
				return 0;
			}
			$this->store[ $m[1] ] = array( 'name' => $m[1], 'value' => $m[2], 'expires_at' => 0 );
			return 1;
		}
		if ( preg_match( "/^UPDATE wp_th_store SET value = '(.+)' WHERE name = '(\w+)' AND MD5\(value\) = '(\w+)'$/", $sql, $m ) ) {
			if ( ! isset( $this->store[ $m[2] ] ) || md5( $this->store[ $m[2] ]['value'] ) !== $m[3] ) {
				return 0;
			}
			$this->store[ $m[2] ]['value'] = $m[1];
			return 1;
		}
		if ( preg_match( "/^UPDATE wp_th_store SET value = value \+ 1, expires_at = (\d+) WHERE name = '(\w+)' AND value \+ 0 < (\d+)$/", $sql, $m ) ) {
			if ( ! isset( $this->store[ $m[2] ] ) || $this->store[ $m[2] ]['value'] >= $m[3] ) {
				return 0;
			}
			$this->store[ $m[2] ] = array( 'name' => $m[2], 'value' => (string) ( $this->store[ $m[2] ]['value'] + 1 ), 'expires_at' => (int) $m[1] );
			return 1;
		}
		if ( preg_match( "/^UPDATE wp_th_store SET value = value \+ (\d+) WHERE name = '(\w+)'$/", $sql, $m ) ) {
			if ( ! isset( $this->store[ $m[2] ] ) ) {
				return 0;
			}
			$this->store[ $m[2] ]['value'] += $m[1];
			return 1;
		}
		if ( preg_match( "/^INSERT IGNORE INTO wp_th_store .*VALUES \('(\w+)', '(\d+)', (\d+)\)$/", $sql, $m ) ) {
			$this->store += array( $m[1] => array( 'name' => $m[1], 'value' => $m[2], 'expires_at' => (int) $m[3] ) );
			return 1;
		}
		if ( preg_match( "/^INSERT IGNORE INTO wp_options .*VALUES \('([^']+)', '([^']+)'/", $sql, $m ) ) {
			if ( isset( $this->locks[ $m[1] ] ) ) {
				return 0;
			}
			$this->locks[ $m[1] ] = $m[2];
			return 1;
		}
		if ( preg_match( "/^(?:UPDATE wp_options SET option_value = '([^']+)'|DELETE FROM wp_options) WHERE option_name = '([^']+)' AND option_value = '([^']+)'$/", $sql, $m ) ) {
			if ( ! isset( $this->locks[ $m[2] ] ) || $this->locks[ $m[2] ] !== $m[3] ) {
				return 0;
			}
			if ( '' === $m[1] ) {
				unset( $this->locks[ $m[2] ] );
			} else {
				$this->locks[ $m[2] ] = $m[1];
			}
			return 1;
		}
		if ( strpos( $sql, 'wp_options' ) ) {
			throw new Exception( $sql );
		}
		return 0;
	}
	public function esc_like( $text ) {
		return $text;
	}
	public function get_var( $sql ) {
		if ( preg_match( "/^SELECT SUM\(value \+ 0\) FROM wp_th_store WHERE name LIKE '(\w+)%' AND expires_at > (\d+)$/", $sql, $m ) ) {
			return array_sum( array_map( function ( $row ) use ( $m ) {
				return 0 === strpos( $row['name'], $m[1] ) && $row['expires_at'] > $m[2] ? $row['value'] : 0;
			}, $this->store ) );
		}
		if ( preg_match( "/^SELECT value FROM wp_th_store WHERE name = '(\w+)' AND \(expires_at = 0 OR expires_at > (\d+)\)$/", $sql, $m ) ) {
			$row = isset( $this->store[ $m[1] ] ) ? $this->store[ $m[1] ] : null;
			return $row && ( ! $row['expires_at'] || $row['expires_at'] > $m[2] ) ? $row['value'] : null;
		}
		return preg_match( "/^SELECT option_value FROM wp_options WHERE option_name = '([^']+)'$/", $sql, $m ) && isset( $this->locks[ $m[1] ] ) ? $this->locks[ $m[1] ] : null;
	}
	public function get_row( $sql, $output = 'OBJECT' ) {
		if ( strpos( $sql, 'th_findings' ) ) {
			return ARRAY_A === $output || ! $this->finding ? $this->finding : (object) $this->finding;
		}
		$found = preg_match( "/th_quarantine WHERE id = (\d+)/", $sql, $m );
		return $found && isset( $this->rows[ $m[1] ] ) ? $this->rows[ $m[1] ] : null;
	}
	public function get_results( $sql ) {
		preg_match( '/created_at < (\d+)/', $sql, $m );
		return array_filter(
			$this->rows,
			function ( $row ) use ( $m ) {
				return '' !== $row['aside'] && $row['created_at'] < $m[1];
			}
		);
	}
}

function wp_upload_dir() {
	return array( 'basedir' => WP_CONTENT_DIR . '/uploads' );
}
function wp_mkdir_p( $dir ) {
	return is_dir( $dir ) || @mkdir( $dir, 0755, true );
}
function untrailingslashit( $path ) {
	return rtrim( $path, '/\\' );
}
function get_theme_root() {
	return WP_CONTENT_DIR . '/themes';
}
function delete_option( $name ) {
	unset( $GLOBALS['th_options'][ $name ] );
}
function wp_raise_memory_limit( $context ) {}
function apply_filters( $hook, $value ) {
	return $value;
}
function admin_url( $path ) {
	return 'http://site.test/wp-admin/' . $path;
}
function home_url( $path ) {
	return 'http://site.test' . $path;
}
function wp_login_url() {
	return 'http://site.test/wp-login.php';
}
function add_query_arg( $args, $url ) {
	return $url . '?' . http_build_query( $args );
}
// Transients; the checksums that the scanner would have cached are put here by the tests.
function get_transient( $name ) {
	return isset( $GLOBALS['th_site']['transients'][ $name ] ) ? $GLOBALS['th_site']['transients'][ $name ] : false;
}
function set_transient( $name, $value, $seconds ) {
	$GLOBALS['th_site']['transients'][ $name ] = $value;
}
function delete_transient( $name ) {
	unset( $GLOBALS['th_site']['transients'][ $name ] );
}
function validate_file( $file ) {
	if ( false !== strpos( $file, '..' ) || false !== strpos( $file, './' ) ) {
		return 1;
	}
	return ':' === substr( $file, 1, 1 ) ? 2 : 0;
}
function get_bloginfo( $what ) {
	return '7.2';
}
function get_locale() {
	return 'en_US';
}
// Requests: pages of the site are answered by the test, anything else comes from $GLOBALS['th_site']['downloads'].
function wp_remote_get( $url, $args = array() ) {
	$GLOBALS['th_site']['asked'][] = $url;

	$site = $GLOBALS['th_site'];
	if ( 0 === strpos( $url, 'http://site.test/' ) ) {
		$page = strpos( $url, 'admin-ajax' ) ? 'ajax' : ( strpos( $url, 'wp-admin' ) ? 'admin' : ( strpos( $url, 'wp-login' ) ? 'login' : 'home' ) );
		return call_user_func( $site['page'], $page, $args );
	}
	if ( ! isset( $site['downloads'][ $url ] ) ) {
		return array( 404, '' );
	}
	if ( ! empty( $args['stream'] ) ) {
		file_put_contents( $args['filename'], $site['downloads'][ $url ] );
	}
	return array( 200, $site['downloads'][ $url ] );
}
function is_wp_error( $value ) {
	return null === $value;
}
function wp_remote_retrieve_response_code( $response ) {
	return $response ? $response[0] : '';
}
function wp_remote_retrieve_body( $response ) {
	return $response && ! empty( $response[1] ) ? $response[1] : ''; // Like WordPress: "0" is empty.
}
function wp_tempnam( $name ) {
	return tempnam( sys_get_temp_dir(), $name );
}
function wp_delete_file( $file ) {
	unlink( $file );
}
// Users.
function doing_filter( $hook ) {
	return false;
}
function wp_get_current_user() {
	return (object) array(
		'ID'        => 1,
		'user_pass' => isset( $GLOBALS['th_site']['password'] ) ? $GLOBALS['th_site']['password'] : '',
	);
}
function get_current_user_id() {
	return 1;
}
function wp_get_session_token() {
	return $GLOBALS['th_site']['session'];
}
function wp_check_password( $password, $hash, $user_id ) {
	return $password === $hash;
}
