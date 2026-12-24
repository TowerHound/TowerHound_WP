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
define( 'TOWERHOUND_VERSION', 'test' );

/**
 * Table that understands the queries of the Repairs class.
 */
class TowerHound_Table_Database extends TowerHound_Counting_Database {
	public $rows      = array();
	public $insert_id = 0;
	public $refuses   = false;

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
	public function delete( $table, $where ) {
		unset( $this->rows[ $where['id'] ] );
	}
	public function get_row( $sql ) {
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
function get_bloginfo( $what ) {
	return '7.2';
}
function get_locale() {
	return 'en_US';
}
// Requests: pages of the site are answered by the test, anything else comes from $GLOBALS['th_site']['downloads'].
function wp_remote_get( $url, $args = array() ) {
	$site = $GLOBALS['th_site'];
	if ( 0 === strpos( $url, 'http://site.test/' ) ) {
		$page = strpos( $url, 'wp-admin' ) ? 'admin' : ( strpos( $url, 'wp-login' ) ? 'login' : 'home' );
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
	return $response ? $response[1] : '';
}
function wp_tempnam( $name ) {
	return tempnam( sys_get_temp_dir(), $name );
}
function wp_delete_file( $file ) {
	unlink( $file );
}
// Users.
function wp_get_current_user() {
	return (object) array(
		'ID'        => 1,
		'user_pass' => $GLOBALS['th_site']['password'],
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
