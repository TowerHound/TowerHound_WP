<?php
/**
 * Users, their sessions and meta, and the store of the plugin, for the second step of a login.
 *
 * @package TowerHound
 */

require_once __DIR__ . '/option-stubs.php';
require_once __DIR__ . '/tweaks-stubs.php';

/**
 * Keeps the rows of the table "store".
 */
class TowerHound_Store_Database extends TowerHound_Counting_Database {
	public $store = array();

	public function get_blog_prefix() {
		return $this->prefix;
	}
	public function query( $sql ) {
		if ( preg_match( "/^INSERT IGNORE INTO \S+store .* VALUES \('([^']+)', '0'/", $sql, $m ) ) {
			$this->store += array( $m[1] => 0 );
			return 1;
		}
		if ( preg_match( "/^UPDATE \S+store SET value = value \+ 1, .* WHERE name = '([^']+)' AND value \+ 0 < (\d+)$/", $sql, $m ) ) {
			if ( $this->store[ $m[1] ] >= $m[2] ) {
				return 0;
			}
			++$this->store[ $m[1] ];
			return 1;
		}
		return parent::query( $sql );
	}
	public function get_var( $sql ) {
		if ( preg_match( "/^SELECT value FROM \S+store WHERE name = '([^']+)'/", $sql, $m ) ) {
			return isset( $this->store[ $m[1] ] ) ? (string) $this->store[ $m[1] ] : null;
		}
		return parent::get_var( $sql );
	}
	public function delete( $table, $where ) {
		unset( $this->store[ $where['name'] ] );
	}
	public function replace( $table, $row ) {
		$this->store[ $row['name'] ] = $row['value'];
		return 1;
	}
}

class WP_User {
	public $ID;
	public $roles;
	public $user_login = 'somebody';
	public $user_email = '';
	public $user_pass  = '';
	public function __construct( $id, array $roles ) {
		$this->ID    = $id;
		$this->roles = $roles;
	}
}

class WP_Session_Tokens {
	public static $sessions = array(); // User => token => information.
	private $id;
	public static function get_instance( $id ) {
		$tokens     = new self();
		$tokens->id = $id;
		return $tokens;
	}
	public function get( $token ) {
		return isset( self::$sessions[ $this->id ][ $token ] ) ? self::$sessions[ $this->id ][ $token ] : null;
	}
	public function update( $token, $session ) {
		self::$sessions[ $this->id ][ $token ] = $session;
	}
	public function destroy( $token ) {
		unset( self::$sessions[ $this->id ][ $token ] );
	}
	public function destroy_all() {
		unset( self::$sessions[ $this->id ] );
	}
}

define( 'LOGGED_IN_COOKIE', 'logged_in' );

$GLOBALS['th_users'] = array(); // ID => WP_User.
$GLOBALS['th_meta']  = array(); // ID => key => values.

function get_userdata( $id ) {
	return isset( $GLOBALS['th_users'][ $id ] ) ? $GLOBALS['th_users'][ $id ] : false;
}
function user_can( $user, $right ) {
	return (bool) array_intersect( $user->roles, array( 'administrator', 'author' ) );
}
function get_role( $name ) {
	$roles = array(
		'administrator' => array( 'read', 'edit_posts', 'edit_users', 'manage_options' ),
		'shop_manager'  => array( 'read', 'edit_posts', 'edit_users' ),
		'author'        => array( 'read', 'edit_posts' ),
		'subscriber'    => array( 'read' ),
		'helper'        => array( 'read', 'install_plugins' ),
	);
	return isset( $roles[ $name ] ) ? (object) array( 'capabilities' => array_fill_keys( $roles[ $name ], true ) ) : null;
}
function get_current_blog_id() {
	return 1;
}
function get_user_meta( $id, $key = '', $single = false ) {
	if ( '' === $key ) {
		return isset( $GLOBALS['th_meta'][ $id ] ) ? $GLOBALS['th_meta'][ $id ] : array();
	}
	$values = isset( $GLOBALS['th_meta'][ $id ][ $key ] ) ? array_values( $GLOBALS['th_meta'][ $id ][ $key ] ) : array();
	return $single ? ( $values ? $values[0] : '' ) : $values;
}
function add_user_meta( $id, $key, $value ) {
	$GLOBALS['th_meta'][ $id ][ $key ][] = $value;
}
// Like the original: with a previous value it changes only a row that still has that.
function update_user_meta( $id, $key, $value, $previous = '' ) {
	$old = get_user_meta( $id, $key, true );
	if ( $old === $value || ( ! empty( $previous ) && $old !== $previous ) ) {
		return false;
	}
	$GLOBALS['th_meta'][ $id ][ $key ] = array( $value );
	return true;
}
function delete_user_meta( $id, $key, $value = '' ) {
	$old = get_user_meta( $id, $key );
	$new = '' === $value ? array() : array_diff( $old, array( $value ) );

	$GLOBALS['th_meta'][ $id ][ $key ] = $new;
	return count( $new ) < count( $old );
}
function wp_cache_delete( $key, $group = '' ) {}
function wp_set_auth_cookie( $id, $remember = false ) {
	$GLOBALS['th_cookie'] = array( $id, $remember );
	foreach ( isset( $GLOBALS['th_hooks']['set_logged_in_cookie'] ) ? $GLOBALS['th_hooks']['set_logged_in_cookie'] : array() as $hook ) {
		$hook( 'cookie of the new session' );
	}
	WP_Session_Tokens::$sessions[ $id ]['new'] = TowerHound\Login\TwoFactorGate::mark_session( array( 'login' => time() ), $id );
}
function wp_set_current_user( $id ) {}
$GLOBALS['th_filters'] = array(); // Filters that are running.
function doing_filter( $hook ) {
	return in_array( $hook, $GLOBALS['th_filters'], true );
}
function wp_get_current_user() {
	if ( ! empty( $GLOBALS['th_filters'] ) ) {
		throw new Exception( 'Asks who the user is while WordPress is finding out.' );
	}
	return $GLOBALS['th_users'][1];
}
function get_current_user_id() {
	return 1;
}
function wp_strip_all_tags( $text ) {
	return strip_tags( $text );
}
function wp_get_session_token() {
	return isset( $GLOBALS['th_token'] ) ? $GLOBALS['th_token'] : 'current';
}
function wp_verify_nonce( $nonce, $action ) {
	return 'nonce-' . $action === $nonce;
}
function wp_check_password( $password, $hash, $id ) {
	return false;
}
function do_action( $hook ) {
	$GLOBALS['th_done'][] = func_get_args();
}
