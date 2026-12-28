<?php
/**
 * Users and cookies for the list of known bad addresses, and lists signed with a key of the tests.
 *
 * @package TowerHound
 */

require_once __DIR__ . '/connect-stubs.php';

defined( 'COOKIEHASH' ) || define( 'COOKIEHASH', 'x' );
defined( 'COOKIEPATH' ) || define( 'COOKIEPATH', '/' );
defined( 'COOKIE_DOMAIN' ) || define( 'COOKIE_DOMAIN', '' );

class TowerHound_Log_Database extends TowerHound_Command_Database {
	public function insert( $table, $row ) {
		if ( 'wp_th_firewall_log' === $table ) {
			$this->queries[] = 'INSERT log';
			$this->log[]     = $row;
			return 1;
		}
		return parent::insert( $table, $row );
	}
	public $log = array();
	public function get_var( $sql ) {
		if ( preg_match( "/^SELECT id FROM wp_th_firewall_log WHERE ip = '(.+)' AND rule_id = '(.+)' AND created_at > (\d+) LIMIT 1$/", $sql, $m ) ) {
			foreach ( $this->log as $row ) {
				if ( $m[1] === $row['ip'] && $m[2] === $row['rule_id'] && $row['created_at'] > $m[3] ) {
					return '1';
				}
			}
			return null;
		}
		return parent::get_var( $sql );
	}
}

if ( ! function_exists( 'wp_salt' ) ) {
	function wp_salt( $scheme ) {
		return 'salt of ' . $scheme;
	}
}
if ( ! function_exists( 'get_userdata' ) ) {
	function get_userdata( $id ) {
		return isset( $GLOBALS['th_users'][ $id ] ) ? (object) ( array( 'ID' => $id ) + $GLOBALS['th_users'][ $id ] ) : false;
	}
}
if ( ! function_exists( 'user_can' ) ) {
	function user_can( $user, $capability ) {
		return 'manage_options' === $capability && ! empty( $user->is_admin );
	}
}

/**
 * Makes an envelope as TowerHound sends it.
 *
 * @param string[] $ranges "first-last", in order, IPv4 before IPv6.
 * @param array    $head   Fields of the first line that differ.
 * @param string   $prefix Start of the signed text.
 * @return array
 */
function towerhound_test_list( array $ranges, array $head = array(), $prefix = "towerhound-site-ips-v1\n" ) {
	$pair  = sodium_crypto_sign_seed_keypair( str_repeat( 'k', 32 ) );
	$body  = '';
	$count = array( 4 => 0, 16 => 0 );
	foreach ( $ranges as $range ) {
		list( $first, $last ) = array_map( 'inet_pton', explode( '-', $range ) );
		$body                .= $first . $last;
		++$count[ strlen( $first ) ];
	}
	$head  += array( 'v' => 1, 'version' => 2026122801, 'issued_at' => time(), 'ipv4' => $count[4], 'ipv6' => $count[16], 'sources' => array( array( 'name' => 'Some <feed>', 'url' => 'https://source.example/', 'notice' => 'CC BY 4.0' ) ) );
	$packed = gzencode( json_encode( $head ) . "\n" . $body );
	return array(
		'key_id' => 'rules-test',
		'list'   => base64_encode( $packed ),
		'sig'    => base64_encode( sodium_crypto_sign_detached( $prefix . $packed, sodium_crypto_sign_secretkey( $pair ) ) ),
	);
}

function towerhound_test_keys() {
	return array( 'rules-test' => base64_encode( sodium_crypto_sign_publickey( sodium_crypto_sign_seed_keypair( str_repeat( 'k', 32 ) ) ) ) );
}
