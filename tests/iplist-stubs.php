<?php
/**
 * Users and cookies for the list of known bad addresses and for blocked countries, and both signed with a key of the tests.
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
		if ( preg_match( "/^SELECT COUNT\(\*\) FROM wp_th_firewall_log WHERE rule_id = '(.+)' AND created_at > (\d+)$/", $sql, $m ) ) {
			return (string) count( array_filter( $this->log, function ( $row ) use ( $m ) {
				return $m[1] === $row['rule_id'] && $row['created_at'] > $m[2];
			} ) );
		}
		return parent::get_var( $sql );
	}
}

if ( ! class_exists( 'WP_Error' ) ) {
	class WP_Error {
		public $codes = array();
		public function __construct( $code = '', $message = '', $data = '' ) {
			$this->codes = '' === $code ? array() : array( $code );
		}
		public function add( $code, $message, $data = '' ) {
			$this->codes[] = $code;
		}
	}
}
if ( ! function_exists( 'remove_action' ) ) {
	function remove_action( $hook, $callback ) {
		$GLOBALS['th_removed'][] = $hook;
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
	$body  = '';
	$count = array( 4 => 0, 16 => 0 );
	foreach ( $ranges as $range ) {
		list( $first, $last ) = array_map( 'inet_pton', explode( '-', $range ) );
		$body                .= $first . $last;
		++$count[ strlen( $first ) ];
	}
	$head  += array( 'v' => 1, 'version' => 2026122801, 'issued_at' => time(), 'ipv4' => $count[4], 'ipv6' => $count[16], 'sources' => array( array( 'name' => 'Some <feed>', 'url' => 'https://source.example/', 'notice' => 'CC BY 4.0' ) ) );
	return towerhound_test_envelope( json_encode( $head ) . "\n" . $body, $prefix );
}

/**
 * The same for country data.
 *
 * @param string[] $points First address => country, empty for none; in order, IPv4 before IPv6.
 * @param array    $head   Fields of the first line that differ.
 * @param string   $prefix Start of the signed text.
 * @return array
 */
function towerhound_test_countries( array $points, array $head = array(), $prefix = "towerhound-site-countries-v1\n" ) {
	$codes = array_values( array_unique( array_filter( $points ) ) );
	$body  = '';
	$count = array( 4 => 0, 16 => 0 );
	foreach ( $points as $address => $code ) {
		$address = inet_pton( $address );
		$body   .= substr( $address, 0, 8 ) . chr( '' === $code ? 0 : 1 + array_search( $code, $codes, true ) );
		++$count[ strlen( $address ) ];
	}
	$head += array( 'v' => 1, 'version' => 2026123001, 'issued_at' => time(), 'data' => '2026-12', 'ipv4' => $count[4], 'ipv6' => $count[16], 'countries' => $codes, 'sources' => array( array( 'name' => 'Some <data>', 'url' => 'https://source.example/', 'notice' => 'CC BY 4.0' ) ) );
	return towerhound_test_envelope( json_encode( $head ) . "\n" . $body, $prefix );
}

function towerhound_test_envelope( $text, $prefix ) {
	$pair   = sodium_crypto_sign_seed_keypair( str_repeat( 'k', 32 ) );
	$packed = gzencode( $text );
	return array(
		'key_id' => 'rules-test',
		'list'   => base64_encode( $packed ),
		'sig'    => base64_encode( sodium_crypto_sign_detached( $prefix . $packed, sodium_crypto_sign_secretkey( $pair ) ) ),
	);
}

function towerhound_test_keys() {
	return array( 'rules-test' => base64_encode( sodium_crypto_sign_publickey( sodium_crypto_sign_seed_keypair( str_repeat( 'k', 32 ) ) ) ) );
}
