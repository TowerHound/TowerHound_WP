<?php
/**
 * A persistent object cache in $GLOBALS['th_cache'] (null when the site has none), and a database that understands the
 * statement that counts requests.
 *
 * @package TowerHound
 */

require_once __DIR__ . '/option-stubs.php';

class TowerHound_Rate_Database extends TowerHound_Counting_Database {
	public $rates     = array(); // Address => {hits, ends_at}.
	public $insert_id = 0;
	public $is_down   = false;

	public function query( $sql ) {
		$this->queries[] = $sql;
		if ( $this->is_down ) {
			return false;
		}
		if ( ! preg_match( "/^INSERT INTO wp_th_rates .* VALUES \('([^']+)', LAST_INSERT_ID\(1\), (\d+)\) .*ends_at <= (\d+), 1, LEAST\(hits \+ 1, (\d+)\).* WHEN 1 THEN (\d+) WHEN (\d+) THEN (\d+) ELSE ends_at END$/", $sql, $m ) ) {
			return 0;
		}
		list( , $address, $first_end, $now, $cap, $end, $over, $limit_end ) = $m;
		if ( ! isset( $this->rates[ $address ] ) ) {
			$this->rates[ $address ] = array( 1, (int) $first_end );
		} else {
			list( $hits, $ends_at )  = $this->rates[ $address ];
			$hits                    = $ends_at <= (int) $now ? 1 : min( $hits + 1, (int) $cap );
			$ends_at                 = 1 === $hits ? (int) $end : ( (int) $over === $hits ? (int) $limit_end : $ends_at );
			$this->rates[ $address ] = array( $hits, $ends_at );
		}
		$this->insert_id = $this->rates[ $address ][0];
		return 1;
	}
}

function wp_using_ext_object_cache() {
	return null !== $GLOBALS['th_cache'];
}
function wp_cache_get( $key, $group ) {
	return isset( $GLOBALS['th_cache'][ $key ] ) ? $GLOBALS['th_cache'][ $key ][0] : false;
}
function wp_cache_add( $key, $value, $group, $seconds ) {
	return ! isset( $GLOBALS['th_cache'][ $key ] ) && wp_cache_set( $key, $value, $group, $seconds );
}
function wp_cache_set( $key, $value, $group, $seconds ) {
	if ( ! empty( $GLOBALS['th_cache_is_down'] ) ) {
		return false;
	}
	$GLOBALS['th_cache'][ $key ] = array( $value, $seconds );
	return true;
}
function wp_cache_incr( $key, $by, $group ) {
	if ( ! isset( $GLOBALS['th_cache'][ $key ] ) ) {
		return false;
	}
	$GLOBALS['th_cache'][ $key ][0] += $by;
	return $GLOBALS['th_cache'][ $key ][0];
}
