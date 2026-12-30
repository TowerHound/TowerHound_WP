<?php
/**
 * Blocked addresses.
 *
 * @package TowerHound
 */

namespace TowerHound\Firewall;

use TowerHound\Support\Ip;
use TowerHound\Support\Options;

if ( ! defined( 'TOWERHOUND_EARLY' ) ) {
	defined( 'ABSPATH' ) || exit;
}

/**
 * Keeps the addresses and ranges that an administrator blocked.
 *
 * The list is needed on every request, so it lives in one small autoloaded option: WordPress loads it together with
 * its own options and a visitor request costs no extra database query. The option has to exist even when the list is
 * empty, because WordPress asks the database for options it does not know.
 */
final class Blocks {

	const OPTION = 'towerhound_blocks'; // Range => {time of the block, time it ends or 0 for never}.
	const MAX    = 1000;

	/**
	 * Durations that can be chosen, in seconds. 0 means until the block is removed.
	 */
	const DURATIONS = array(
		'hour'    => 3600,
		'day'     => 86400,
		'week'    => 604800,
		'forever' => 0,
	);

	/**
	 * Largest ranges that can be blocked. Anything larger is far more likely a typing mistake than an attacker.
	 */
	const MIN_BITS_IPV4 = 8;
	const MIN_BITS_IPV6 = 16;

	/**
	 * Creates the option when it does not exist.
	 */
	public static function install() {
		Options::add( self::OPTION, array(), true );
	}

	/**
	 * Blocks that are in force, newest first.
	 *
	 * @return array[] Range => {time of the block, time it ends or 0}.
	 */
	public static function active() {
		$now    = time();
		$active = array_filter(
			self::stored(),
			function ( $block ) use ( $now ) {
				return self::is_active( $block, $now );
			}
		);
		uasort(
			$active,
			function ( $a, $b ) {
				return $b[0] - $a[0];
			}
		);
		return $active;
	}

	/**
	 * Block that covers an address. Runs on every request and only reads the autoloaded option.
	 *
	 * @param string $ip IP address.
	 * @return string The blocked address or range, empty when the address is not blocked.
	 */
	public static function find( $ip ) {
		return self::match( self::stored(), $ip );
	}

	/**
	 * Block of a list that covers an address. This has no WordPress dependency.
	 *
	 * @param array[] $blocks Range => {time of the block, time it ends or 0}.
	 * @param string  $ip     IP address.
	 * @return string See find().
	 */
	public static function match( array $blocks, $ip ) {
		if ( ! $blocks || '' === $ip ) {
			return '';
		}
		$now   = time();
		$exact = Ip::normalize_range( $ip );
		foreach ( array( $exact, '::ffff:' . $exact ) as $key ) { // An IPv4 address may have been blocked in its IPv6 form.
			if ( isset( $blocks[ $key ] ) && self::is_active( $blocks[ $key ], $now ) ) {
				return $key;
			}
		}
		foreach ( $blocks as $range => $block ) {
			if ( false !== strpos( $range, '/' ) && self::is_active( $block, $now ) && Ip::in_ranges( $ip, array( $range ) ) ) {
				return $range;
			}
		}
		return '';
	}

	/**
	 * Active blocks that match a search: part of the blocked address, or an address inside a blocked range.
	 *
	 * @param string $search Text, empty for all.
	 * @return array[] See active().
	 */
	public static function search( $search ) {
		$blocks = self::active();
		if ( '' === $search ) {
			return $blocks;
		}
		foreach ( array_keys( $blocks ) as $range ) {
			if ( false === stripos( $range, $search ) && ! Ip::in_ranges( $search, array( $range ) ) ) {
				unset( $blocks[ $range ] );
			}
		}
		return $blocks;
	}

	/**
	 * Why an address or range must not be blocked.
	 *
	 * @param string   $range   Address or range as returned by Ip::normalize_range().
	 * @param string   $own     Address of the person who blocks.
	 * @param string[] $server  Addresses of the site itself, which sends requests to itself for cron and scans.
	 * @param string[] $allowed Always allowed addresses and ranges.
	 * @return string Notice code, empty when it can be blocked.
	 */
	public static function refusal( $range, $own, array $server, array $allowed ) {
		if ( '' === $range ) {
			return 'block_invalid';
		}
		$parts = explode( '/', $range );
		if ( isset( $parts[1] ) && (int) $parts[1] < ( false !== strpos( $range, ':' ) ? self::MIN_BITS_IPV6 : self::MIN_BITS_IPV4 ) ) {
			return 'block_invalid';
		}
		if ( Ip::in_ranges( $own, array( $range ) ) ) {
			return 'block_self';
		}
		foreach ( $server as $ip ) {
			if ( Ip::in_ranges( $ip, array( $range ) ) ) {
				return 'block_server';
			}
		}
		return Ip::is_inside( $range, $allowed ) ? 'block_allowed' : '';
	}

	/**
	 * Blocks an address or range. A block that exists gets the new duration.
	 *
	 * @param string $range    Address or range that refusal() has nothing against.
	 * @param string $duration Key of DURATIONS.
	 * @return string Notice code: ip_blocked, block_full or block_failed.
	 */
	public static function add( $range, $duration ) {
		$blocks = self::active();
		unset( $blocks[ $range ] );
		if ( count( $blocks ) >= self::MAX ) {
			return 'block_full';
		}
		$now              = time();
		$seconds          = isset( self::DURATIONS[ $duration ] ) ? self::DURATIONS[ $duration ] : self::DURATIONS['day'];
		$blocks[ $range ] = array( $now, $seconds > 0 ? $now + $seconds : 0 );
		return self::store( $blocks ) ? 'ip_blocked' : 'block_failed';
	}

	/**
	 * Removes a block.
	 *
	 * @param string $range Blocked address or range.
	 * @return string Notice code: ip_unblocked, block_missing or block_failed.
	 */
	public static function remove( $range ) {
		$blocks = self::active();
		if ( ! isset( $blocks[ $range ] ) ) {
			return 'block_missing';
		}
		unset( $blocks[ $range ] );
		return self::store( $blocks ) ? 'ip_unblocked' : 'block_failed';
	}

	/**
	 * Removes blocks that have ended.
	 */
	public static function prune() {
		$active = self::active();
		if ( count( $active ) !== count( self::stored() ) ) {
			self::store( $active );
		}
	}

	/**
	 * Whether a block is in force.
	 *
	 * @param array $block {time of the block, time it ends or 0}.
	 * @param int   $now   Unix time.
	 * @return bool
	 */
	private static function is_active( $block, $now ) {
		return is_array( $block ) && isset( $block[1] ) && ( 0 === $block[1] || $block[1] > $now );
	}

	/**
	 * Reads the option.
	 *
	 * @return array[]
	 */
	private static function stored() {
		$blocks = Options::get( self::OPTION, array() );
		return is_array( $blocks ) ? $blocks : array();
	}

	/**
	 * Writes the option.
	 *
	 * @param array[] $blocks Blocks.
	 * @return bool Whether the list is stored. update_option() also returns false when nothing changed.
	 */
	private static function store( array $blocks ) {
		return Options::update( self::OPTION, $blocks, true ) || self::stored() === $blocks;
	}
}
