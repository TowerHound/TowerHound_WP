<?php
/**
 * Scan progress.
 *
 * @package TowerHound
 */

namespace TowerHound\Scanner;

defined( 'ABSPATH' ) || exit;

/**
 * Turns a scan row into one overall percentage.
 */
final class Progress {

	/**
	 * Part of the bar that each stage fills: start and end.
	 */
	const RANGES = array(
		'inventory'  => array( 0, 40 ),
		'integrity'  => array( 40, 45 ),
		'packages'   => array( 45, 60 ),
		'known'      => array( 60, 62 ),
		'signatures' => array( 62, 95 ),
		'compare'    => array( 95, 99 ),
		'done'       => array( 99, 100 ),
	);

	/**
	 * Overall percentage.
	 *
	 * @param array $scan Scan row with decoded state and progress.
	 * @return int 0 to 100.
	 */
	public static function percent( array $scan ) {
		if ( 'completed' === $scan['status'] ) {
			return 100;
		}
		if ( ! isset( self::RANGES[ $scan['stage'] ] ) ) {
			return 0;
		}
		list( $from, $to ) = self::RANGES[ $scan['stage'] ];

		$state = $scan['state'];
		$part  = 0.0;
		if ( 'inventory' === $scan['stage'] ) {
			$done     = self::counter( $scan, 'files_indexed' );
			$expected = isset( $state['expected'] ) ? (int) $state['expected'] : 0;
			// Without an earlier scan the number of files is unknown: the bar slows down but never stands still.
			$part = $expected > 0 ? $done / $expected : $done / ( $done + 20000 );
		} elseif ( 'packages' === $scan['stage'] && ! empty( $state['pkg_queue'] ) ) {
			$part = (int) $state['pkg_pos'] / count( $state['pkg_queue'] );
		} elseif ( 'signatures' === $scan['stage'] && ! empty( $state['sig_total'] ) ) {
			$part = self::counter( $scan, 'files_scanned' ) / (int) $state['sig_total'];
		}
		return (int) floor( $from + ( $to - $from ) * min( 1, max( 0, $part ) ) );
	}

	/**
	 * Counter of a scan, including what the running slice has not saved yet.
	 *
	 * @param array  $scan Scan row.
	 * @param string $key  files_indexed, files_scanned or findings_new.
	 * @return int
	 */
	public static function counter( array $scan, $key ) {
		$live = isset( $scan['progress'][ $key ] ) ? (int) $scan['progress'][ $key ] : 0;
		return max( (int) $scan[ $key ], $live );
	}
}
