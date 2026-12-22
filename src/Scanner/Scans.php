<?php
/**
 * Scan and file change storage.
 *
 * @package TowerHound
 */

namespace TowerHound\Scanner;

use TowerHound\Support\Schema;

defined( 'ABSPATH' ) || exit;

// phpcs:disable WordPress.DB.DirectDatabaseQuery -- own tables, no WordPress API exists for them.
// phpcs:disable WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- table names come from Schema::table().

/**
 * Reads and writes the scans and changes tables.
 */
final class Scans {

	/**
	 * Creates a scan row and returns it.
	 *
	 * @param string $trigger     manual, scheduled or cli.
	 * @param bool   $is_baseline Whether this is the first scan (no change report).
	 * @return array
	 */
	public static function create( $trigger, $is_baseline ) {
		global $wpdb;
		$now = time();
		$wpdb->insert(
			Schema::table( 'scans' ),
			array(
				'status'       => 'running',
				'trigger_type' => $trigger,
				'stage'        => 'inventory',
				'is_baseline'  => $is_baseline ? 1 : 0,
				'started_at'   => $now,
				'updated_at'   => $now,
				'notes'        => '',
				'state'        => '',
			),
			array( '%s', '%s', '%s', '%d', '%d', '%d', '%s', '%s' )
		);
		return self::get( (int) $wpdb->insert_id );
	}

	/**
	 * Returns a scan with its decoded state, or null.
	 *
	 * @param int $id Scan ID.
	 * @return array|null
	 */
	public static function get( $id ) {
		global $wpdb;
		$table = esc_sql( Schema::table( 'scans' ) );
		$row   = $wpdb->get_row( $wpdb->prepare( "SELECT * FROM {$table} WHERE id = %d", $id ), ARRAY_A );
		return $row ? self::decode( $row ) : null;
	}

	/**
	 * Returns the running scan, or null.
	 *
	 * @return array|null
	 */
	public static function running() {
		global $wpdb;
		$table = esc_sql( Schema::table( 'scans' ) );
		$row   = $wpdb->get_row( "SELECT * FROM {$table} WHERE status = 'running' ORDER BY id DESC LIMIT 1", ARRAY_A );
		return $row ? self::decode( $row ) : null;
	}

	/**
	 * Returns the most recent scan (any status), or null.
	 *
	 * @param string|null $status Only scans with this status.
	 * @return array|null
	 */
	public static function latest( $status = null ) {
		global $wpdb;
		$table = esc_sql( Schema::table( 'scans' ) );
		if ( null === $status ) {
			$row = $wpdb->get_row( "SELECT * FROM {$table} ORDER BY id DESC LIMIT 1", ARRAY_A );
		} else {
			$row = $wpdb->get_row( $wpdb->prepare( "SELECT * FROM {$table} WHERE status = %s ORDER BY id DESC LIMIT 1", $status ), ARRAY_A );
		}
		return $row ? self::decode( $row ) : null;
	}

	/**
	 * Returns the most recent scan that is not running any more, or null.
	 *
	 * @return array|null
	 */
	public static function latest_finished() {
		global $wpdb;
		$table = esc_sql( Schema::table( 'scans' ) );
		$row   = $wpdb->get_row( "SELECT * FROM {$table} WHERE status <> 'running' ORDER BY id DESC LIMIT 1", ARRAY_A );
		return $row ? self::decode( $row ) : null;
	}

	/**
	 * Recent completed scans, newest first (without state).
	 *
	 * @param int $limit Number of scans.
	 * @return array[]
	 */
	public static function recent_completed( $limit ) {
		global $wpdb;
		$table = esc_sql( Schema::table( 'scans' ) );
		return (array) $wpdb->get_results(
			$wpdb->prepare( "SELECT id, started_at, finished_at, is_baseline, files_added, files_modified, files_deleted FROM {$table} WHERE status = 'completed' ORDER BY id DESC LIMIT %d", $limit ),
			ARRAY_A
		);
	}

	/**
	 * Saves the given columns of a scan. The "state" key is JSON-encoded.
	 *
	 * @param int   $id     Scan ID.
	 * @param array $fields Columns.
	 */
	public static function save( $id, array $fields ) {
		global $wpdb;
		if ( isset( $fields['state'] ) && is_array( $fields['state'] ) ) {
			$fields['state'] = wp_json_encode( $fields['state'] );
		}
		$fields['updated_at'] = time();
		$wpdb->update( Schema::table( 'scans' ), $fields, array( 'id' => (int) $id ) );
	}

	/**
	 * Saves the given columns only while the scan is still running, so that a slice that is finishing can never
	 * bring a scan back that was stopped from another request in the meantime.
	 *
	 * @param int   $id     Scan ID.
	 * @param array $fields Columns.
	 */
	public static function save_running( $id, array $fields ) {
		global $wpdb;
		if ( isset( $fields['state'] ) && is_array( $fields['state'] ) ) {
			$fields['state'] = wp_json_encode( $fields['state'] );
		}
		$fields['updated_at'] = time();
		$wpdb->update(
			Schema::table( 'scans' ),
			$fields,
			array(
				'id'     => (int) $id,
				'status' => 'running',
			)
		);
	}

	/**
	 * Stores what the running slice is doing right now (display only, never used to resume) and tells the slice
	 * whether it may go on.
	 *
	 * @param int   $id       Scan ID.
	 * @param array $progress {files_indexed, files_scanned, findings_new, current}.
	 * @return bool False when the scan was stopped.
	 */
	public static function beat( $id, array $progress ) {
		global $wpdb;
		$table = esc_sql( Schema::table( 'scans' ) );
		self::save_running( $id, array( 'progress' => wp_json_encode( $progress ) ) );
		return 'running' === $wpdb->get_var( $wpdb->prepare( "SELECT status FROM {$table} WHERE id = %d", $id ) );
	}

	/**
	 * Moves the changes recorded by unfinished scans since the last completed scan to the given scan.
	 *
	 * A scan that was stopped or failed has already updated the file index, so the next scan would not see
	 * those changes again. Without this step they would never show up in any report.
	 *
	 * @param int $scan_id   New scan.
	 * @param int $completed Last completed scan.
	 * @return int Number of changes taken over.
	 */
	public static function adopt_changes( $scan_id, $completed ) {
		global $wpdb;
		$table = esc_sql( Schema::table( 'changes' ) );
		return (int) $wpdb->query( $wpdb->prepare( "UPDATE {$table} SET scan_id = %d WHERE scan_id > %d AND scan_id < %d", $scan_id, $completed, $scan_id ) );
	}

	/**
	 * Decodes the JSON and number columns.
	 *
	 * @param array $row Scan row.
	 * @return array
	 */
	private static function decode( array $row ) {
		foreach ( array( 'state', 'progress' ) as $key ) {
			$value       = ! empty( $row[ $key ] ) ? json_decode( $row[ $key ], true ) : array();
			$row[ $key ] = is_array( $value ) ? $value : array();
		}
		foreach ( array( 'id', 'is_baseline', 'background', 'started_at', 'updated_at', 'finished_at', 'files_indexed', 'files_scanned', 'files_added', 'files_modified', 'files_deleted', 'findings_new' ) as $key ) {
			$row[ $key ] = (int) $row[ $key ];
		}
		return $row;
	}

	/**
	 * Records a file change.
	 *
	 * @param int    $scan_id    Scan ID.
	 * @param string $path       Stored path.
	 * @param string $type       added, modified or deleted.
	 * @param int    $size       Current size.
	 * @param int    $old_size   Previous size.
	 * @param string $sha256     Current hash.
	 * @param string $old_sha256 Previous hash.
	 * @param int    $mtime      Modification time.
	 */
	public static function add_change( $scan_id, $path, $type, $size, $old_size, $sha256, $old_sha256, $mtime ) {
		global $wpdb;
		$wpdb->insert(
			Schema::table( 'changes' ),
			array(
				'scan_id'     => $scan_id,
				'path_hash'   => md5( $path ),
				'path'        => $path,
				'change_type' => $type,
				'size'        => $size,
				'old_size'    => $old_size,
				'sha256'      => $sha256,
				'old_sha256'  => $old_sha256,
				'mtime'       => $mtime,
			),
			array( '%d', '%s', '%s', '%s', '%d', '%d', '%s', '%s', '%d' )
		);
	}

	/**
	 * Records a file change on top of a change that the same report may already contain for the path (taken over
	 * from an unfinished scan).
	 *
	 * @param int    $scan_id    Scan ID.
	 * @param string $path       Stored path.
	 * @param string $type       added, modified or deleted.
	 * @param int    $size       Current size.
	 * @param int    $old_size   Previous size.
	 * @param string $sha256     Current hash.
	 * @param string $old_sha256 Previous hash.
	 * @param int    $mtime      Modification time.
	 */
	public static function merge_change( $scan_id, $path, $type, $size, $old_size, $sha256, $old_sha256, $mtime ) {
		global $wpdb;
		$table = esc_sql( Schema::table( 'changes' ) );
		$prev  = $wpdb->get_row( $wpdb->prepare( "SELECT id, change_type, old_size, old_sha256 FROM {$table} WHERE scan_id = %d AND path_hash = %s LIMIT 1", $scan_id, md5( $path ) ), ARRAY_A );
		if ( ! $prev ) {
			self::add_change( $scan_id, $path, $type, $size, $old_size, $sha256, $old_sha256, $mtime );
			return;
		}
		$merged = self::merged_type( $prev['change_type'], $type );
		if ( '' === $merged || ( 'modified' === $merged && '' !== $sha256 && $sha256 === $prev['old_sha256'] ) ) {
			$wpdb->delete( $table, array( 'id' => (int) $prev['id'] ), array( '%d' ) );
			return;
		}
		$wpdb->update(
			$table,
			array(
				'change_type' => $merged,
				'size'        => $size,
				'sha256'      => $sha256,
				'mtime'       => $mtime,
			),
			array( 'id' => (int) $prev['id'] ),
			array( '%s', '%d', '%s', '%d' ),
			array( '%d' )
		);
	}

	/**
	 * Combines two consecutive changes of one path.
	 *
	 * @param string $first  Earlier change type.
	 * @param string $second Later change type.
	 * @return string Combined type, empty when they cancel each other out.
	 */
	public static function merged_type( $first, $second ) {
		if ( 'added' === $first ) {
			return 'deleted' === $second ? '' : 'added';
		}
		if ( 'deleted' === $first && 'deleted' !== $second ) {
			return 'modified';
		}
		return $second;
	}

	/**
	 * Light rows (id, path, change_type) of the changes of a scan, for grouping. Read in pages by ID so that a
	 * very large report does not have to fit into one result set.
	 *
	 * @param int    $scan_id Scan ID.
	 * @param string $type    Change type filter, empty for all.
	 * @param string $search  Part of the path, empty for all.
	 * @param int    $after   Only rows with a larger ID.
	 * @param int    $limit   Page size.
	 * @return array[]
	 */
	public static function change_paths( $scan_id, $type, $search, $after, $limit ) {
		global $wpdb;
		$table = esc_sql( Schema::table( 'changes' ) );
		return (array) $wpdb->get_results(
			$wpdb->prepare(
				"SELECT id, path, change_type FROM {$table} WHERE scan_id = %d AND id > %d AND change_type LIKE %s AND path LIKE %s ORDER BY id LIMIT %d",
				$scan_id,
				$after,
				'' === $type ? '%' : $type,
				'%' . $wpdb->esc_like( $search ) . '%',
				$limit
			),
			ARRAY_A
		);
	}

	/**
	 * Full change rows by ID, keyed by ID.
	 *
	 * @param int[] $ids Row IDs.
	 * @return array[]
	 */
	public static function changes_by_id( array $ids ) {
		global $wpdb;
		$table = esc_sql( Schema::table( 'changes' ) );
		$rows  = array();
		foreach ( array_chunk( array_map( 'intval', $ids ), 200 ) as $chunk ) {
			$placeholders = implode( ',', array_fill( 0, count( $chunk ), '%d' ) );
			foreach ( (array) $wpdb->get_results( $wpdb->prepare( "SELECT * FROM {$table} WHERE id IN ({$placeholders})", $chunk ), ARRAY_A ) as $row ) { // phpcs:ignore WordPress.DB.PreparedSQLPlaceholders.UnfinishedPrepare -- placeholders built above.
				$rows[ (int) $row['id'] ] = $row;
			}
		}
		return $rows;
	}

	/**
	 * Finds changed files by path, newest scan first.
	 *
	 * @param string $search Part of the path.
	 * @param int    $limit  Maximum rows.
	 * @return array[] {scan_id, path, change_type}
	 */
	public static function find_changes( $search, $limit ) {
		global $wpdb;
		$changes = esc_sql( Schema::table( 'changes' ) );
		$scans   = esc_sql( Schema::table( 'scans' ) );
		return (array) $wpdb->get_results(
			$wpdb->prepare(
				"SELECT c.scan_id, c.path, c.change_type FROM {$changes} c INNER JOIN {$scans} s ON s.id = c.scan_id WHERE s.status = 'completed' AND c.path LIKE %s ORDER BY c.id DESC LIMIT %d",
				'%' . $wpdb->esc_like( $search ) . '%',
				$limit
			),
			ARRAY_A
		);
	}

	/**
	 * Number of changes found by a scan, by type.
	 *
	 * @param int $scan_id Scan ID.
	 * @return int[] Keys added, modified, deleted.
	 */
	public static function count_changes( $scan_id ) {
		global $wpdb;
		$table  = esc_sql( Schema::table( 'changes' ) );
		$counts = array(
			'added'    => 0,
			'modified' => 0,
			'deleted'  => 0,
		);
		foreach ( (array) $wpdb->get_results( $wpdb->prepare( "SELECT change_type, COUNT(*) AS n FROM {$table} WHERE scan_id = %d GROUP BY change_type", $scan_id ), ARRAY_A ) as $row ) {
			$counts[ $row['change_type'] ] = (int) $row['n'];
		}
		return $counts;
	}

	/**
	 * Deletes scans (and their changes) that started before the given time, keeping the latest completed scan.
	 *
	 * @param int $before Unix time.
	 */
	public static function prune( $before ) {
		global $wpdb;
		$scans   = esc_sql( Schema::table( 'scans' ) );
		$changes = esc_sql( Schema::table( 'changes' ) );
		$keep    = self::latest( 'completed' );
		$keep_id = $keep ? (int) $keep['id'] : 0;
		$ids     = $wpdb->get_col( $wpdb->prepare( "SELECT id FROM {$scans} WHERE started_at < %d AND id <> %d AND status <> 'running'", $before, $keep_id ) );
		foreach ( array_chunk( array_map( 'intval', $ids ), 200 ) as $chunk ) {
			$placeholders = implode( ',', array_fill( 0, count( $chunk ), '%d' ) );
			$wpdb->query( $wpdb->prepare( "DELETE FROM {$changes} WHERE scan_id IN ({$placeholders})", $chunk ) ); // phpcs:ignore WordPress.DB.PreparedSQLPlaceholders.UnfinishedPrepare -- placeholders built above.
			$wpdb->query( $wpdb->prepare( "DELETE FROM {$scans} WHERE id IN ({$placeholders})", $chunk ) ); // phpcs:ignore WordPress.DB.PreparedSQLPlaceholders.UnfinishedPrepare -- placeholders built above.
		}
	}
}
