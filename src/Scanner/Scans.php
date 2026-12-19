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
	 * Decodes the state column.
	 *
	 * @param array $row Scan row.
	 * @return array
	 */
	private static function decode( array $row ) {
		$state        = ! empty( $row['state'] ) ? json_decode( $row['state'], true ) : array();
		$row['state'] = is_array( $state ) ? $state : array();
		foreach ( array( 'id', 'is_baseline', 'started_at', 'updated_at', 'finished_at', 'files_indexed', 'files_scanned', 'files_added', 'files_modified', 'files_deleted', 'findings_new' ) as $key ) {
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
	 * Changes found by a scan.
	 *
	 * @param int    $scan_id Scan ID.
	 * @param string $type    Change type filter, empty for all.
	 * @param int    $limit   Page size.
	 * @param int    $offset  Offset.
	 * @return array[]
	 */
	public static function changes( $scan_id, $type, $limit, $offset ) {
		global $wpdb;
		$table = esc_sql( Schema::table( 'changes' ) );
		if ( '' === $type ) {
			$sql = $wpdb->prepare( "SELECT * FROM {$table} WHERE scan_id = %d ORDER BY change_type, path LIMIT %d OFFSET %d", $scan_id, $limit, $offset );
		} else {
			$sql = $wpdb->prepare( "SELECT * FROM {$table} WHERE scan_id = %d AND change_type = %s ORDER BY path LIMIT %d OFFSET %d", $scan_id, $type, $limit, $offset );
		}
		return (array) $wpdb->get_results( $sql, ARRAY_A ); // phpcs:ignore WordPress.DB.PreparedSQL.NotPrepared -- prepared above.
	}

	/**
	 * Number of changes found by a scan.
	 *
	 * @param int    $scan_id Scan ID.
	 * @param string $type    Change type filter, empty for all.
	 * @return int
	 */
	public static function count_changes( $scan_id, $type = '' ) {
		global $wpdb;
		$table = esc_sql( Schema::table( 'changes' ) );
		if ( '' === $type ) {
			return (int) $wpdb->get_var( $wpdb->prepare( "SELECT COUNT(*) FROM {$table} WHERE scan_id = %d", $scan_id ) );
		}
		return (int) $wpdb->get_var( $wpdb->prepare( "SELECT COUNT(*) FROM {$table} WHERE scan_id = %d AND change_type = %s", $scan_id, $type ) );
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
