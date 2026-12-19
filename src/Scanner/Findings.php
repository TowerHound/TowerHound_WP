<?php
/**
 * Findings storage.
 *
 * @package TowerHound
 */

namespace TowerHound\Scanner;

use TowerHound\Support\Schema;

defined( 'ABSPATH' ) || exit;

// phpcs:disable WordPress.DB.DirectDatabaseQuery -- own tables, no WordPress API exists for them.
// phpcs:disable WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- table names come from Schema::table().

/**
 * Reads and writes rows of the findings table.
 *
 * Categories: "integrity" findings are re-evaluated completely on every scan, "file" findings only when the
 * file is (re)scanned. Statuses: open, ignored, resolved.
 */
final class Findings {

	const CATEGORY_INTEGRITY = 'integrity';
	const CATEGORY_FILE      = 'file';

	/**
	 * Inserts or refreshes a finding. Returns true when the finding is new or re-opened.
	 *
	 * An ignored finding stays ignored while the file content (SHA-256) is unchanged.
	 *
	 * @param int    $scan_id  Scan ID.
	 * @param string $path     Stored path.
	 * @param string $category Category.
	 * @param string $rule_id  Rule or signature ID.
	 * @param string $severity Severity.
	 * @param int    $line     Line number, 0 when not applicable.
	 * @param string $excerpt  Matched text.
	 * @param string $sha256   File hash.
	 * @return bool
	 */
	public static function record( $scan_id, $path, $category, $rule_id, $severity, $line = 0, $excerpt = '', $sha256 = '' ) {
		global $wpdb;
		$table = esc_sql( Schema::table( 'findings' ) );
		$hash  = md5( $path );
		$now   = time();

		$row = $wpdb->get_row( $wpdb->prepare( "SELECT id, status, sha256 FROM {$table} WHERE path_hash = %s AND rule_id = %s", $hash, $rule_id ) );

		if ( ! $row ) {
			$wpdb->insert(
				$table,
				array(
					'path_hash'     => $hash,
					'path'          => $path,
					'category'      => $category,
					'rule_id'       => $rule_id,
					'severity'      => $severity,
					'line'          => (int) $line,
					'excerpt'       => $excerpt,
					'sha256'        => $sha256,
					'status'        => 'open',
					'first_seen'    => $now,
					'last_seen'     => $now,
					'first_scan_id' => $scan_id,
					'last_scan_id'  => $scan_id,
				),
				array( '%s', '%s', '%s', '%s', '%s', '%d', '%s', '%s', '%s', '%d', '%d', '%d', '%d' )
			);
			return true;
		}

		$status = $row->status;
		$is_new = false;
		if ( 'resolved' === $status || ( 'ignored' === $status && $row->sha256 !== $sha256 ) ) {
			$status = 'open';
			$is_new = true;
		}

		$wpdb->update(
			$table,
			array(
				'severity'     => $severity,
				'line'         => (int) $line,
				'excerpt'      => $excerpt,
				'sha256'       => $sha256,
				'status'       => $status,
				'last_seen'    => $now,
				'last_scan_id' => $scan_id,
			),
			array( 'id' => (int) $row->id ),
			array( '%s', '%d', '%s', '%s', '%s', '%d', '%d' ),
			array( '%d' )
		);
		return $is_new;
	}

	/**
	 * Resolves file findings of a path that were not confirmed by the given scan.
	 *
	 * @param string $path    Stored path.
	 * @param int    $scan_id Scan that just re-scanned the file.
	 */
	public static function resolve_stale_for_path( $path, $scan_id ) {
		global $wpdb;
		$table = esc_sql( Schema::table( 'findings' ) );
		$wpdb->query(
			$wpdb->prepare(
				"UPDATE {$table} SET status = 'resolved' WHERE path_hash = %s AND category = %s AND status <> 'resolved' AND last_scan_id <> %d",
				md5( $path ),
				self::CATEGORY_FILE,
				$scan_id
			)
		);
	}

	/**
	 * Resolves every finding of a path (the file was deleted).
	 *
	 * @param string $path_hash Path hash.
	 */
	public static function resolve_path( $path_hash ) {
		global $wpdb;
		$table = esc_sql( Schema::table( 'findings' ) );
		$wpdb->query( $wpdb->prepare( "UPDATE {$table} SET status = 'resolved' WHERE path_hash = %s AND status <> 'resolved'", $path_hash ) );
	}

	/**
	 * Resolves findings of a category that the given scan did not confirm.
	 *
	 * @param string $category Category.
	 * @param int    $scan_id  Scan ID.
	 */
	public static function resolve_unconfirmed( $category, $scan_id ) {
		global $wpdb;
		$table = esc_sql( Schema::table( 'findings' ) );
		$wpdb->query(
			$wpdb->prepare(
				"UPDATE {$table} SET status = 'resolved' WHERE category = %s AND status <> 'resolved' AND last_scan_id < %d",
				$category,
				$scan_id
			)
		);
	}

	/**
	 * Changes the status of a finding (open/ignored).
	 *
	 * @param int    $id     Finding ID.
	 * @param string $status New status.
	 * @return bool
	 */
	public static function set_status( $id, $status ) {
		global $wpdb;
		if ( ! in_array( $status, array( 'open', 'ignored' ), true ) ) {
			return false;
		}
		return false !== $wpdb->update( Schema::table( 'findings' ), array( 'status' => $status ), array( 'id' => (int) $id ), array( '%s' ), array( '%d' ) );
	}

	/**
	 * Lists findings with the given status, most severe first.
	 *
	 * @param string $status Status.
	 * @param int    $limit  Page size.
	 * @param int    $offset Offset.
	 * @return array[]
	 */
	public static function query( $status, $limit, $offset ) {
		global $wpdb;
		$table = esc_sql( Schema::table( 'findings' ) );
		return $wpdb->get_results(
			$wpdb->prepare(
				"SELECT * FROM {$table} WHERE status = %s
				ORDER BY CASE severity WHEN 'critical' THEN 0 WHEN 'high' THEN 1 WHEN 'medium' THEN 2 WHEN 'low' THEN 3 ELSE 4 END, last_seen DESC, id DESC
				LIMIT %d OFFSET %d",
				$status,
				$limit,
				$offset
			),
			ARRAY_A
		);
	}

	/**
	 * Number of findings with the given status.
	 *
	 * @param string $status Status.
	 * @return int
	 */
	public static function count( $status ) {
		global $wpdb;
		$table = esc_sql( Schema::table( 'findings' ) );
		return (int) $wpdb->get_var( $wpdb->prepare( "SELECT COUNT(*) FROM {$table} WHERE status = %s", $status ) );
	}

	/**
	 * Open findings counted by severity.
	 *
	 * @return int[]
	 */
	public static function open_by_severity() {
		global $wpdb;
		$table  = esc_sql( Schema::table( 'findings' ) );
		$counts = array_fill_keys( SignatureEngine::SEVERITIES, 0 );
		$rows   = $wpdb->get_results( "SELECT severity, COUNT(*) AS n FROM {$table} WHERE status = 'open' GROUP BY severity", ARRAY_A );
		foreach ( (array) $rows as $row ) {
			if ( isset( $counts[ $row['severity'] ] ) ) {
				$counts[ $row['severity'] ] = (int) $row['n'];
			}
		}
		return $counts;
	}

	/**
	 * Deletes resolved findings that were last seen before the given time.
	 *
	 * @param int $before Unix time.
	 */
	public static function prune_resolved( $before ) {
		global $wpdb;
		$table = esc_sql( Schema::table( 'findings' ) );
		$wpdb->query( $wpdb->prepare( "DELETE FROM {$table} WHERE status = 'resolved' AND last_seen < %d", $before ) );
	}
}
