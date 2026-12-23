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
	 * Paths with open or ignored findings of a category.
	 *
	 * @param string $category Category.
	 * @return string[]
	 */
	public static function paths( $category ) {
		global $wpdb;
		$table = esc_sql( Schema::table( 'findings' ) );
		return (array) $wpdb->get_col( $wpdb->prepare( "SELECT DISTINCT path FROM {$table} WHERE category = %s AND status <> 'resolved'", $category ) );
	}

	/**
	 * Resolves the findings of a category for several paths.
	 *
	 * @param string[] $path_hashes Path hashes, a few hundred at most.
	 * @param string   $category    Category.
	 */
	public static function resolve_paths( array $path_hashes, $category ) {
		global $wpdb;
		$table        = esc_sql( Schema::table( 'findings' ) );
		$placeholders = implode( ',', array_fill( 0, count( $path_hashes ), '%s' ) );
		$wpdb->query( $wpdb->prepare( "UPDATE {$table} SET status = 'resolved' WHERE category = %s AND status <> 'resolved' AND path_hash IN ({$placeholders})", array_merge( array( $category ), $path_hashes ) ) ); // phpcs:ignore WordPress.DB.PreparedSQLPlaceholders.UnfinishedPrepare,WordPress.DB.PreparedSQLPlaceholders.ReplacementsWrongNumber -- placeholders built above.
	}

	/**
	 * Resolves the findings of a deleted file, except the one that reports the file as missing.
	 *
	 * @param string $path_hash Path hash.
	 */
	public static function resolve_deleted_path( $path_hash ) {
		global $wpdb;
		$table = esc_sql( Schema::table( 'findings' ) );
		$wpdb->query( $wpdb->prepare( "UPDATE {$table} SET status = 'resolved' WHERE path_hash = %s AND status <> 'resolved' AND rule_id <> 'core.missing'", $path_hash ) );
	}

	/**
	 * Resolves the findings of a path in a category, except the given rules.
	 *
	 * @param string   $path     Stored path.
	 * @param string   $category Category.
	 * @param string[] $keep     Rule IDs that still apply.
	 */
	public static function resolve_except( $path, $category, array $keep ) {
		global $wpdb;
		$table        = esc_sql( Schema::table( 'findings' ) );
		$keep[]       = ''; // Never an empty list.
		$placeholders = implode( ',', array_fill( 0, count( $keep ), '%s' ) );
		$wpdb->query( $wpdb->prepare( "UPDATE {$table} SET status = 'resolved' WHERE path_hash = %s AND category = %s AND status <> 'resolved' AND rule_id NOT IN ({$placeholders})", array_merge( array( md5( $path ), $category ), $keep ) ) ); // phpcs:ignore WordPress.DB.PreparedSQLPlaceholders.UnfinishedPrepare,WordPress.DB.PreparedSQLPlaceholders.ReplacementsWrongNumber -- placeholders built above.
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
	 * Returns a finding, or null.
	 *
	 * @param int $id Finding ID.
	 * @return array|null
	 */
	public static function get( $id ) {
		global $wpdb;
		$table = esc_sql( Schema::table( 'findings' ) );
		$row   = $wpdb->get_row( $wpdb->prepare( "SELECT * FROM {$table} WHERE id = %d", $id ), ARRAY_A );
		return $row ? $row : null;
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
		return self::by_ids( array_slice( self::ids( $status ), $offset, $limit ) );
	}

	/**
	 * IDs of the matching findings: most severe first, then the oldest report first.
	 *
	 * @param string   $status     Status.
	 * @param string[] $severities Only these severities, empty for all.
	 * @param string   $search     Part of the path, empty for all.
	 * @param string[] $rules      Rule IDs that match the search as well (their titles contain the text).
	 * @return int[]
	 */
	public static function ids( $status, array $severities = array(), $search = '', array $rules = array() ) {
		global $wpdb;
		$table      = esc_sql( Schema::table( 'findings' ) );
		$severities = empty( $severities ) ? SignatureEngine::SEVERITIES : array_values( $severities );
		$rules[]    = ''; // Never an empty list.
		$in_sev     = implode( ',', array_fill( 0, count( $severities ), '%s' ) );
		$in_rules   = implode( ',', array_fill( 0, count( $rules ), '%s' ) );
		$ids        = $wpdb->get_col(
			$wpdb->prepare( // phpcs:ignore WordPress.DB.PreparedSQLPlaceholders.ReplacementsWrongNumber -- the array holds one value per placeholder.
				"SELECT id FROM {$table} WHERE status = %s AND severity IN ({$in_sev}) AND (path LIKE %s OR rule_id IN ({$in_rules}))
				ORDER BY CASE severity WHEN 'critical' THEN 0 WHEN 'high' THEN 1 WHEN 'medium' THEN 2 WHEN 'low' THEN 3 ELSE 4 END, first_seen, id", // phpcs:ignore WordPress.DB.PreparedSQLPlaceholders.UnfinishedPrepare -- placeholders built above.
				array_merge( array( $status ), $severities, array( '%' . $wpdb->esc_like( $search ) . '%' ), $rules )
			)
		);
		return array_map( 'intval', (array) $ids );
	}

	/**
	 * Rows of the given findings, in the given order.
	 *
	 * @param int[] $ids IDs.
	 * @return array[]
	 */
	public static function by_ids( array $ids ) {
		global $wpdb;
		$table = esc_sql( Schema::table( 'findings' ) );
		$rows  = array_fill_keys( $ids, null );
		foreach ( array_chunk( $ids, 200 ) as $chunk ) {
			$placeholders = implode( ',', array_fill( 0, count( $chunk ), '%d' ) );
			foreach ( (array) $wpdb->get_results( $wpdb->prepare( "SELECT * FROM {$table} WHERE id IN ({$placeholders})", $chunk ), ARRAY_A ) as $row ) { // phpcs:ignore WordPress.DB.PreparedSQLPlaceholders.UnfinishedPrepare -- placeholders built above.
				$rows[ (int) $row['id'] ] = $row;
			}
		}
		return array_values( array_filter( $rows ) );
	}

	/**
	 * Open findings counted by rule, most frequent first.
	 *
	 * @param string $severity Severity.
	 * @return int[] Rule ID => count.
	 */
	public static function open_by_rule( $severity ) {
		global $wpdb;
		$table  = esc_sql( Schema::table( 'findings' ) );
		$counts = array();
		foreach ( (array) $wpdb->get_results( $wpdb->prepare( "SELECT rule_id, COUNT(*) AS n FROM {$table} WHERE status = 'open' AND severity = %s GROUP BY rule_id ORDER BY n DESC, rule_id", $severity ), ARRAY_A ) as $row ) {
			$counts[ $row['rule_id'] ] = (int) $row['n'];
		}
		return $counts;
	}

	/**
	 * Number of different files with an open finding.
	 *
	 * @param string[] $severities Severities.
	 * @return int
	 */
	public static function open_files( array $severities ) {
		global $wpdb;
		$table        = esc_sql( Schema::table( 'findings' ) );
		$placeholders = implode( ',', array_fill( 0, count( $severities ), '%s' ) );
		return (int) $wpdb->get_var( $wpdb->prepare( "SELECT COUNT(DISTINCT path_hash) FROM {$table} WHERE status = 'open' AND severity IN ({$placeholders})", $severities ) ); // phpcs:ignore WordPress.DB.PreparedSQLPlaceholders.UnfinishedPrepare -- placeholders built above.
	}

	/**
	 * Number of open or ignored findings of a rule.
	 *
	 * @param string $rule_id Rule ID.
	 * @return int
	 */
	public static function count_rule( $rule_id ) {
		global $wpdb;
		$table = esc_sql( Schema::table( 'findings' ) );
		return (int) $wpdb->get_var( $wpdb->prepare( "SELECT COUNT(*) FROM {$table} WHERE rule_id = %s AND status <> 'resolved'", $rule_id ) );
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
	 * Findings counted by severity.
	 *
	 * @param string $status Status.
	 * @return int[]
	 */
	public static function by_severity( $status = 'open' ) {
		global $wpdb;
		$table  = esc_sql( Schema::table( 'findings' ) );
		$counts = array_fill_keys( SignatureEngine::SEVERITIES, 0 );
		$rows   = $wpdb->get_results( $wpdb->prepare( "SELECT severity, COUNT(*) AS n FROM {$table} WHERE status = %s GROUP BY severity", $status ), ARRAY_A );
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
