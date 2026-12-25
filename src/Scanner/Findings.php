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
	 * Whether WordPress.org has the original of the file, as far as it is known for its current content.
	 */
	const ORIGINAL_UNKNOWN = 0;
	const ORIGINAL_NONE    = 1;
	const ORIGINAL_EXISTS  = 2;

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
	 * @param bool   $is_known Whether the checksum of the file is known, not something in it.
	 * @param string $channel  Channel of the signature package that the rule comes from, empty for any other rule.
	 * @param string $fingerprint    SignatureEngine::fingerprint() of the rule, empty for any other rule.
	 * @return bool
	 */
	public static function record( $scan_id, $path, $category, $rule_id, $severity, $line = 0, $excerpt = '', $sha256 = '', $is_known = false, $channel = '', $fingerprint = '' ) {
		global $wpdb;
		$table = esc_sql( Schema::table( 'findings' ) );
		$hash  = md5( $path );
		$now   = time();

		$row = $wpdb->get_row( $wpdb->prepare( "SELECT id, status, sha256, original, known FROM {$table} WHERE path_hash = %s AND rule_id = %s", $hash, $rule_id ) );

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
					'known'         => $is_known ? 1 : 0,
					'channel'       => $channel,
					'signature'     => $fingerprint,
				),
				array( '%s', '%s', '%s', '%s', '%s', '%d', '%s', '%s', '%s', '%d', '%d', '%d', '%d', '%d', '%s', '%s' )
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
				'original'     => $row->sha256 === $sha256 ? (int) $row->original : self::ORIGINAL_UNKNOWN,
				// What was found in the same content counts for more: the list of files says nothing about it.
				'known'        => $is_known && ( (int) $row->known || 'resolved' === $row->status || $row->sha256 !== $sha256 ) ? 1 : 0,
				'channel'      => $channel,
				'signature'    => $fingerprint,
			),
			array( 'id' => (int) $row->id ),
			array( '%s', '%d', '%s', '%s', '%s', '%d', '%d', '%d', '%d', '%s', '%s' ),
			array( '%d' )
		);
		return $is_new;
	}

	/**
	 * Open and ignored file findings of a path.
	 *
	 * @param string $path Stored path.
	 * @return array[] List of {id, rule_id, sha256, channel, signature}.
	 */
	public static function unresolved( $path ) {
		global $wpdb;
		$table = esc_sql( Schema::table( 'findings' ) );
		return (array) $wpdb->get_results( $wpdb->prepare( "SELECT id, rule_id, sha256, channel, signature FROM {$table} WHERE path_hash = %s AND category = %s AND status <> 'resolved'", md5( $path ), self::CATEGORY_FILE ), ARRAY_A );
	}

	/**
	 * Open and ignored findings about known malicious files that the given scan did not confirm. A file whose
	 * checksum could not be calculated is left out, because nothing is known about it. A byte string can have the
	 * same rule ID as the checksum of a file, so what found it is stored with the finding.
	 *
	 * @param int $scan_id Scan ID.
	 * @return array[] List of {id, path, rule_id, sha256, channel, signature, file_sha256}. The last one is null when the
	 *                 file is not in the index.
	 */
	public static function unconfirmed_known( $scan_id ) {
		global $wpdb;
		$table = esc_sql( Schema::table( 'findings' ) );
		$files = esc_sql( Schema::table( 'files' ) );
		return (array) $wpdb->get_results( $wpdb->prepare( "SELECT f.id, f.path, f.rule_id, f.sha256, f.channel, f.signature, i.sha256 AS file_sha256 FROM {$table} f LEFT JOIN {$files} i ON i.path_hash = f.path_hash WHERE f.known = 1 AND f.status <> 'resolved' AND f.last_scan_id < %d AND ( i.id IS NULL OR i.sha256 <> '' )", $scan_id ), ARRAY_A );
	}

	/**
	 * Resolves findings.
	 *
	 * @param int[] $ids Finding IDs.
	 */
	public static function resolve( array $ids ) {
		global $wpdb;
		$table = esc_sql( Schema::table( 'findings' ) );
		foreach ( array_chunk( array_map( 'intval', $ids ), 200 ) as $chunk ) {
			$placeholders = implode( ',', array_fill( 0, count( $chunk ), '%d' ) );
			$wpdb->query( $wpdb->prepare( "UPDATE {$table} SET status = 'resolved' WHERE id IN ({$placeholders})", $chunk ) ); // phpcs:ignore WordPress.DB.PreparedSQLPlaceholders.UnfinishedPrepare -- placeholders built above.
		}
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
	 * Rules that have findings.
	 *
	 * @return string[]
	 */
	public static function rule_ids() {
		global $wpdb;
		$table = esc_sql( Schema::table( 'findings' ) );
		return (array) $wpdb->get_col( "SELECT DISTINCT rule_id FROM {$table}" );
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
	 * Returns the finding of a rule in a file, or null.
	 *
	 * @param string $path    Stored path.
	 * @param string $rule_id Rule ID.
	 * @return array|null
	 */
	public static function find( $path, $rule_id ) {
		global $wpdb;
		$table = esc_sql( Schema::table( 'findings' ) );
		$row   = $wpdb->get_row( $wpdb->prepare( "SELECT * FROM {$table} WHERE path_hash = %s AND rule_id = %s", md5( $path ), $rule_id ), ARRAY_A );
		return $row && $row['path'] === $path && $row['rule_id'] === $rule_id ? $row : null;
	}

	/**
	 * Findings of any status in the order of their IDs, with size and modification time of the file.
	 *
	 * @param int $id    Only findings after this one.
	 * @param int $limit Number of rows.
	 * @return array[]
	 */
	public static function after( $id, $limit ) {
		global $wpdb;
		$table = esc_sql( Schema::table( 'findings' ) );
		$files = esc_sql( Schema::table( 'files' ) );
		return (array) $wpdb->get_results(
			$wpdb->prepare(
				"SELECT f.id, f.path_hash, f.path, f.category, f.rule_id, f.severity, f.line, f.sha256, f.status, f.first_seen, f.last_seen, f.sent, f.original, t.size, t.mtime
				FROM {$table} f LEFT JOIN {$files} t ON t.path_hash = f.path_hash WHERE f.id > %d ORDER BY f.id LIMIT %d",
				$id,
				$limit
			),
			ARRAY_A
		);
	}

	/**
	 * Findings of any status in the given files.
	 *
	 * @param string[] $paths Stored paths.
	 * @return array[]
	 */
	public static function of_paths( array $paths ) {
		global $wpdb;
		$table = esc_sql( Schema::table( 'findings' ) );
		$rows  = array();
		foreach ( array_chunk( array_map( 'md5', array_map( 'strval', $paths ) ), 200 ) as $chunk ) {
			$placeholders = implode( ',', array_fill( 0, count( $chunk ), '%s' ) );
			$rows         = array_merge( $rows, (array) $wpdb->get_results( $wpdb->prepare( "SELECT * FROM {$table} WHERE path_hash IN ({$placeholders})", $chunk ), ARRAY_A ) ); // phpcs:ignore WordPress.DB.PreparedSQLPlaceholders.UnfinishedPrepare -- placeholders built above.
		}
		return $rows;
	}

	/**
	 * Notes in which form findings were reported to TowerHound.
	 *
	 * @param string[] $prints Finding ID => fingerprint.
	 */
	public static function set_sent( array $prints ) {
		global $wpdb;
		foreach ( $prints as $id => $fingerprint ) {
			$wpdb->update( Schema::table( 'findings' ), array( 'sent' => $fingerprint ), array( 'id' => (int) $id ), array( '%s' ), array( '%d' ) );
		}
	}

	/**
	 * Forgets what was reported to TowerHound.
	 */
	public static function forget_sent() {
		global $wpdb;
		$table = esc_sql( Schema::table( 'findings' ) );
		$wpdb->query( "UPDATE {$table} SET sent = '' WHERE sent <> ''" );
	}

	/**
	 * Notes whether there is an original of a file.
	 *
	 * @param string $path_hash Path hash.
	 * @param int    $original  ORIGINAL_NONE or ORIGINAL_EXISTS.
	 */
	public static function set_original( $path_hash, $original ) {
		global $wpdb;
		$wpdb->update( Schema::table( 'findings' ), array( 'original' => $original ), array( 'path_hash' => $path_hash ), array( '%d' ), array( '%s' ) );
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
	 * Deletes resolved findings that were last seen before the given time, except for those of a quarantined file, which
	 * is still there and can be put back.
	 *
	 * @param int $before Unix time.
	 */
	public static function prune_resolved( $before ) {
		global $wpdb;
		$table = esc_sql( Schema::table( 'findings' ) );
		$files = esc_sql( Schema::table( 'quarantine' ) );
		$wpdb->query( $wpdb->prepare( "DELETE FROM {$table} WHERE status = 'resolved' AND last_seen < %d AND id NOT IN (SELECT finding_id FROM {$files})", $before ) );
	}
}
