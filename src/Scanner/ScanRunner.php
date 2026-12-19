<?php
/**
 * Time-sliced, resumable scan job.
 *
 * @package TowerHound
 */

namespace TowerHound\Scanner;

use TowerHound\Support\Paths;
use TowerHound\Support\Schema;
use TowerHound\Support\Settings;

defined( 'ABSPATH' ) || exit;

// phpcs:disable WordPress.DB.DirectDatabaseQuery -- own tables, no WordPress API exists for them.
// phpcs:disable WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- table names come from Schema::table().

/**
 * Runs a scan in short slices so it fits shared hosting limits.
 *
 * Stages:
 * 1. inventory  - walk the WordPress tree, update the file index, record added/modified/deleted files;
 * 2. integrity  - compare core files with the official WordPress.org checksums;
 * 3. signatures - match new or changed files against the signature set;
 * 4. done.
 *
 * Every slice stops at a time budget and stores its cursor in the scan row. Slices are driven by the admin
 * screen (AJAX), by WP-Cron, or by WP-CLI. A lock option guarantees that only one slice runs at a time.
 */
final class ScanRunner {

	const LOCK_OPTION    = 'towerhound_scan_lock';
	const CRON_HOOK      = 'towerhound_scan_tick';
	const HASH_MAX_BYTES = 67108864; // 64 MB; bigger files are tracked by size and mtime only.
	const MEDIA_PEEK     = 8192;     // Bytes read from the start and end of an uploaded non-PHP file.
	const STALE_AFTER    = 1800;     // A running scan without progress for 30 minutes is marked failed.

	/**
	 * Signature engine (lazy).
	 *
	 * @var SignatureEngine|null
	 */
	private static $engine = null;

	/**
	 * Returns the bundled signature engine.
	 *
	 * @return SignatureEngine
	 */
	public static function engine() {
		if ( null === self::$engine ) {
			self::$engine = SignatureEngine::from_file( TOWERHOUND_DIR . 'data/signatures.json' );
		}
		return self::$engine;
	}

	/**
	 * Starts a scan unless one is already running. Returns the running scan.
	 *
	 * @param string $trigger manual, scheduled or cli.
	 * @return array
	 */
	public static function start( $trigger ) {
		global $wpdb;

		$running = Scans::running();
		if ( $running && ( time() - $running['updated_at'] ) < self::STALE_AFTER ) {
			return $running;
		}
		if ( $running ) {
			Scans::save(
				$running['id'],
				array(
					'status'      => 'failed',
					'finished_at' => time(),
					'notes'       => __( 'The scan stopped making progress and was abandoned.', 'towerhound' ),
				)
			);
		}

		$files = esc_sql( Schema::table( 'files' ) );
		// Until one scan has completed there is no reference to compare with, so no changes are reported.
		$is_baseline = null === Scans::latest( 'completed' );

		// A new signature set means every file matched with an older set has to be matched again.
		$rules = self::engine()->version();
		$wpdb->query( $wpdb->prepare( "UPDATE {$files} SET needs_scan = 1 WHERE scanned_rules <> '' AND scanned_rules <> %s", $rules ) );

		$scan = Scans::create( $trigger, $is_baseline );
		Scans::save(
			$scan['id'],
			array(
				'state' => array(
					'queue'  => Paths::scan_roots(),
					'dir'    => null,
					'offset' => 0,
					'phase'  => 'walk',
				),
			)
		);
		self::schedule_tick( 15 );
		return Scans::get( $scan['id'] );
	}

	/**
	 * Cancels the running scan.
	 *
	 * @return bool
	 */
	public static function cancel() {
		$running = Scans::running();
		if ( ! $running ) {
			return false;
		}
		Scans::save(
			$running['id'],
			array(
				'status'      => 'cancelled',
				'finished_at' => time(),
			)
		);
		wp_clear_scheduled_hook( self::CRON_HOOK );
		return true;
	}

	/**
	 * WP-Cron callback: runs one slice and schedules the next one while the scan is running.
	 */
	public static function cron_tick() {
		self::tick( self::budget( 20 ) );
	}

	/**
	 * Runs one slice of the running scan.
	 *
	 * @param float $budget Seconds the slice may run.
	 * @return array|null The scan after the slice, or null when no scan is running.
	 */
	public static function tick( $budget ) {
		$scan = Scans::running();
		if ( ! $scan ) {
			return null;
		}
		if ( ! self::lock( (int) ceil( $budget ) + 60 ) ) {
			return $scan; // Another slice is running.
		}

		// Large PHP files are tokenized for the code-scope signatures; allow what WordPress allows its admin.
		wp_raise_memory_limit( 'towerhound_scan' );

		$deadline = microtime( true ) + $budget;
		try {
			$scan = self::run_stages( $scan, $deadline );
		} catch ( \Throwable $e ) {
			Scans::save(
				$scan['id'],
				array(
					'status'      => 'failed',
					'finished_at' => time(),
					/* translators: %s: error message. */
					'notes'       => sprintf( __( 'Scan failed: %s', 'towerhound' ), $e->getMessage() ),
				)
			);
			$scan = Scans::get( $scan['id'] );
		}
		self::unlock();

		if ( $scan && 'running' === $scan['status'] ) {
			self::schedule_tick( 30 );
		}
		return $scan;
	}

	/**
	 * Time budget for a slice, kept below max_execution_time.
	 *
	 * @param int $preferred Preferred seconds.
	 * @return int
	 */
	public static function budget( $preferred ) {
		$max = (int) ini_get( 'max_execution_time' );
		if ( $max > 0 ) {
			$preferred = min( $preferred, max( 2, $max - 10 ) );
		}
		return $preferred;
	}

	/**
	 * Runs stages until the deadline or the end of the scan.
	 *
	 * @param array $scan     Scan row.
	 * @param float $deadline microtime() deadline.
	 * @return array
	 */
	private static function run_stages( array $scan, $deadline ) {
		while ( microtime( true ) < $deadline && 'running' === $scan['status'] ) {
			switch ( $scan['stage'] ) {
				case 'inventory':
					$scan = self::stage_inventory( $scan, $deadline );
					break;
				case 'integrity':
					$scan = self::stage_integrity( $scan, $deadline );
					break;
				case 'signatures':
					$scan = self::stage_signatures( $scan, $deadline );
					break;
				default:
					$scan = self::finish( $scan );
			}
			Scans::save(
				$scan['id'],
				array_intersect_key(
					$scan,
					array_flip( array( 'stage', 'status', 'finished_at', 'files_indexed', 'files_scanned', 'files_added', 'files_modified', 'files_deleted', 'findings_new', 'notes', 'state' ) )
				)
			);
			// Stop if the scan was cancelled from another request in the meantime.
			$fresh = Scans::get( $scan['id'] );
			if ( ! $fresh || 'running' !== $fresh['status'] ) {
				return $fresh ? $fresh : $scan;
			}
		}
		return $scan;
	}

	/**
	 * Inventory stage: walks directories and updates the file index.
	 *
	 * @param array $scan     Scan row.
	 * @param float $deadline Deadline.
	 * @return array
	 */
	private static function stage_inventory( array $scan, $deadline ) {
		$state = $scan['state'];

		if ( 'walk' === $state['phase'] ) {
			while ( microtime( true ) < $deadline ) {
				if ( null === $state['dir'] ) {
					if ( empty( $state['queue'] ) ) {
						$state['phase']      = 'deleted';
						$state['del_cursor'] = 0;
						break;
					}
					$state['dir']         = array_shift( $state['queue'] );
					$state['offset']      = 0;
					$state['queued_upto'] = 0;
				}
				$done = self::walk_dir( $scan, $state, $deadline );
				if ( ! $done ) {
					break;
				}
				$state['dir'] = null;
			}
		}

		if ( 'deleted' === $state['phase'] && microtime( true ) < $deadline ) {
			if ( self::detect_deleted( $scan, $state, $deadline ) ) {
				$scan['stage']  = 'integrity';
				$state['phase'] = 'checksums';
			}
		}

		$scan['state'] = $state;
		return $scan;
	}

	/**
	 * Processes one directory from the saved offset. Returns true when the directory is finished.
	 *
	 * @param array $scan     Scan row (counters are updated).
	 * @param array $state    Scan state (queue and offset are updated).
	 * @param float $deadline Deadline.
	 * @return bool
	 */
	private static function walk_dir( array &$scan, array &$state, $deadline ) {
		global $wpdb;
		$table   = esc_sql( Schema::table( 'files' ) );
		$dir_rel = $state['dir'];
		$dir_abs = '' === $dir_rel ? untrailingslashit( Paths::root() ) : Paths::abs( $dir_rel );

		$entries = @scandir( $dir_abs ); // phpcs:ignore WordPress.PHP.NoSilencedErrors -- unreadable directories (open_basedir, permissions) are skipped.
		if ( false === $entries ) {
			return true;
		}
		$entries  = array_values( array_diff( $entries, array( '.', '..' ) ) );
		$excluded = (array) Settings::get( 'scan_exclude' );
		$files    = array();

		// When a directory is resumed, subdirectories before "queued_upto" are already in the queue.
		$queued_upto = isset( $state['queued_upto'] ) ? (int) $state['queued_upto'] : 0;
		$count       = count( $entries );
		for ( $i = $state['offset']; $i < $count; $i++ ) {
			$name = $entries[ $i ];
			$rel  = '' === $dir_rel ? $name : $dir_rel . '/' . $name;
			$abs  = $dir_abs . '/' . $name;

			// Symlinks are not followed: they can point outside the WordPress tree or create loops.
			if ( is_link( $abs ) || self::is_excluded( $rel, $excluded ) ) {
				continue;
			}
			if ( is_dir( $abs ) ) {
				if ( $i >= $queued_upto && ! in_array( $name, array( '.git', '.svn', '.hg' ), true ) ) {
					$state['queue'][] = $rel;
				}
				continue;
			}
			if ( is_file( $abs ) ) {
				$files[ $i ] = $rel;
			}
		}
		$state['queued_upto'] = max( $queued_upto, $count );

		// Existing index rows of this directory, fetched in chunks.
		$known = array();
		foreach ( array_chunk( array_values( $files ), 200 ) as $chunk ) {
			$hashes       = array_map( array( Paths::class, 'hash' ), $chunk );
			$placeholders = implode( ',', array_fill( 0, count( $hashes ), '%s' ) );
			$rows         = $wpdb->get_results( $wpdb->prepare( "SELECT id, path_hash, size, mtime, sha256 FROM {$table} WHERE path_hash IN ({$placeholders})", $hashes ), ARRAY_A ); // phpcs:ignore WordPress.DB.PreparedSQLPlaceholders.UnfinishedPrepare -- placeholders built above.
			foreach ( (array) $rows as $row ) {
				$known[ $row['path_hash'] ] = $row;
			}
		}

		$uploads = Paths::uploads_prefix();
		$seen    = array();
		$done    = true;

		foreach ( $files as $i => $rel ) {
			if ( microtime( true ) >= $deadline ) {
				$state['offset'] = $i;
				$done            = false;
				break;
			}
			$abs   = Paths::abs( $rel );
			$hash  = Paths::hash( $rel );
			$size  = (int) @filesize( $abs ); // phpcs:ignore WordPress.PHP.NoSilencedErrors -- file may vanish during the scan.
			$mtime = (int) @filemtime( $abs ); // phpcs:ignore WordPress.PHP.NoSilencedErrors -- file may vanish during the scan.
			$type  = FileTypes::classify( $rel, $uploads );
			++$scan['files_indexed'];

			if ( ! isset( $known[ $hash ] ) ) {
				$sha = self::sha256( $abs, $size );
				$wpdb->insert(
					$table,
					array(
						'path_hash'  => $hash,
						'path'       => $rel,
						'size'       => $size,
						'mtime'      => $mtime,
						'sha256'     => $sha,
						'seen_scan'  => $scan['id'],
						'needs_scan' => null === $type ? 0 : 1,
					),
					array( '%s', '%s', '%d', '%d', '%s', '%d', '%d' )
				);
				if ( ! $scan['is_baseline'] ) {
					Scans::add_change( $scan['id'], $rel, 'added', $size, 0, $sha, '', $mtime );
					++$scan['files_added'];
				}
				continue;
			}

			$row = $known[ $hash ];
			if ( (int) $row['size'] === $size && (int) $row['mtime'] === $mtime ) {
				$seen[] = (int) $row['id'];
				continue;
			}

			$sha     = self::sha256( $abs, $size );
			$changed = ( '' !== $sha && '' !== $row['sha256'] ) ? ( $sha !== $row['sha256'] ) : true;
			$update  = array(
				'size'      => $size,
				'mtime'     => $mtime,
				'sha256'    => $sha,
				'seen_scan' => $scan['id'],
			);
			if ( $changed ) {
				$update['needs_scan'] = null === $type ? 0 : 1;
				Scans::add_change( $scan['id'], $rel, 'modified', $size, (int) $row['size'], $sha, $row['sha256'], $mtime );
				++$scan['files_modified'];
			}
			$wpdb->update( $table, $update, array( 'id' => (int) $row['id'] ) );
		}

		foreach ( array_chunk( $seen, 500 ) as $chunk ) {
			$placeholders = implode( ',', array_fill( 0, count( $chunk ), '%d' ) );
			$wpdb->query( $wpdb->prepare( "UPDATE {$table} SET seen_scan = %d WHERE id IN ({$placeholders})", array_merge( array( $scan['id'] ), $chunk ) ) ); // phpcs:ignore WordPress.DB.PreparedSQLPlaceholders.UnfinishedPrepare -- placeholders built above.
		}

		if ( $done ) {
			$state['offset'] = 0;
		}
		return $done;
	}

	/**
	 * Records index rows that were not seen by this scan as deleted. Returns true when finished.
	 *
	 * @param array $scan     Scan row (counters are updated).
	 * @param array $state    Scan state.
	 * @param float $deadline Deadline.
	 * @return bool
	 */
	private static function detect_deleted( array &$scan, array &$state, $deadline ) {
		global $wpdb;
		$table = esc_sql( Schema::table( 'files' ) );

		while ( microtime( true ) < $deadline ) {
			$rows = $wpdb->get_results( $wpdb->prepare( "SELECT id, path_hash, path, size, sha256, mtime FROM {$table} WHERE seen_scan <> %d ORDER BY id LIMIT 200", $scan['id'] ), ARRAY_A );
			if ( empty( $rows ) ) {
				return true;
			}
			$ids = array();
			foreach ( $rows as $row ) {
				Scans::add_change( $scan['id'], $row['path'], 'deleted', 0, (int) $row['size'], '', $row['sha256'], (int) $row['mtime'] );
				Findings::resolve_path( $row['path_hash'] );
				++$scan['files_deleted'];
				$ids[] = (int) $row['id'];
			}
			$placeholders = implode( ',', array_fill( 0, count( $ids ), '%d' ) );
			$wpdb->query( $wpdb->prepare( "DELETE FROM {$table} WHERE id IN ({$placeholders})", $ids ) ); // phpcs:ignore WordPress.DB.PreparedSQLPlaceholders.UnfinishedPrepare -- placeholders built above.
		}
		return false;
	}

	/**
	 * Integrity stage: compares core files with the official checksums.
	 *
	 * Outcomes per file (see CoreIntegrity):
	 * - official, also after undoing line ending or byte order mark changes: no finding, not pattern-scanned;
	 * - listed but different: "core.modified" (high), pattern-scanned;
	 * - listed but unreadable: "core.unverified" (low), because nothing is known about its content;
	 * - not listed but identical to an official file (a stray copy): no finding;
	 * - not listed: "core.unknown_file" in wp-admin/wp-includes, high for PHP, medium for server
	 *   configuration, low for other files (they cannot run code), and "core.unknown_root_php" in the root.
	 *
	 * Without checksums for the installed version nothing is reported and the scan notes say why.
	 *
	 * @param array $scan     Scan row.
	 * @param float $deadline Deadline.
	 * @return array
	 */
	private static function stage_integrity( array $scan, $deadline ) {
		global $wpdb;
		$state = $scan['state'];
		$sets  = CoreChecksums::sets();

		if ( empty( $sets ) ) {
			$scan['notes'] = self::append_note( $scan['notes'], __( 'Core file integrity was not checked: WordPress.org checksums for this version could not be loaded.', 'towerhound' ) );
			$scan['stage'] = 'signatures';
			$scan['state'] = self::signature_state( $state );
			return $scan;
		}

		$integrity = new CoreIntegrity( $sets );
		$table     = esc_sql( Schema::table( 'files' ) );
		$cursor    = isset( $state['int_cursor'] ) ? (int) $state['int_cursor'] : 0;
		$uploads   = Paths::uploads_prefix();

		while ( microtime( true ) < $deadline ) {
			$rows = $wpdb->get_results(
				$wpdb->prepare(
					"SELECT id, path, sha256, needs_scan FROM {$table} WHERE id > %d AND (path LIKE %s OR path LIKE %s OR path NOT LIKE %s) ORDER BY id LIMIT 300",
					$cursor,
					'wp-admin/%',
					'wp-includes/%',
					'%/%'
				),
				ARRAY_A
			);
			if ( empty( $rows ) ) {
				self::check_missing_core( $scan, $integrity );
				$scan['notes'] = self::append_note( $scan['notes'], self::bulk_modification_note( $state ) );
				Findings::resolve_unconfirmed( Findings::CATEGORY_INTEGRITY, $scan['id'] );
				$scan['stage'] = 'signatures';
				$scan['state'] = self::signature_state( $state );
				return $scan;
			}

			foreach ( $rows as $row ) {
				$cursor  = (int) $row['id'];
				$path    = $row['path'];
				$type    = FileTypes::classify( $path, $uploads );
				$is_php  = FileTypes::PHP === $type;
				$in_core = 0 === strpos( $path, 'wp-admin/' ) || 0 === strpos( $path, 'wp-includes/' );

				// Root files other than PHP are not part of the check (robots.txt, sitemaps, verification files).
				if ( ! $in_core && ! $is_php && ! $integrity->is_listed( $path ) ) {
					continue;
				}

				$verdict = $integrity->verify( $path, Paths::abs( $path ) );

				if ( CoreIntegrity::OK === $verdict ) {
					// An official, unmodified core file is never pattern-scanned. If it changed since the last scan
					// (for example a modified file was restored), findings from its earlier content are closed.
					if ( (int) $row['needs_scan'] ) {
						$wpdb->update( $table, array( 'needs_scan' => 0 ), array( 'id' => $cursor ) );
						Findings::resolve_stale_for_path( $path, $scan['id'] );
					}
				} elseif ( CoreIntegrity::MODIFIED === $verdict ) {
					self::record( $scan, $path, Findings::CATEGORY_INTEGRITY, 'core.modified', 'high', $row['sha256'] );
					$wpdb->update( $table, array( 'needs_scan' => 1 ), array( 'id' => $cursor ) );
				} elseif ( CoreIntegrity::UNREADABLE === $verdict ) {
					self::record( $scan, $path, Findings::CATEGORY_INTEGRITY, 'core.unverified', 'low', $row['sha256'] );
				} elseif ( CoreIntegrity::UNKNOWN === $verdict && $in_core ) {
					self::record( $scan, $path, Findings::CATEGORY_INTEGRITY, 'core.unknown_file', self::unknown_file_severity( $type ), $row['sha256'] );
				} elseif ( CoreIntegrity::UNKNOWN === $verdict && $is_php && 'wp-config.php' !== $path ) {
					self::record( $scan, $path, Findings::CATEGORY_INTEGRITY, 'core.unknown_root_php', 'medium', $row['sha256'] );
				}

				if ( $is_php && $integrity->is_listed( $path ) ) {
					$state['int_php_listed']   = ( isset( $state['int_php_listed'] ) ? (int) $state['int_php_listed'] : 0 ) + 1;
					$state['int_php_modified'] = ( isset( $state['int_php_modified'] ) ? (int) $state['int_php_modified'] : 0 ) + ( CoreIntegrity::MODIFIED === $verdict ? 1 : 0 );
				}
			}
			$state['int_cursor'] = $cursor;
		}

		$scan['state'] = $state;
		return $scan;
	}

	/**
	 * Severity of an unknown file in wp-admin or wp-includes: PHP can run code, server configuration can
	 * change how code runs, anything else is only stored there.
	 *
	 * @param string|null $type FileTypes constant.
	 * @return string
	 */
	private static function unknown_file_severity( $type ) {
		if ( FileTypes::PHP === $type ) {
			return 'high';
		}
		return FileTypes::SERVER === $type ? 'medium' : 'low';
	}

	/**
	 * Scan note when most core PHP files differ from the checksums.
	 *
	 * The findings keep their severity: a mass rewrite of PHP files is also what file-infecting malware does.
	 * The note tells the reader what else causes this pattern, so the findings are checked rather than
	 * dismissed or trusted blindly.
	 *
	 * @param array $state Scan state.
	 * @return string Empty when the pattern is not present.
	 */
	private static function bulk_modification_note( array $state ) {
		$listed   = isset( $state['int_php_listed'] ) ? (int) $state['int_php_listed'] : 0;
		$modified = isset( $state['int_php_modified'] ) ? (int) $state['int_php_modified'] : 0;
		if ( $modified < 50 || $modified * 2 < $listed ) {
			return '';
		}
		return sprintf(
			/* translators: 1: number of modified core PHP files, 2: number of core PHP files checked. */
			__( '%1$d of %2$d WordPress core PHP files differ from the official checksums. Changes this widespread come from malware that rewrites every PHP file, or from a tool that rewrote the files (deployment, backup restore, encoding conversion). Compare one of the files with the copy in the official WordPress package before ignoring these findings.', 'towerhound' ),
			$modified,
			$listed
		);
	}

	/**
	 * Reports core files that every checksum set lists but that are missing on disk.
	 *
	 * @param array         $scan      Scan row.
	 * @param CoreIntegrity $integrity Checksums.
	 */
	private static function check_missing_core( array &$scan, CoreIntegrity $integrity ) {
		foreach ( $integrity->required_paths() as $path ) {
			// Bundled themes and plugins under wp-content may be removed or updated legitimately.
			if ( 0 === strpos( $path, 'wp-content/' ) ) {
				continue;
			}
			if ( ! file_exists( Paths::abs( $path ) ) ) {
				self::record( $scan, $path, Findings::CATEGORY_INTEGRITY, 'core.missing', 'medium', '' );
			}
		}
	}

	/**
	 * Initial state of the signatures stage.
	 *
	 * @param array $state Current state.
	 * @return array
	 */
	private static function signature_state( array $state ) {
		global $wpdb;
		$table               = esc_sql( Schema::table( 'files' ) );
		$state['phase']      = 'signatures';
		$state['sig_cursor'] = 0;
		$state['sig_total']  = (int) $wpdb->get_var( "SELECT COUNT(*) FROM {$table} WHERE needs_scan = 1" );
		return $state;
	}

	/**
	 * Signatures stage: matches new or changed files.
	 *
	 * @param array $scan     Scan row.
	 * @param float $deadline Deadline.
	 * @return array
	 */
	private static function stage_signatures( array $scan, $deadline ) {
		global $wpdb;
		$state   = $scan['state'];
		$table   = esc_sql( Schema::table( 'files' ) );
		$cursor  = isset( $state['sig_cursor'] ) ? (int) $state['sig_cursor'] : 0;
		$engine  = self::engine();
		$rules   = $engine->version();
		$uploads = Paths::uploads_prefix();
		$max     = (int) Settings::get( 'scan_max_file_mb' ) * 1048576;

		while ( microtime( true ) < $deadline ) {
			$rows = $wpdb->get_results( $wpdb->prepare( "SELECT id, path, size, sha256 FROM {$table} WHERE needs_scan = 1 AND id > %d ORDER BY id LIMIT 100", $cursor ), ARRAY_A );
			if ( empty( $rows ) ) {
				$scan['stage'] = 'done';
				break;
			}
			foreach ( $rows as $row ) {
				if ( microtime( true ) >= $deadline ) {
					break 2;
				}
				$cursor = (int) $row['id'];
				self::scan_file( $scan, $row, $engine, $uploads, $max );
				$wpdb->update(
					$table,
					array(
						'needs_scan'    => 0,
						'scanned_rules' => $rules,
					),
					array( 'id' => $cursor )
				);
				++$scan['files_scanned'];
			}
			$state['sig_cursor'] = $cursor;
		}

		$state['sig_cursor'] = $cursor;
		$scan['state']       = $state;
		return $scan;
	}

	/**
	 * Scans one file and records its findings.
	 *
	 * @param array           $scan    Scan row (counters are updated).
	 * @param array           $row     Index row.
	 * @param SignatureEngine $engine  Engine.
	 * @param string          $uploads Uploads prefix.
	 * @param int             $max     Maximum bytes to read for pattern matching.
	 */
	private static function scan_file( array &$scan, array $row, SignatureEngine $engine, $uploads, $max ) {
		$path = $row['path'];
		$abs  = Paths::abs( $path );
		$type = FileTypes::classify( $path, $uploads );
		$sha  = $row['sha256'];

		if ( null !== $type && is_readable( $abs ) ) {
			if ( FileTypes::UPLOADED === $type ) {
				$content = self::peek( $abs, (int) $row['size'] );
				if ( false !== stripos( $content, '<?php' ) ) {
					self::record( $scan, $path, Findings::CATEGORY_FILE, 'location.php_in_media', 'high', $sha );
					if ( (int) $row['size'] <= $max ) {
						$content = (string) file_get_contents( $abs ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents -- local file.
					}
					self::record_matches( $scan, $path, $engine->scan( $content, FileTypes::UPLOADED ), $sha );
				}
			} elseif ( (int) $row['size'] > $max ) {
				self::record( $scan, $path, Findings::CATEGORY_FILE, 'scan.too_large', 'info', $sha );
			} else {
				$content = (string) file_get_contents( $abs ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents -- local file.
				if ( FileTypes::PHP === $type && FileTypes::in_uploads( $path, $uploads ) && ! FileTypes::is_empty_php( $content ) ) {
					self::record( $scan, $path, Findings::CATEGORY_FILE, 'location.php_in_uploads', 'high', $sha );
				}
				self::record_matches( $scan, $path, $engine->scan( $content, $type ), $sha );
			}
		}

		Findings::resolve_stale_for_path( $path, $scan['id'] );
	}

	/**
	 * Records signature matches.
	 *
	 * @param array  $scan    Scan row.
	 * @param string $path    Stored path.
	 * @param array  $matches Engine matches.
	 * @param string $sha     File hash.
	 */
	private static function record_matches( array &$scan, $path, array $matches, $sha ) {
		foreach ( $matches as $m ) {
			self::record( $scan, $path, Findings::CATEGORY_FILE, $m['id'], $m['severity'], $sha, $m['line'], $m['excerpt'] );
		}
	}

	/**
	 * Records a finding and counts it when it is new.
	 *
	 * @param array  $scan     Scan row.
	 * @param string $path     Stored path.
	 * @param string $category Category.
	 * @param string $rule_id  Rule ID.
	 * @param string $severity Severity.
	 * @param string $sha      File hash.
	 * @param int    $line     Line.
	 * @param string $excerpt  Excerpt.
	 */
	private static function record( array &$scan, $path, $category, $rule_id, $severity, $sha, $line = 0, $excerpt = '' ) {
		if ( Findings::record( $scan['id'], $path, $category, $rule_id, $severity, $line, $excerpt, $sha ) ) {
			++$scan['findings_new'];
		}
	}

	/**
	 * Finishes the scan.
	 *
	 * @param array $scan Scan row.
	 * @return array
	 */
	private static function finish( array $scan ) {
		$scan['status']      = 'completed';
		$scan['stage']       = 'done';
		$scan['finished_at'] = time();
		$scan['state']       = array();
		wp_clear_scheduled_hook( self::CRON_HOOK );
		return $scan;
	}

	/**
	 * Reads the start and the end of a file.
	 *
	 * @param string $abs  Absolute path.
	 * @param int    $size File size.
	 * @return string
	 */
	private static function peek( $abs, $size ) {
		if ( $size <= 2 * self::MEDIA_PEEK ) {
			return (string) @file_get_contents( $abs ); // phpcs:ignore WordPress.PHP.NoSilencedErrors,WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents -- local file, may vanish.
		}
		$head = (string) @file_get_contents( $abs, false, null, 0, self::MEDIA_PEEK ); // phpcs:ignore WordPress.PHP.NoSilencedErrors,WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents -- local file.
		$tail = (string) @file_get_contents( $abs, false, null, $size - self::MEDIA_PEEK, self::MEDIA_PEEK ); // phpcs:ignore WordPress.PHP.NoSilencedErrors,WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents -- local file.
		return $head . "\n" . $tail;
	}

	/**
	 * SHA-256 of a file, empty for files above the hash limit or unreadable files.
	 *
	 * @param string $abs  Absolute path.
	 * @param int    $size File size.
	 * @return string
	 */
	private static function sha256( $abs, $size ) {
		if ( $size > self::HASH_MAX_BYTES ) {
			return '';
		}
		$sha = @hash_file( 'sha256', $abs ); // phpcs:ignore WordPress.PHP.NoSilencedErrors -- unreadable file.
		return is_string( $sha ) ? $sha : '';
	}

	/**
	 * Whether a stored path is excluded by the settings.
	 *
	 * @param string   $rel      Stored path.
	 * @param string[] $excluded Excluded prefixes.
	 * @return bool
	 */
	private static function is_excluded( $rel, array $excluded ) {
		foreach ( $excluded as $prefix ) {
			if ( $rel === $prefix || 0 === strpos( $rel, rtrim( $prefix, '/' ) . '/' ) ) {
				return true;
			}
		}
		return false;
	}

	/**
	 * Appends a line to the scan notes.
	 *
	 * @param string $notes Notes.
	 * @param string $line  Line.
	 * @return string
	 */
	private static function append_note( $notes, $line ) {
		if ( '' === (string) $line ) {
			return (string) $notes;
		}
		return '' === (string) $notes ? $line : $notes . "\n" . $line;
	}

	/**
	 * Schedules the next cron slice unless one is already scheduled.
	 *
	 * @param int $delay Seconds.
	 */
	private static function schedule_tick( $delay ) {
		if ( ! wp_next_scheduled( self::CRON_HOOK ) ) {
			wp_schedule_single_event( time() + $delay, self::CRON_HOOK );
		}
	}

	/**
	 * Takes the slice lock. Expired locks (crashed slices) are replaced.
	 *
	 * @param int $ttl Seconds until the lock expires.
	 * @return bool
	 */
	private static function lock( $ttl ) {
		$expires = time() + $ttl;
		if ( add_option( self::LOCK_OPTION, $expires, '', 'no' ) ) {
			return true;
		}
		wp_cache_delete( self::LOCK_OPTION, 'options' );
		$current = (int) get_option( self::LOCK_OPTION, 0 );
		if ( $current > time() ) {
			return false;
		}
		delete_option( self::LOCK_OPTION );
		return add_option( self::LOCK_OPTION, $expires, '', 'no' );
	}

	/**
	 * Releases the slice lock.
	 */
	private static function unlock() {
		delete_option( self::LOCK_OPTION );
	}
}
