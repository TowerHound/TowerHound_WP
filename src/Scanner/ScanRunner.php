<?php
/**
 * Time-sliced, resumable scan job.
 *
 * @package TowerHound
 */

namespace TowerHound\Scanner;

use TowerHound\Connect\Connection;
use TowerHound\Connect\Sync;
use TowerHound\Early\Setup;
use TowerHound\Firewall\CountryList;
use TowerHound\Firewall\IpList;
use TowerHound\Firewall\Traffic;
use TowerHound\Rules\Package;
use TowerHound\Rules\RuleStore;
use TowerHound\Support\Network;
use TowerHound\Support\Options;
use TowerHound\Support\Paths;
use TowerHound\Support\Schedule;
use TowerHound\Support\Schema;
use TowerHound\Support\Settings;
use TowerHound\Vulnerabilities\KnownList;

defined( 'ABSPATH' ) || exit;

// phpcs:disable WordPress.DB.DirectDatabaseQuery -- own tables, no WordPress API exists for them.
// phpcs:disable WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- table names come from Schema::table().

/**
 * Runs a scan in short slices so it fits shared hosting limits.
 *
 * Stages:
 * 1. inventory  - walk the WordPress tree, update the file index, record added and modified files;
 * 2. integrity  - compare core files with the official WordPress.org checksums;
 * 3. packages   - compare plugin and theme files with the release in the WordPress.org directory;
 * 4. known      - look up the checksums of the other files in the list of known malicious files;
 * 5. signatures - match new or changed files against the signature set;
 * 6. compare    - record files that disappeared since the previous scan;
 * 7. done.
 *
 * A file that WordPress.org has with the same content is not looked at after stage 2 or 3.
 *
 * Every slice stops at a time budget and stores its cursor in the scan row. A slice that ends before the scan
 * does starts the next one with a non-blocking request to the site itself (see dispatch()), so a scan goes on
 * when nobody has the admin screen open. Where the site cannot reach itself, the open admin screen (AJAX) and
 * WP-Cron drive the scan instead. A lock option guarantees that only one slice runs at a time.
 */
final class ScanRunner {

	const LOCK_OPTION    = 'towerhound_scan_lock';
	const CRON_HOOK      = 'towerhound_scan_tick';
	const LOOPBACK       = 'towerhound_scan_next'; // admin-ajax.php action of the request that runs the next slice.
	const HASH_MAX_BYTES = 67108864; // 64 MB; bigger files are tracked by size and mtime only.
	const MEDIA_PEEK     = 8192;     // Bytes read from the start and end of an uploaded non-PHP file.
	const STALE_AFTER    = 1800;     // A running scan without progress for 30 minutes is marked failed.
	const PACKAGE_BATCH  = 2000;     // Files of one plugin or theme read from the index at once.
	const KNOWN_BATCH    = 2000;     // Checksums read from the index at once.
	const UNREADABLE     = 'scan.unreadable';
	const TOO_LARGE      = 'scan.too_large';
	const MAX_FAILURES   = 2;        // After this many failed downloads in a row the scan stops asking WordPress.org.

	/**
	 * What is known about WordPress.org before the first request: releases that it did not deliver, and failures in a row.
	 */
	const NOT_ASKED = array(
		'none'     => array(),
		'failures' => 0,
	);

	/**
	 * Signature engine (lazy).
	 *
	 * @var SignatureEngine|null
	 */
	private static $engine = null;

	/**
	 * Time of the last progress update of this slice.
	 *
	 * @var float
	 */
	private static $beat = 0.0;

	/**
	 * File or directory shown as being processed.
	 *
	 * @var string
	 */
	private static $current = '';

	/**
	 * Whether the scan was stopped while this slice was running.
	 *
	 * @var bool
	 */
	private static $stopped = false;

	/**
	 * Returns the engine with the signatures from TowerHound, or with the built-in ones when there are none.
	 *
	 * @return SignatureEngine
	 */
	public static function engine() {
		if ( null === self::$engine ) {
			$package      = RuleStore::current();
			self::$engine = $package ? new SignatureEngine( Package::rules( $package ) ) : SignatureEngine::from_file( TOWERHOUND_DIR . 'data/signatures.json' );
		}
		return self::$engine;
	}

	/**
	 * Takes a new signature package into use: compares the files that are known from the last scan with it. No file is read
	 * for that, except to make sure about a hit. Patterns are for the next scan, and so is what does not fit into the time.
	 *
	 * @param float $seconds Seconds this may take.
	 */
	public static function use_new_rules( $seconds ) {
		self::$engine = null;
		$last         = Scans::latest( 'completed' );
		if ( ! $last || Scans::running() || 0 === self::engine()->count_files() || ! self::lock( (int) ceil( $seconds ) + 60 ) ) {
			return;
		}
		$deadline = microtime( true ) + $seconds;
		$uploads  = Paths::uploads_prefix();
		$cursor   = 0;
		$is_new   = false;
		$asked    = self::NOT_ASKED;
		$core     = null;
		do {
			$rows    = self::unverified( $cursor );
			$is_last = count( $rows ) < self::KNOWN_BATCH;
			foreach ( $rows as $row ) {
				$cursor = (int) $row['id'];
				$rule   = self::engine()->known_file( $row['sha256'] );
				if ( '' === $rule ) {
					continue;
				}
				if ( microtime( true ) >= $deadline ) {
					break 2;
				}
				if ( null === $core ) {
					$core = new CoreIntegrity( CoreChecksums::sets() );
				}
				if ( self::sha256( Paths::abs( $row['path'] ), (int) $row['size'] ) === $row['sha256'] && CoreIntegrity::OK !== self::check_core_file( $core, $row['path'], $uploads )['verdict'] && ! self::set_original( $row, $uploads, 5, $asked ) ) {
					$is_new = self::record_match( $last['id'], $row['path'], self::known_match( $rule ), $row['sha256'] ) || $is_new;
				}
			}
		} while ( ! $is_last && microtime( true ) < $deadline );
		self::unlock();
		if ( $is_new ) {
			Sync::soon();
		}
	}

	/**
	 * Starts a scan unless one is already running. Returns the running scan.
	 *
	 * @param string $trigger manual, scheduled, cli, connected or panel.
	 * @return array|null Null when the site is not connected, see Connection::can_scan().
	 */
	public static function start( $trigger ) {
		global $wpdb;

		self::expire_stale();
		$running = Scans::running();
		if ( $running ) {
			return $running;
		}
		if ( ! Connection::can_scan() ) {
			return null;
		}

		$files = esc_sql( Schema::table( 'files' ) );
		// Until one scan has completed there is no reference to compare with, so no changes are reported.
		$previous    = Scans::latest( 'completed' );
		$is_baseline = null === $previous;

		// A new signature set means every file matched with an older set has to be matched again. Files marked as
		// original are looked after by the integrity and packages stages. The built-in signatures are no replacement for a
		// package that got lost: files that were matched with it stay as they are until it is back.
		$is_lost = RuleStore::is_lost();
		self::retry_unreadable();
		if ( ! $is_lost ) {
			$rules = self::engine()->code_version();
			$wpdb->query( $wpdb->prepare( "UPDATE {$files} SET needs_scan = 1 WHERE scanned_rules <> '' AND scanned_rules <> %s AND scanned_rules NOT LIKE %s", $rules, Packages::TAG_PREFIX . '%' ) );
		}

		$scan    = Scans::create( $trigger, $is_baseline );
		$adopted = $previous ? Scans::adopt_changes( $scan['id'], $previous['id'] ) : 0;
		Scans::save(
			$scan['id'],
			array(
				'notes' => $is_lost ? __( 'The signatures downloaded from TowerHound are missing or damaged, so this scan used the ones that come with the plugin. TowerHound downloads them again.', 'towerhound' ) : '',
				'state' => array(
					'queue'    => Paths::scan_roots(),
					'dir'      => null,
					'offset'   => 0,
					'phase'    => 'walk',
					'adopted'  => $adopted > 0,
					'expected' => $previous ? $previous['files_indexed'] : 0,
					'token'    => wp_generate_password( 32, false ),
				),
			)
		);
		self::schedule_tick( 15 );
		$scan = Scans::get( $scan['id'] );
		if ( 'cli' !== $trigger ) {
			self::dispatch( $scan );
		}
		return $scan;
	}

	/**
	 * Has the files that could not be read checked again: neither their size nor their time tells that this changed.
	 */
	private static function retry_unreadable() {
		global $wpdb;
		$files    = esc_sql( Schema::table( 'files' ) );
		$findings = esc_sql( Schema::table( 'findings' ) );
		$wpdb->query( $wpdb->prepare( "UPDATE {$files} SET needs_scan = 1 WHERE path_hash IN ( SELECT path_hash FROM {$findings} WHERE rule_id = %s AND status <> 'resolved' )", self::UNREADABLE ) );
	}

	/**
	 * Marks a running scan without progress as failed, so that it is not shown as running forever.
	 */
	public static function expire_stale() {
		$running = Scans::running();
		if ( $running && ( time() - $running['updated_at'] ) >= self::STALE_AFTER ) {
			Scans::save_running(
				$running['id'],
				array(
					'status'      => 'failed',
					'finished_at' => time(),
					'notes'       => __( 'The scan stopped making progress and was abandoned.', 'towerhound' ),
				)
			);
		}
	}

	/**
	 * Starts the next slice with a request to the site itself, without waiting for the answer.
	 *
	 * The request carries no login. It is authorized by a random token that exists only while this scan runs,
	 * and all it can do is continue the scan that an administrator, WP-Cron or WP-CLI started.
	 *
	 * @param array $scan Running scan.
	 */
	private static function dispatch( array $scan ) {
		if ( empty( $scan['state']['token'] ) ) {
			return;
		}
		wp_remote_post(
			Network::handler_url( 'admin-ajax.php' ),
			array(
				'timeout'   => 0.01,
				'blocking'  => false,
				'sslverify' => apply_filters( 'https_local_ssl_verify', false ), // phpcs:ignore WordPress.NamingConventions.PrefixAllGlobals.NonPrefixedHooknameFound -- WordPress core filter for requests to the own site.
				'body'      => array(
					'action' => self::LOOPBACK,
					'token'  => $scan['state']['token'],
				),
			)
		);
	}

	/**
	 * Handles the request sent by dispatch(): runs one slice.
	 */
	public static function loopback() {
		$token = isset( $_POST['token'] ) && is_string( $_POST['token'] ) ? sanitize_text_field( wp_unslash( $_POST['token'] ) ) : ''; // phpcs:ignore WordPress.Security.NonceVerification.Missing -- authorized by the token of the running scan, there is no user session.
		$scan  = Scans::running();
		if ( ! $scan || empty( $scan['state']['token'] ) || ! hash_equals( $scan['state']['token'], $token ) ) {
			wp_die( '', '', array( 'response' => 403 ) );
		}
		Traffic::skip();
		ignore_user_abort( true );
		if ( ! $scan['background'] ) {
			Scans::save_running( $scan['id'], array( 'background' => 1 ) );
		}
		self::tick( self::budget( 20 ) );
		wp_die( '', '', array( 'response' => 200 ) );
	}

	/**
	 * Stops the running scan. A slice that is working right now notices it within a second and ends after the
	 * file it is reading. Findings and changes of earlier scans stay as they are.
	 *
	 * @return bool
	 */
	public static function cancel() {
		$running = Scans::running();
		if ( ! $running ) {
			return false;
		}
		Scans::save_running(
			$running['id'],
			array(
				'status'      => 'cancelled',
				'finished_at' => time(),
			)
		);
		Schedule::clear( self::CRON_HOOK );
		return true;
	}

	/**
	 * WP-Cron callback: runs one slice and schedules the next one while the scan is running.
	 */
	public static function cron_tick() {
		// Scheduled first: if this slice dies or finds the lock taken, the next event still picks the scan up.
		if ( Scans::running() ) {
			self::schedule_tick( 60 );
		}
		self::tick( self::budget( 20 ) );
	}

	/**
	 * Runs one slice of the running scan.
	 *
	 * @param float $budget Seconds the slice may run.
	 * @return array|null The scan after the slice, or null when no scan is running. The key "busy" is set when
	 *                    another slice was running and nothing was done.
	 */
	public static function tick( $budget ) {
		$scan = Scans::running();
		if ( ! $scan ) {
			return null;
		}
		if ( ! self::lock( (int) ceil( $budget ) + 60 ) ) {
			$scan['busy'] = true;
			return $scan;
		}
		self::$beat    = 0.0;
		self::$current = isset( $scan['progress']['current'] ) ? (string) $scan['progress']['current'] : '';
		self::$stopped = false;

		// Large PHP files are tokenized for the code-scope signatures; allow what WordPress allows its admin.
		wp_raise_memory_limit( 'towerhound_scan' );

		$deadline = microtime( true ) + $budget;
		try {
			$scan = self::run_stages( $scan, $deadline );
		} catch ( \Throwable $e ) {
			Scans::save_running(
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
			self::schedule_tick( 60 );
			if ( ! ( defined( 'WP_CLI' ) && WP_CLI ) ) {
				self::dispatch( $scan );
			}
		}
		return $scan;
	}

	/**
	 * Whether the slice has to end now: the time budget is used up or the scan was stopped. Also publishes the
	 * progress about once per second.
	 *
	 * @param array  $scan     Scan row.
	 * @param float  $deadline microtime() deadline.
	 * @param string $current  Stored path that is processed next.
	 * @return bool
	 */
	private static function out_of_time( array $scan, $deadline, $current = '' ) {
		$now = microtime( true );
		if ( '' !== $current ) {
			self::$current = $current;
		}
		if ( $now - self::$beat >= 1 ) {
			self::$beat    = $now;
			self::$stopped = ! Scans::beat(
				$scan['id'],
				array(
					'files_indexed' => $scan['files_indexed'],
					'files_scanned' => $scan['files_scanned'],
					'findings_new'  => $scan['findings_new'],
					'current'       => self::$current,
				)
			);
		}
		return self::$stopped || $now >= $deadline;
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
		while ( ! self::out_of_time( $scan, $deadline ) && 'running' === $scan['status'] ) {
			switch ( $scan['stage'] ) {
				case 'inventory':
					$scan = self::stage_inventory( $scan, $deadline );
					break;
				case 'integrity':
					$scan = self::stage_integrity( $scan, $deadline );
					break;
				case 'packages':
					$scan = self::stage_packages( $scan, $deadline );
					break;
				case 'known':
					$scan = self::stage_known( $scan, $deadline );
					break;
				case 'signatures':
					$scan = self::stage_signatures( $scan, $deadline );
					break;
				case 'compare':
					$scan = self::stage_compare( $scan, $deadline );
					break;
				default:
					$scan = self::finish( $scan );
			}
			Scans::save_running(
				$scan['id'],
				array_intersect_key(
					$scan,
					array_flip( array( 'stage', 'status', 'finished_at', 'files_indexed', 'files_scanned', 'files_added', 'files_modified', 'files_deleted', 'findings_new', 'notes', 'state' ) )
				)
			);
		}
		// The row is the truth: the scan may have been stopped from another request in the meantime.
		$fresh = Scans::get( $scan['id'] );
		return $fresh ? $fresh : $scan;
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

		while ( ! self::out_of_time( $scan, $deadline, (string) $state['dir'] ) ) {
			if ( null === $state['dir'] ) {
				if ( empty( $state['queue'] ) ) {
					$scan['stage']  = 'integrity';
					$state['phase'] = 'checksums';
					break;
				}
				$state['dir']         = array_shift( $state['queue'] );
				$state['offset']      = 0;
				$state['queued_upto'] = 0;
			}
			if ( ! self::walk_dir( $scan, $state, $deadline ) ) {
				break;
			}
			$state['dir'] = null;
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
		$package = Packages::type_of( $dir_rel, Packages::site_roots(), Paths::uploads_prefix() );
		if ( null !== $package ) {
			$state['packages'][ $dir_rel ] = $package;
		}

		$entries  = array_values( array_diff( $entries, array( '.', '..' ) ) );
		$excluded = (array) Settings::get( 'scan_exclude' );
		$own      = array_merge( RuleStore::paths(), KnownList::paths(), IpList::paths(), CountryList::paths(), Setup::paths() );
		$files    = array();

		// When a directory is resumed, subdirectories before "queued_upto" are already in the queue.
		$queued_upto = isset( $state['queued_upto'] ) ? (int) $state['queued_upto'] : 0;
		$count       = count( $entries );
		for ( $i = $state['offset']; $i < $count; $i++ ) {
			$name = $entries[ $i ];
			$rel  = '' === $dir_rel ? $name : $dir_rel . '/' . $name;
			$abs  = $dir_abs . '/' . $name;

			// Symlinks are not followed: they can point outside the WordPress tree or create loops.
			if ( is_link( $abs ) || in_array( $rel, $own, true ) || self::is_excluded( $rel, $excluded ) ) {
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
			if ( self::out_of_time( $scan, $deadline, $rel ) ) {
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
					self::change( $scan, $rel, 'added', $size, 0, $sha, '', $mtime );
				}
				continue;
			}

			$row = $known[ $hash ];
			if ( (int) $row['size'] === $size && (int) $row['mtime'] === $mtime ) {
				$seen[] = (int) $row['id'];
				$sha    = '' === $row['sha256'] ? self::sha256( $abs, $size ) : '';
				if ( '' !== $sha ) { // It could not be read before.
					$wpdb->update(
						$table,
						array(
							'sha256'     => $sha,
							'needs_scan' => null === $type ? 0 : 1,
						),
						array( 'id' => (int) $row['id'] )
					);
				}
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
				$update['needs_scan']    = null === $type ? 0 : 1;
				$update['scanned_rules'] = ''; // Whatever was found out about the file was about its old content.
				self::change( $scan, $rel, 'modified', $size, (int) $row['size'], $sha, $row['sha256'], $mtime );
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
	 * Records a file change and counts it.
	 *
	 * @param array  $scan    Scan row (counters are updated).
	 * @param string $path    Stored path.
	 * @param string $type    added, modified or deleted.
	 * @param int    $size    Current size.
	 * @param int    $old     Previous size.
	 * @param string $sha     Current hash.
	 * @param string $old_sha Previous hash.
	 * @param int    $mtime   Modification time.
	 */
	private static function change( array &$scan, $path, $type, $size, $old, $sha, $old_sha, $mtime ) {
		if ( ! empty( $scan['state']['adopted'] ) ) {
			Scans::merge_change( $scan['id'], $path, $type, $size, $old, $sha, $old_sha, $mtime );
		} else {
			Scans::add_change( $scan['id'], $path, $type, $size, $old, $sha, $old_sha, $mtime );
		}
		++$scan[ 'files_' . $type ];
	}

	/**
	 * Compare stage: records index rows that this scan did not see as deleted.
	 *
	 * @param array $scan     Scan row.
	 * @param float $deadline Deadline.
	 * @return array
	 */
	private static function stage_compare( array $scan, $deadline ) {
		global $wpdb;
		$table = esc_sql( Schema::table( 'files' ) );

		while ( ! self::out_of_time( $scan, $deadline ) ) {
			$rows = $wpdb->get_results( $wpdb->prepare( "SELECT id, path_hash, path, size, sha256, mtime FROM {$table} WHERE seen_scan <> %d ORDER BY id LIMIT 200", $scan['id'] ), ARRAY_A );
			if ( empty( $rows ) ) {
				$scan['stage'] = 'done';
				break;
			}
			$ids = array();
			foreach ( $rows as $row ) {
				if ( ! $scan['is_baseline'] ) {
					self::change( $scan, $row['path'], 'deleted', 0, (int) $row['size'], '', $row['sha256'], (int) $row['mtime'] );
				}
				Findings::resolve_deleted_path( $row['path_hash'] );
				$ids[] = (int) $row['id'];
			}
			$placeholders = implode( ',', array_fill( 0, count( $ids ), '%d' ) );
			$wpdb->query( $wpdb->prepare( "DELETE FROM {$table} WHERE id IN ({$placeholders})", $ids ) ); // phpcs:ignore WordPress.DB.PreparedSQLPlaceholders.UnfinishedPrepare -- placeholders built above.
		}
		return $scan;
	}

	/**
	 * Integrity stage: compares core files with the official checksums.
	 *
	 * Outcomes per file (see CoreIntegrity):
	 * - official, also after undoing line ending or byte order mark changes: no finding, not looked at in later stages;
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
			$scan['stage'] = 'packages';
			$scan['state'] = $state;
			return $scan;
		}

		$integrity = new CoreIntegrity( $sets );
		$table     = esc_sql( Schema::table( 'files' ) );
		$cursor    = isset( $state['int_cursor'] ) ? (int) $state['int_cursor'] : 0;
		$uploads   = Paths::uploads_prefix();

		while ( ! self::out_of_time( $scan, $deadline ) ) {
			$rows = $wpdb->get_results(
				$wpdb->prepare(
					"SELECT id, path, size, sha256, needs_scan, scanned_rules FROM {$table} WHERE id > %d AND seen_scan = %d AND (path LIKE %s OR path LIKE %s OR path NOT LIKE %s) ORDER BY id LIMIT 300",
					$cursor,
					$scan['id'],
					'wp-admin/%',
					'wp-includes/%',
					'%/%'
				),
				ARRAY_A
			);
			if ( empty( $rows ) ) {
				self::check_missing_core( $scan, $integrity, $state );
				$scan['notes'] = self::append_note( $scan['notes'], self::bulk_modification_note( $state ) );
				Findings::resolve_unconfirmed( Findings::CATEGORY_INTEGRITY, $scan['id'] );
				$state['core_checked'] = true;
				$scan['stage']         = 'packages';
				$scan['state']         = $state;
				return $scan;
			}

			$official = array();
			foreach ( $rows as $row ) {
				$cursor  = (int) $row['id'];
				$path    = $row['path'];
				$check   = self::check_core_file( $integrity, $path, $uploads );
				$is_php  = FileTypes::PHP === FileTypes::classify( $path, $uploads );
				$verdict = $check['verdict'];

				if ( CoreIntegrity::OK === $verdict ) {
					// Later stages leave out an official, unmodified core file. If it was not one in the last scan
					// (for example a modified file was restored), findings from its earlier content are closed.
					if ( (int) $row['needs_scan'] || Packages::CORE_TAG !== $row['scanned_rules'] ) {
						$official[] = $cursor;
						if ( (int) $row['needs_scan'] || '' !== $row['scanned_rules'] ) {
							Findings::resolve_paths( array( Paths::hash( $path ) ), Findings::CATEGORY_FILE );
						}
					}
				} elseif ( '' !== $check['rule'] ) {
					// The index does not notice a change that keeps the size and the time of a file.
					if ( CoreIntegrity::MODIFIED === $verdict && ! (int) $row['needs_scan'] ) {
						$row['sha256'] = self::sha256( Paths::abs( $path ), (int) $row['size'] );
						$wpdb->update( $table, array( 'sha256' => $row['sha256'] ), array( 'id' => $cursor ) );
					}
					self::record( $scan, $path, Findings::CATEGORY_INTEGRITY, $check['rule'], $check['severity'], $row['sha256'] );
					$state[ 'int_' . $verdict ] = ( isset( $state[ 'int_' . $verdict ] ) ? (int) $state[ 'int_' . $verdict ] : 0 ) + 1;
					if ( CoreIntegrity::MODIFIED === $verdict ) {
						$wpdb->update( $table, array( 'needs_scan' => 1 ), array( 'id' => $cursor ) );
					}
				}
				if ( CoreIntegrity::OK !== $verdict && Packages::CORE_TAG === $row['scanned_rules'] ) {
					$wpdb->update(
						$table,
						array(
							'needs_scan'    => 1,
							'scanned_rules' => '',
						),
						array( 'id' => $cursor )
					);
				}

				if ( $is_php && $integrity->is_listed( $path ) ) {
					$state['int_php_listed']   = ( isset( $state['int_php_listed'] ) ? (int) $state['int_php_listed'] : 0 ) + 1;
					$state['int_php_modified'] = ( isset( $state['int_php_modified'] ) ? (int) $state['int_php_modified'] : 0 ) + ( CoreIntegrity::MODIFIED === $verdict ? 1 : 0 );
				}
			}
			if ( $official ) {
				$placeholders = implode( ',', array_fill( 0, count( $official ), '%d' ) );
				$wpdb->query( $wpdb->prepare( "UPDATE {$table} SET needs_scan = 0, scanned_rules = %s WHERE id IN ({$placeholders})", array_merge( array( Packages::CORE_TAG ), $official ) ) ); // phpcs:ignore WordPress.DB.PreparedSQLPlaceholders.UnfinishedPrepare,WordPress.DB.PreparedSQLPlaceholders.ReplacementsWrongNumber -- placeholders built above.
			}
			$state['int_cursor'] = $cursor;
		}

		$scan['state'] = $state;
		return $scan;
	}

	/**
	 * Checks one file against the official checksums.
	 *
	 * @param CoreIntegrity $integrity Checksums.
	 * @param string        $path      Stored path.
	 * @param string        $uploads   Uploads prefix.
	 * @return array {verdict, rule, severity}. The verdict is empty for files that are not part of the check, the
	 *               rule is empty when there is nothing to report.
	 */
	private static function check_core_file( CoreIntegrity $integrity, $path, $uploads ) {
		$type    = FileTypes::classify( $path, $uploads );
		$is_php  = FileTypes::PHP === $type;
		$in_core = 0 === strpos( $path, 'wp-admin/' ) || 0 === strpos( $path, 'wp-includes/' );
		$result  = array(
			'verdict'  => '',
			'rule'     => '',
			'severity' => '',
		);

		// Only core directories and the root are checked. Root files other than PHP are not part of the check
		// (robots.txt, sitemaps, verification files).
		if ( ! $in_core && ( false !== strpos( $path, '/' ) || ( ! $is_php && ! $integrity->is_listed( $path ) ) ) ) {
			return $result;
		}

		$result['verdict'] = $integrity->verify( $path, Paths::abs( $path ) );
		if ( CoreIntegrity::MODIFIED === $result['verdict'] ) {
			$result['rule']     = 'core.modified';
			$result['severity'] = 'high';
		} elseif ( CoreIntegrity::UNREADABLE === $result['verdict'] ) {
			$result['rule']     = 'core.unverified';
			$result['severity'] = 'low';
		} elseif ( CoreIntegrity::UNKNOWN === $result['verdict'] && $in_core ) {
			$result['rule']     = 'core.unknown_file';
			$result['severity'] = self::unknown_file_severity( $type );
		} elseif ( CoreIntegrity::UNKNOWN === $result['verdict'] && $is_php && 'wp-config.php' !== $path ) {
			$result['rule']     = 'core.unknown_root_php';
			$result['severity'] = 'medium';
		}
		return $result;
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
	 * @param array         $state     Scan state (the number of missing files is stored).
	 */
	private static function check_missing_core( array &$scan, CoreIntegrity $integrity, array &$state ) {
		$state['int_missing'] = 0;
		foreach ( $integrity->required_paths() as $path ) {
			// Bundled themes and plugins under wp-content may be removed or updated legitimately.
			if ( 0 === strpos( $path, 'wp-content/' ) ) {
				continue;
			}
			if ( ! file_exists( Paths::abs( $path ) ) ) {
				self::record( $scan, $path, Findings::CATEGORY_INTEGRITY, 'core.missing', 'medium', '' );
				++$state['int_missing'];
			}
		}
	}

	/**
	 * Packages stage: finds plugin and theme files that are identical to the release in the WordPress.org
	 * directory. Later stages leave them out, and findings from earlier scans are closed.
	 *
	 * Everything that cannot be confirmed goes on to the next stages like any other file: paid and custom
	 * plugins and themes, versions that the directory does not have, changed files, files that are not part of
	 * the release, and all files when WordPress.org cannot be reached.
	 *
	 * @param array $scan     Scan row.
	 * @param float $deadline Deadline.
	 * @return array
	 */
	private static function stage_packages( array $scan, $deadline ) {
		if ( ! isset( $scan['state']['pkg_queue'] ) ) {
			$scan['state'] = self::package_state( $scan['state'] );
		}
		while ( ! self::out_of_time( $scan, $deadline ) ) {
			$state = $scan['state'];
			$pos   = $state['pkg_pos'];
			if ( ! isset( $state['pkg_queue'][ $pos ] ) ) {
				if ( $state['pkg_failed'] ) {
					$scan['notes'] = self::append_note( $scan['notes'], __( 'Some plugins or themes could not be compared with their originals because the download from WordPress.org failed. Their files were scanned like all other files.', 'towerhound' ) );
				}
				$state['known_cursor'] = 0;
				$scan['stage']         = 'known';
				$scan['state']         = $state;
				break;
			}
			if ( ! self::compare_package( $scan, $state['pkg_queue'][ $pos ], $deadline ) ) {
				break;
			}
			$scan['state']['pkg_pos']    = $pos + 1;
			$scan['state']['pkg_cursor'] = 0;
		}
		return $scan;
	}

	/**
	 * Initial state of the packages stage. Also queues the files that have to be compared again although they did
	 * not change:
	 * - files marked as original for a release that is not the installed one any more. After an update such a file
	 *   may be a leftover that the new release does not contain;
	 * - files with findings, so that a finding is closed as soon as the file can be confirmed.
	 *
	 * @param array $state Scan state.
	 * @return array
	 */
	private static function package_state( array $state ) {
		global $wpdb;
		$table = esc_sql( Schema::table( 'files' ) );
		$queue = array();
		$dirs  = array();
		$tags  = array( Packages::CORE_TAG );

		foreach ( isset( $state['packages'] ) ? $state['packages'] : array() as $dir => $type ) {
			$versions = Packages::versions( $type, Paths::abs( $dir ) );
			if ( empty( $versions ) ) {
				continue;
			}
			$dirs[ $dir ] = true;
			$queue[]      = array(
				'type'     => $type,
				'slug'     => basename( $dir ),
				'dir'      => $dir,
				'versions' => $versions,
			);
			foreach ( $versions as $version ) {
				$tags[] = Packages::tag( $type, $dir, $version );
			}
		}
		// Plugins first, because their checksums are small downloads. Copies of the same plugin follow each other.
		usort(
			$queue,
			function ( $a, $b ) {
				return strcmp( $a['type'] . '/' . $a['slug'], $b['type'] . '/' . $b['slug'] );
			}
		);

		$placeholders = implode( ',', array_fill( 0, count( $tags ), '%s' ) );
		$wpdb->query( $wpdb->prepare( "UPDATE {$table} SET needs_scan = 1 WHERE scanned_rules LIKE %s AND scanned_rules NOT IN ({$placeholders})", array_merge( array( Packages::TAG_PREFIX . '%' ), $tags ) ) ); // phpcs:ignore WordPress.DB.PreparedSQLPlaceholders.UnfinishedPrepare,WordPress.DB.PreparedSQLPlaceholders.ReplacementsWrongNumber -- placeholders built above.

		$roots   = Packages::site_roots();
		$uploads = Paths::uploads_prefix();
		$flagged = array();
		foreach ( Findings::paths( Findings::CATEGORY_FILE ) as $path ) {
			if ( array_intersect_key( Packages::containing( $path, $roots, $uploads ), $dirs ) ) {
				$flagged[] = Paths::hash( $path );
			}
		}
		foreach ( array_chunk( $flagged, 200 ) as $chunk ) {
			$placeholders = implode( ',', array_fill( 0, count( $chunk ), '%s' ) );
			$wpdb->query( $wpdb->prepare( "UPDATE {$table} SET needs_scan = 1 WHERE path_hash IN ({$placeholders})", $chunk ) ); // phpcs:ignore WordPress.DB.PreparedSQLPlaceholders.UnfinishedPrepare -- placeholders built above.
		}

		unset( $state['packages'] );
		$state['pkg_queue']    = $queue;
		$state['pkg_pos']      = 0;
		$state['pkg_cursor']   = 0;
		$state['pkg_original'] = 0;
		$state['pkg_failures'] = 0;
		$state['pkg_failed']   = false;
		return $state;
	}

	/**
	 * Compares the queued files of one plugin or theme with its release.
	 *
	 * @param array $scan     Scan row (the state is updated).
	 * @param array $package  Entry of the package queue.
	 * @param float $deadline Deadline.
	 * @return bool True when the plugin or theme is finished, false when the time is up.
	 */
	private static function compare_package( array &$scan, array $package, $deadline ) {
		global $wpdb;
		$table  = esc_sql( Schema::table( 'files' ) );
		$prefix = $package['dir'] . '/';
		$first  = true;

		do {
			$rows = $wpdb->get_results( $wpdb->prepare( "SELECT id, path_hash, path FROM {$table} WHERE needs_scan = 1 AND seen_scan = %d AND id > %d AND path LIKE %s ORDER BY id LIMIT %d", $scan['id'], $scan['state']['pkg_cursor'], $wpdb->esc_like( $prefix ) . '%', self::PACKAGE_BATCH ), ARRAY_A );
			if ( empty( $rows ) ) {
				break; // Nothing new since the last scan: no request is sent.
			}
			$more    = self::PACKAGE_BATCH === count( $rows );
			$release = self::package_release( $scan, $package, $deadline );
			if ( null === $release ) {
				break;
			}

			$tag      = Packages::tag( $package['type'], $package['dir'], $release['version'] );
			$original = array();
			$finished = true;
			foreach ( $rows as $row ) {
				// At least one file per slice, so that a slow download cannot use up the time of every slice.
				if ( ! $first && self::out_of_time( $scan, $deadline, $row['path'] ) ) {
					$finished = false;
					break;
				}
				$first                       = false;
				$scan['state']['pkg_cursor'] = (int) $row['id'];
				// The database may compare paths without regard to case.
				if ( 0 === strpos( $row['path'], $prefix ) && Packages::is_original( $release['checksums'], substr( $row['path'], strlen( $prefix ) ), Paths::abs( $row['path'] ) ) ) {
					$original[ (int) $row['id'] ] = $row['path_hash'];
				}
			}

			foreach ( array_chunk( $original, 200, true ) as $chunk ) {
				$placeholders = implode( ',', array_fill( 0, count( $chunk ), '%d' ) );
				Findings::resolve_paths( array_values( $chunk ), Findings::CATEGORY_FILE );
				$wpdb->query( $wpdb->prepare( "UPDATE {$table} SET needs_scan = 0, scanned_rules = %s WHERE id IN ({$placeholders})", array_merge( array( $tag ), array_keys( $chunk ) ) ) ); // phpcs:ignore WordPress.DB.PreparedSQLPlaceholders.UnfinishedPrepare,WordPress.DB.PreparedSQLPlaceholders.ReplacementsWrongNumber -- placeholders built above.
			}
			$scan['state']['pkg_original'] += count( $original );
			if ( ! $finished ) {
				return false;
			}
		} while ( $more );

		// Keep the checksums only when the next entry is another copy of the same plugin or theme.
		$next = $scan['state']['pkg_pos'] + 1;
		$next = isset( $scan['state']['pkg_queue'][ $next ] ) ? $scan['state']['pkg_queue'][ $next ] : null;
		if ( isset( $release ) && ( ! $next || $next['slug'] !== $package['slug'] || $next['type'] !== $package['type'] ) ) {
			PackageChecksums::forget( $package['type'], $package['slug'], $release['version'] );
		}
		return true;
	}

	/**
	 * Checksums of the release that a plugin or theme directory was installed from.
	 *
	 * @param array $scan     Scan row (the state is updated).
	 * @param array $package  Entry of the package queue.
	 * @param float $deadline Deadline.
	 * @return array|null {version, checksums}, or null when there is nothing to compare with.
	 */
	private static function package_release( array &$scan, array $package, $deadline ) {
		foreach ( $package['versions'] as $version ) {
			$checksums = PackageChecksums::cached( $package['type'], $package['slug'], $version );
			if ( null === $checksums && $scan['state']['pkg_failures'] < self::MAX_FAILURES ) {
				$checksums = self::download_checksums( $scan, $package, $version, $deadline );
			}
			if ( is_array( $checksums ) ) {
				return array(
					'version'   => $version,
					'checksums' => $checksums,
				);
			}
		}
		return null;
	}

	/**
	 * Downloads the checksums of one release and keeps count of failures.
	 *
	 * The attempt is written down first. When the server ends the request during the download, the next slice sees
	 * the note and moves on instead of running into the same limit again.
	 *
	 * @param array  $scan     Scan row (the state is updated).
	 * @param array  $package  Entry of the package queue.
	 * @param string $version  Version.
	 * @param float  $deadline Deadline.
	 * @return array[]|string See PackageChecksums::fetch().
	 */
	private static function download_checksums( array &$scan, array $package, $version, $deadline ) {
		$attempt = $package['type'] . '|' . $package['dir'] . '|' . $version;
		if ( isset( $scan['state']['pkg_attempt'] ) && $scan['state']['pkg_attempt'] === $attempt ) {
			$result = PackageChecksums::FAILED;
		} else {
			$scan['state']['pkg_attempt'] = $attempt;
			Scans::save_running( $scan['id'], array( 'state' => $scan['state'] ) );
			// budget() leaves 10 seconds below max_execution_time; a download may use up to 8 of them.
			$timeout = (int) min( 15, max( 0, $deadline - microtime( true ) ) + 8 );
			$result  = PackageChecksums::fetch( $package['type'], $package['slug'], $version, $timeout );
		}
		unset( $scan['state']['pkg_attempt'] );

		if ( ! is_array( $result ) ) {
			$scan['state']['pkg_none'][ md5( $attempt ) ] = 1;
		}
		if ( PackageChecksums::FAILED === $result ) {
			++$scan['state']['pkg_failures'];
			$scan['state']['pkg_failed'] = true;
		} else {
			$scan['state']['pkg_failures'] = 0;
		}
		return $result;
	}

	/**
	 * Whether a single file is identical to the same file of the installed plugin or theme release.
	 *
	 * @param string $path    Stored path.
	 * @param string $uploads Uploads prefix.
	 * @param int    $timeout Seconds to wait for WordPress.org.
	 * @param array  $asked   Which releases WordPress.org did not deliver, see NOT_ASKED. They are not asked for again.
	 * @return string Tag of the release, see Packages::tag(). Empty when the file is not identical or nothing is known.
	 */
	private static function original_package_file( $path, $uploads, $timeout = 10, array &$asked = self::NOT_ASKED ) {
		$is_all = null === FileTypes::classify( $path, $uploads );
		foreach ( Packages::containing( $path, Packages::site_roots(), $uploads ) as $dir => $type ) {
			foreach ( Packages::versions( $type, Paths::abs( $dir ) ) as $version ) {
				$checksums = PackageChecksums::cached( $type, basename( $dir ), $version, $is_all );
				$release   = md5( $type . '|' . $dir . '|' . $version );
				if ( null === $checksums && ! isset( $asked['none'][ $release ] ) && $asked['failures'] < self::MAX_FAILURES ) {
					$checksums         = PackageChecksums::fetch( $type, basename( $dir ), $version, $timeout, $is_all );
					$asked['failures'] = PackageChecksums::FAILED === $checksums ? $asked['failures'] + 1 : 0;
					if ( ! is_array( $checksums ) ) {
						$asked['none'][ $release ] = 1;
					}
				}
				if ( is_array( $checksums ) ) {
					if ( Packages::is_original( $checksums, substr( $path, strlen( $dir ) + 1 ), Paths::abs( $path ) ) ) {
						return Packages::tag( $type, $dir, $version );
					}
					break;
				}
			}
		}
		return '';
	}

	/**
	 * Marks a file that cannot hold code as original if it is. The packages stage leaves these files out, because nothing
	 * looks into them; only the list of known malicious files makes it matter where they come from.
	 *
	 * @param array  $row     Index row.
	 * @param string $uploads Uploads prefix.
	 * @param int    $timeout Seconds to wait for WordPress.org.
	 * @param array  $asked   See original_package_file().
	 * @return bool
	 */
	private static function set_original( array $row, $uploads, $timeout, array &$asked ) {
		global $wpdb;
		$tag = null === FileTypes::classify( $row['path'], $uploads ) ? self::original_package_file( $row['path'], $uploads, $timeout, $asked ) : '';
		if ( '' === $tag ) {
			return false;
		}
		$wpdb->update(
			Schema::table( 'files' ),
			array(
				'needs_scan'    => 0,
				'scanned_rules' => $tag,
			),
			array( 'id' => (int) $row['id'] )
		);
		return true;
	}

	/**
	 * Known stage: looks up the checksums from the file index in the list of known malicious files. It covers all files,
	 * not only the changed ones, because the list may be new. Nothing is read from the disk, except to make sure about a
	 * hit.
	 *
	 * @param array $scan     Scan row.
	 * @param float $deadline Deadline.
	 * @return array
	 */
	private static function stage_known( array $scan, $deadline ) {
		$engine  = self::engine();
		$uploads = Paths::uploads_prefix();
		if ( ! isset( $scan['state']['known_asked'] ) ) {
			$scan['state']['known_asked'] = array(
				'none'     => isset( $scan['state']['pkg_none'] ) ? $scan['state']['pkg_none'] : array(),
				'failures' => $scan['state']['pkg_failures'],
			);
		}
		do {
			$rows = $engine->count_files() ? self::unverified( $scan['state']['known_cursor'], $scan['id'] ) : array();
			foreach ( $rows as $row ) {
				$scan['state']['known_cursor'] = (int) $row['id'];

				$rule = $engine->known_file( $row['sha256'] );
				if ( '' === $rule ) {
					continue;
				}
				// budget() leaves 10 seconds below max_execution_time.
				if ( ! self::set_original( $row, $uploads, 8, $scan['state']['known_asked'] ) && self::record_match( $scan['id'], $row['path'], self::known_match( $rule ), $row['sha256'] ) ) {
					++$scan['findings_new'];
				}
				if ( self::out_of_time( $scan, $deadline, $row['path'] ) ) {
					return $scan;
				}
			}
			if ( count( $rows ) < self::KNOWN_BATCH ) {
				$findings = array();
				foreach ( Findings::unconfirmed_known( $scan['id'] ) as $finding ) {
					// When the content of a file changed that can hold code, check_content() decides.
					if ( null === $finding['file_sha256'] || $finding['file_sha256'] === $finding['sha256'] || null === FileTypes::classify( $finding['path'], $uploads ) ) {
						$findings[] = $finding;
					}
				}
				self::close_unconfirmed( $findings );
				$scan['stage'] = 'signatures';
				$scan['state'] = self::signature_state( $scan['state'], $scan['id'] );
				break;
			}
		} while ( ! self::out_of_time( $scan, $deadline ) );
		return $scan;
	}

	/**
	 * Files with a checksum that are not known to be original.
	 *
	 * @param int $cursor  Only rows after this ID.
	 * @param int $scan_id Only files that this scan has seen, 0 for all.
	 * @return array[] KNOWN_BATCH rows {id, path, size, sha256}, fewer at the end.
	 */
	private static function unverified( $cursor, $scan_id = 0 ) {
		global $wpdb;
		$table = esc_sql( Schema::table( 'files' ) );
		return (array) $wpdb->get_results(
			$wpdb->prepare(
				"SELECT id, path, size, sha256 FROM {$table} WHERE id > %d AND seen_scan >= %d AND sha256 <> '' AND (needs_scan = 1 OR scanned_rules NOT LIKE %s) ORDER BY id LIMIT %d",
				$cursor,
				$scan_id,
				Packages::TAG_PREFIX . '%',
				self::KNOWN_BATCH
			),
			ARRAY_A
		);
	}

	/**
	 * Initial state of the signatures stage.
	 *
	 * @param array $state   Current state.
	 * @param int   $scan_id Scan ID.
	 * @return array
	 */
	private static function signature_state( array $state, $scan_id ) {
		global $wpdb;
		$table               = esc_sql( Schema::table( 'files' ) );
		$state['phase']      = 'signatures';
		$state['sig_cursor'] = 0;
		$state['sig_total']  = (int) $wpdb->get_var( $wpdb->prepare( "SELECT COUNT(*) FROM {$table} WHERE needs_scan = 1 AND seen_scan = %d", $scan_id ) );
		return $state;
	}

	/**
	 * Signatures stage: matches new or changed files.
	 *
	 * A file on which a signature takes longer than the server allows ends the slice without a trace. So each slice notes that
	 * it has started, and the next one sees that it did not come back. The first file that is still waiting is the one that
	 * was being checked, because each file is ticked off when it is done. It gets a second chance with a full slice of its
	 * own; after that it is reported as not checked, and the scan goes on.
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
		$rules   = $engine->code_version();
		$uploads = Paths::uploads_prefix();
		$max     = (int) Settings::get( 'scan_max_file_mb' ) * 1048576;
		$skip    = null;

		while ( ! self::out_of_time( $scan, $deadline ) ) {
			$rows = $wpdb->get_results( $wpdb->prepare( "SELECT id, path, size, sha256 FROM {$table} WHERE needs_scan = 1 AND seen_scan = %d AND id > %d ORDER BY id LIMIT 100", $scan['id'], $cursor ), ARRAY_A );
			if ( empty( $rows ) ) {
				$scan['stage'] = 'compare';
				break;
			}
			if ( null === $skip ) {
				$first = (int) $rows[0]['id'];
				$skip  = 0;
				if ( ! empty( $state['sig_started'] ) ) {
					$skip               = isset( $state['sig_stuck'] ) && $state['sig_stuck'] === $first ? $first : 0;
					$state['sig_stuck'] = $first;
				}
				$state['sig_started'] = true;
				Scans::save_running( $scan['id'], array( 'state' => $state ) );
			}
			foreach ( $rows as $row ) {
				if ( self::out_of_time( $scan, $deadline, $row['path'] ) ) {
					break 2;
				}
				$cursor = (int) $row['id'];

				$scan['findings_new'] += self::check_content( $scan['id'], $row['path'], (int) $row['size'], $row['sha256'], $uploads, $max, $skip === $cursor )[1];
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

		unset( $state['sig_started'] );
		$state['sig_cursor'] = $cursor;
		$scan['state']       = $state;
		return $scan;
	}

	/**
	 * Checks the content of one file, records what is found and closes what is not there any more.
	 *
	 * @param int    $scan_id    Scan ID.
	 * @param string $path       Stored path.
	 * @param int    $size       File size.
	 * @param string $sha        File hash.
	 * @param string $uploads    Uploads prefix.
	 * @param int    $max        Maximum bytes to read for pattern matching.
	 * @param bool   $is_skipped Whether to pass over the content, because checking it does not come to an end.
	 * @return array {IDs of the rules that apply, number of new findings}
	 */
	private static function check_content( $scan_id, $path, $size, $sha, $uploads, $max, $is_skipped = false ) {
		$earlier = Findings::unresolved( $path );
		$matches = self::match_file( $path, $size, $uploads, $is_skipped ? -1 : $max, (bool) array_filter( $earlier, array( __CLASS__, 'is_about_content' ) ) );
		if ( $is_skipped ) {
			$matches   = array_filter(
				$matches,
				function ( $m ) {
					return self::TOO_LARGE !== $m['id'];
				}
			);
			$matches[] = self::unread_match( SignatureEngine::INCOMPLETE, 'medium' );
		}
		$known = self::engine()->known_file( $sha );
		if ( '' !== $known && ! in_array( $known, array_column( $matches, 'id' ), true ) ) {
			$matches[] = self::known_match( $known );
		}

		$new = 0;
		foreach ( $matches as $m ) {
			$new += self::record_match( $scan_id, $path, $m, $sha ) ? 1 : 0;
		}
		$confirmed = array_column( $matches, 'id' );
		$others    = array();
		foreach ( $earlier as $finding ) {
			if ( ! in_array( $finding['rule_id'], $confirmed, true ) ) {
				$others[] = array( 'file_sha256' => $sha ) + $finding;
			}
		}
		self::close_unconfirmed( $others, self::gave_up( $matches ) );
		return array( $confirmed, $new );
	}

	/**
	 * Whether a finding says something about the content of a file, and not that it was not checked.
	 *
	 * @param array $finding Finding.
	 * @return bool
	 */
	private static function is_about_content( array $finding ) {
		return 0 !== strpos( $finding['rule_id'], 'scan.' );
	}

	/**
	 * Rules that could not tell whether they match a file.
	 *
	 * @param array[] $matches Result of match_file().
	 * @return string[]|true True for all of them: the file was not read, or not all of it.
	 */
	private static function gave_up( array $matches ) {
		$rules = array();
		foreach ( array_column( $matches, 'rules' ) as $list ) {
			if ( true === $list ) {
				return true;
			}
			$rules = array_merge( $rules, $list );
		}
		return $rules;
	}

	/**
	 * Closes findings that were not confirmed, except those of which the check says nothing.
	 *
	 * @param array[]       $findings {id, rule_id, sha256, channel, signature, file_sha256}: the last one is the hash of the
	 *                                file now.
	 * @param string[]|true $gave_up  See gave_up().
	 */
	private static function close_unconfirmed( array $findings, $gave_up = array() ) {
		$ids = array();
		foreach ( $findings as $finding ) {
			$is_open = true === $gave_up ? self::is_about_content( $finding ) : in_array( $finding['rule_id'], $gave_up, true );
			if ( ! $is_open && ! self::is_out_of_reach( $finding ) ) {
				$ids[] = (int) $finding['id'];
			}
		}
		Findings::resolve( $ids );
	}

	/**
	 * Whether the signatures in use know too little to close a finding about a file that has not changed. That is the case
	 * when the package got lost, and when the site got a new signature first (channel "live") and now waits for it like the
	 * sites without a paid plan (channel "delayed"), or for the new form of a pattern. A signature that was withdrawn is missing
	 * in its own channel, so what it found is closed.
	 *
	 * @param array $finding See close_unconfirmed().
	 * @return bool
	 */
	private static function is_out_of_reach( array $finding ) {
		if ( null !== $finding['file_sha256'] && $finding['file_sha256'] !== $finding['sha256'] ) {
			return false;
		}
		$package = RuleStore::current();
		return $package
			? 'delayed' === $package['channel'] && 'live' === $finding['channel'] && self::engine()->fingerprint( $finding['rule_id'] ) !== $finding['signature']
			: RuleStore::is_lost();
	}

	/**
	 * Location and signature matches of one file.
	 *
	 * @param string $path          Stored path.
	 * @param int    $size          File size.
	 * @param string $uploads       Uploads prefix.
	 * @param int    $max           Maximum bytes to read for pattern matching.
	 * @param bool   $is_suspicious Whether something was found in the file before. Whoever can change the file could make it
	 *                              grow or lock it to get rid of that, so "not checked" weighs more then.
	 * @return array[] List of {id, severity, line, excerpt}, see SignatureEngine::scan(). "rules" is true when the rules that
	 *                 are not on the list were not asked.
	 */
	private static function match_file( $path, $size, $uploads, $max, $is_suspicious ) {
		$abs  = Paths::abs( $path );
		$type = FileTypes::classify( $path, $uploads );
		if ( null === $type ) {
			return array();
		}
		$unread = array( self::unread_match( self::UNREADABLE, $is_suspicious ? 'medium' : 'low' ) );
		if ( ! is_readable( $abs ) ) {
			return $unread;
		}

		if ( FileTypes::UPLOADED === $type ) {
			$content = self::peek( $abs, $size );
			$has_php = false !== stripos( $content, '<?php' );
			if ( ! $has_php && $is_suspicious && $size > 2 * self::MEDIA_PEEK ) {
				if ( $size > self::HASH_MAX_BYTES ) {
					return array( self::unread_match( self::TOO_LARGE, 'medium' ) );
				}
				$has_php = self::contains_php( $abs );
			}
			if ( ! $has_php ) {
				return array();
			}
			$location = self::location_match( 'location.php_in_media', 'high' );
			if ( $size > $max ) {
				$location['rules'] = true;
			} else {
				$content = @file_get_contents( $abs ); // phpcs:ignore WordPress.PHP.NoSilencedErrors,WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents -- local file, checked below.
			}
			return false === $content ? $unread : array_merge( array( $location ), self::engine()->scan( $content, FileTypes::UPLOADED ) );
		}

		$matches = array();
		if ( FileTypes::PHP === $type && FileTypes::in_uploads( $path, $uploads ) && ! FileTypes::is_empty_php( (string) @file_get_contents( $abs, false, null, 0, FileTypes::EMPTY_MAX_BYTES + 1 ) ) ) { // phpcs:ignore WordPress.PHP.NoSilencedErrors,WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents -- local file, checked below.
			$matches[] = self::location_match( 'location.php_in_uploads', 'high' );
		}
		if ( $size > $max ) {
			$matches[] = self::unread_match( self::TOO_LARGE, $is_suspicious ? 'medium' : 'info' );
			return $matches;
		}
		$content = @file_get_contents( $abs ); // phpcs:ignore WordPress.PHP.NoSilencedErrors,WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents -- local file, checked below.
		return false === $content ? $unread : array_merge( $matches, self::engine()->scan( $content, $type, $path ) );
	}

	/**
	 * Looks for PHP code in all of a file, piece by piece.
	 *
	 * @param string $abs Absolute path.
	 * @return bool
	 */
	private static function contains_php( $abs ) {
		$file  = @fopen( $abs, 'rb' ); // phpcs:ignore WordPress.PHP.NoSilencedErrors,WordPress.WP.AlternativeFunctions.file_system_operations_fopen -- local file, WP_Filesystem cannot read a part.
		$rest  = '';
		$found = false;
		while ( $file && ! $found && ! feof( $file ) ) {
			$rest .= fread( $file, 1048576 ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fread -- see above.
			$found = false !== stripos( $rest, '<?php' );
			$rest  = (string) substr( $rest, -4 ); // The tag may continue in the next piece.
		}
		if ( $file ) {
			fclose( $file ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose -- see above.
		}
		return $found;
	}

	/**
	 * Match that is about where or what a file is, not about a line in it.
	 *
	 * @param string $rule_id  Rule ID.
	 * @param string $severity Severity.
	 * @return array
	 */
	private static function location_match( $rule_id, $severity ) {
		return array(
			'id'       => $rule_id,
			'severity' => $severity,
			'line'     => 0,
			'excerpt'  => '',
		);
	}

	/**
	 * Match of a file that was not checked. What was found in it before stays open.
	 *
	 * @param string $rule_id  Rule ID.
	 * @param string $severity Severity.
	 * @return array
	 */
	private static function unread_match( $rule_id, $severity ) {
		return array( 'rules' => true ) + self::location_match( $rule_id, $severity );
	}

	/**
	 * Match of a file whose checksum is known.
	 *
	 * @param string $rule_id Rule ID.
	 * @return array
	 */
	private static function known_match( $rule_id ) {
		return array( 'known' => true ) + self::location_match( $rule_id, 'critical' );
	}

	/**
	 * Records a match as a finding.
	 *
	 * @param int    $scan_id Scan ID.
	 * @param string $path    Stored path.
	 * @param array  $m       Match.
	 * @param string $sha     File hash.
	 * @return bool Whether the finding is new.
	 */
	private static function record_match( $scan_id, $path, array $m, $sha ) {
		$package = RuleStore::current();
		$print   = $package ? self::engine()->fingerprint( $m['id'] ) : '';
		$channel = '' === $print ? '' : $package['channel'];
		return Findings::record( $scan_id, $path, Findings::CATEGORY_FILE, $m['id'], $m['severity'], $m['line'], $m['excerpt'], $sha, isset( $m['known'] ), $channel, $print );
	}

	/**
	 * Checks the file of one finding again, outside of a scan, and closes the findings that no longer apply.
	 *
	 * The file index is left alone on purpose: the next scan still has to report the file as modified or deleted.
	 *
	 * @param array $finding Finding row.
	 * @return string "resolved" when this finding was closed, "open" when it still applies, "unknown" when it could
	 *                not be decided (unreadable file, no core checksums, a signature that gave up or that the site does not
	 *                have any more).
	 */
	public static function recheck( array $finding ) {
		$path    = $finding['path'];
		$abs     = Paths::abs( $path );
		$scan_id = (int) $finding['last_scan_id'];
		$uploads = Paths::uploads_prefix();
		clearstatcache( true, $abs );

		if ( ! file_exists( $abs ) ) {
			if ( 'core.missing' === $finding['rule_id'] ) {
				return 'open';
			}
			Findings::resolve_deleted_path( $finding['path_hash'] );
			return 'resolved';
		}
		if ( ! is_readable( $abs ) ) {
			return 'unknown';
		}

		wp_raise_memory_limit( 'towerhound_scan' );
		$size      = (int) filesize( $abs );
		$sha       = self::sha256( $abs, $size );
		$confirmed = array();
		$official  = false;
		$sets      = CoreChecksums::sets();

		if ( ! empty( $sets ) ) {
			$check    = self::check_core_file( new CoreIntegrity( $sets ), $path, $uploads );
			$official = CoreIntegrity::OK === $check['verdict'];
			if ( '' !== $check['rule'] ) {
				Findings::record( $scan_id, $path, Findings::CATEGORY_INTEGRITY, $check['rule'], $check['severity'], 0, '', $sha );
				$confirmed[] = $check['rule'];
			}
			Findings::resolve_except( $path, Findings::CATEGORY_INTEGRITY, $confirmed );
		} elseif ( Findings::CATEGORY_INTEGRITY === $finding['category'] ) {
			return 'unknown';
		}

		if ( $official || '' !== self::original_package_file( $path, $uploads ) ) {
			Findings::resolve_paths( array( $finding['path_hash'] ), Findings::CATEGORY_FILE );
		} else {
			$confirmed = array_merge( $confirmed, self::check_content( $scan_id, $path, $size, $sha, $uploads, (int) Settings::get( 'scan_max_file_mb' ) * 1048576 )[0] );
		}

		$fresh = Findings::get( (int) $finding['id'] );
		if ( ! $fresh || 'resolved' === $fresh['status'] ) {
			return 'resolved';
		}
		return in_array( $finding['rule_id'], $confirmed, true ) ? 'open' : 'unknown';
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

		// Changes taken over from an unfinished scan are part of this report, so the totals come from the rows.
		foreach ( Scans::count_changes( $scan['id'] ) as $type => $count ) {
			$scan[ 'files_' . $type ] = $count;
		}
		Schedule::clear( self::CRON_HOOK );
		Sync::soon();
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
		if ( ! Schedule::next( self::CRON_HOOK ) ) {
			Schedule::once( time() + $delay, self::CRON_HOOK );
		}
	}

	/**
	 * Takes the slice lock. Expired locks (crashed slices) are replaced.
	 *
	 * It is an option of the main site also in a network, because only the options of a site have unique names in the database.
	 *
	 * @param int $ttl Seconds until the lock expires.
	 * @return bool
	 */
	private static function lock( $ttl ) {
		return Network::on_main_site(
			function () use ( $ttl ) {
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
		);
	}

	/**
	 * Releases the slice lock.
	 */
	public static function unlock() {
		Network::on_main_site(
			function () {
				delete_option( self::LOCK_OPTION );
			}
		);
	}
}
