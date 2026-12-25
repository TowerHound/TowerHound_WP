<?php
/**
 * Running scan.
 *
 * @package TowerHound
 */

namespace TowerHound\Admin\Screens;

use TowerHound\Admin\AdminPage;
use TowerHound\Admin\Format;
use TowerHound\Admin\Ui;
use TowerHound\Scanner\Findings;
use TowerHound\Scanner\Progress;
use TowerHound\Scanner\ScanRunner;
use TowerHound\Scanner\Scans;

defined( 'ABSPATH' ) || exit;

/**
 * Shows the stages of the running scan. The same data is sent to admin.js, which keeps the page up to date.
 */
final class ScanScreen {

	const STAGES = array( 'inventory', 'integrity', 'packages', 'known', 'signatures', 'compare' );

	/**
	 * Seconds without progress after which the page stops promising that the scan goes on by itself.
	 */
	const BACKGROUND_SILENCE = 60;

	/**
	 * Prints the running scan.
	 *
	 * @param array $scan Running scan.
	 */
	public static function render( array $scan ) {
		$p = self::payload( $scan );

		echo '<div class="th-grid" data-th-scan-view><div class="th-col-8"><section class="th-card th-scan"><div class="th-scan-head"><div><h1 class="th-h1-page">' . esc_html__( 'Scanning your site', 'towerhound' ) . '</h1><p class="th-muted" data-th-scan="hint">' . esc_html( $p['hint'] ) . '</p></div>';
		Ui::form( 'scan_cancel', 'towerhound_scan_cancel' );
		echo '<button type="submit" class="th-btn">';
		Ui::icon( 'stop', 16 );
		echo esc_html__( 'Stop scan', 'towerhound' ) . '</button></form></div>';

		echo '<div class="th-progress" role="progressbar" aria-label="' . esc_attr__( 'Scan progress', 'towerhound' ) . '" aria-valuemin="0" aria-valuemax="100" aria-valuenow="' . (int) $p['percent'] . '" data-th-scan="bar"><span style="width:' . (int) $p['percent'] . '%"></span></div>';

		echo '<ol class="th-steps">';
		foreach ( $p['steps'] as $step ) {
			echo '<li data-state="' . esc_attr( $step['state'] ) . '"' . ( 'current' === $step['state'] ? ' aria-current="step"' : '' ) . '><span class="th-step-dot" aria-hidden="true">';
			Ui::icon( 'check', 16, '2.4' );
			echo '</span><span class="th-step-text"><b>' . esc_html( $step['title'] ) . '</b><span data-th-step class="' . ( $step['mono'] ? 'is-path' : '' ) . '">' . esc_html( $step['text'] ) . '</span></span></li>';
		}
		echo '</ol></section></div>';

		echo '<div class="th-col-4"><section class="th-card th-stack th-stack-16"><h2 class="th-h3">' . esc_html__( 'Found so far', 'towerhound' ) . '</h2><p class="th-big"><b data-th-scan="found">' . esc_html( $p['found'] ) . '</b> <span data-th-scan="found_text">' . esc_html( $p['found_text'] ) . '</span></p><p class="th-muted" data-th-scan="earlier">' . esc_html( $p['earlier'] ) . '</p>';
		if ( Findings::count( 'open' ) > 0 ) {
			echo '<div><a class="th-btn" href="' . esc_url( AdminPage::url( 'findings', array( 'view' => 'list' ) ) ) . '">' . esc_html__( 'See open findings', 'towerhound' ) . '</a></div>';
		}
		echo '</section></div></div>';
	}

	/**
	 * Progress as plain text.
	 *
	 * @param array $scan Scan.
	 * @return array
	 */
	public static function payload( array $scan ) {
		$found   = Progress::counter( $scan, 'findings_new' );
		$earlier = max( 0, Findings::count( 'open' ) - $found );
		return array(
			'status'     => $scan['status'],
			'percent'    => Progress::percent( $scan ),
			'background' => self::in_background( $scan ),
			'hint'       => self::hint( $scan ),
			'steps'      => self::steps( $scan ),
			'found'      => Format::number( $found ),
			'found_text' => _n( 'new finding', 'new findings', $found, 'towerhound' ),
			'earlier'    => 0 === $earlier
				? __( 'No finding from earlier scans is open.', 'towerhound' )
				/* translators: %s: number of findings. */
				: sprintf( _n( '%s finding from earlier scans is still open.', '%s findings from earlier scans are still open.', $earlier, 'towerhound' ), Format::number( $earlier ) ),
		);
	}

	/**
	 * Tells whether the page may be closed. "The scan keeps running" is only said when the site has proven that it
	 * can continue the scan by itself.
	 *
	 * @param array $scan Scan.
	 * @return string
	 */
	private static function hint( array $scan ) {
		if ( 'cli' === $scan['trigger_type'] ) {
			return __( 'This scan was started with WP-CLI. It runs there, so you can leave this page.', 'towerhound' );
		}
		if ( self::in_background( $scan ) ) {
			return __( 'You can leave this page. The scan keeps running and the results will be here when you come back.', 'towerhound' );
		}
		if ( ! $scan['background'] && time() - $scan['started_at'] < 10 ) {
			return __( 'Starting the scan.', 'towerhound' );
		}
		return __( 'Keep this page open to finish faster. Your site cannot send requests to itself, so without this page the scan only moves on when WP-Cron runs.', 'towerhound' );
	}

	/**
	 * Whether the site is running the scan by itself: it has reached itself before and made progress just now.
	 *
	 * @param array $scan Scan.
	 * @return bool
	 */
	private static function in_background( array $scan ) {
		return 'cli' === $scan['trigger_type'] || ( $scan['background'] && time() - $scan['updated_at'] < self::BACKGROUND_SILENCE );
	}

	/**
	 * The steps.
	 *
	 * @param array $scan Scan.
	 * @return array[] {title, state: done|current|waiting, text, mono}
	 */
	private static function steps( array $scan ) {
		$signatures = ScanRunner::engine()->count_code();
		$known      = ScanRunner::engine()->count_files();
		$previous   = Scans::latest( 'completed' );
		$titles     = array(
			'inventory'  => __( 'Index files', 'towerhound' ),
			'integrity'  => __( 'Compare core files with WordPress.org', 'towerhound' ),
			'packages'   => __( 'Compare plugins and themes with WordPress.org', 'towerhound' ),
			/* translators: %s: number of files. */
			'known'      => sprintf( _n( 'Look for %s known malicious file', 'Look for %s known malicious files', $known, 'towerhound' ), Format::number( $known ) ),
			/* translators: %s: number of signatures. */
			'signatures' => sprintf( _n( 'Check code against %s signature', 'Check code against %s signatures', $signatures, 'towerhound' ), Format::number( $signatures ) ),
			'compare'    => $scan['is_baseline'] || ! $previous
				? __( 'Save the file list for the next scan', 'towerhound' )
				/* translators: %s: names a scan, e.g. "yesterday’s scan". */
				: sprintf( __( 'Compare with %s', 'towerhound' ), Format::scan_name( $previous['finished_at'] ) ),
		);

		$now   = 'done' === $scan['stage'] ? count( self::STAGES ) : (int) array_search( $scan['stage'], self::STAGES, true );
		$steps = array();
		foreach ( self::STAGES as $i => $stage ) {
			if ( 'known' === $stage && 0 === $known ) {
				continue;
			}
			$state   = $i < $now ? 'done' : ( $i === $now ? 'current' : 'waiting' );
			$text    = 'waiting' === $state ? __( 'Waiting', 'towerhound' ) : self::step_text( $scan, $stage, 'done' === $state );
			$path    = 'current' === $state && in_array( $stage, array( 'packages', 'signatures' ), true ) && ! empty( $scan['progress']['current'] ) ? (string) $scan['progress']['current'] : '';
			$steps[] = array(
				'title' => $titles[ $stage ],
				'state' => $state,
				'text'  => '' !== $path ? $path : $text,
				'mono'  => '' !== $path,
			);
		}
		return $steps;
	}

	/**
	 * Line below the title of a step that is running or done.
	 *
	 * @param array  $scan  Scan.
	 * @param string $stage Stage.
	 * @param bool   $done  Whether the stage is done.
	 * @return string
	 */
	private static function step_text( array $scan, $stage, $done ) {
		switch ( $stage ) {
			case 'inventory':
				$files = Progress::counter( $scan, 'files_indexed' );
				/* translators: %s: number of files. */
				return sprintf( $done ? _n( '%s file found', '%s files found', $files, 'towerhound' ) : _n( '%s file found so far', '%s files found so far', $files, 'towerhound' ), Format::number( $files ) );
			case 'integrity':
				return $done ? self::integrity_text( $scan['state'] ) : __( 'Comparing', 'towerhound' );
			case 'packages':
				$files = isset( $scan['state']['pkg_original'] ) ? (int) $scan['state']['pkg_original'] : 0;
				/* translators: %s: number of files. */
				return $done ? sprintf( _n( '%s new or changed file is identical to the original', '%s new or changed files are identical to the originals', $files, 'towerhound' ), Format::number( $files ) ) : __( 'Comparing', 'towerhound' );
			case 'signatures':
				$files = Progress::counter( $scan, 'files_scanned' );
				/* translators: %s: number of files. */
				return sprintf( $done ? _n( '%s new or changed file checked', '%s new or changed files checked', $files, 'towerhound' ) : _n( '%s file checked so far', '%s files checked so far', $files, 'towerhound' ), Format::number( $files ) );
			default:
				return $done ? __( 'Done', 'towerhound' ) : __( 'Comparing', 'towerhound' );
		}
	}

	/**
	 * Result of the core file check.
	 *
	 * @param array $state Scan state.
	 * @return string
	 */
	private static function integrity_text( array $state ) {
		if ( empty( $state['core_checked'] ) ) {
			return __( 'Skipped, the checksums could not be downloaded', 'towerhound' );
		}
		$parts = array();
		$count = function ( $key ) use ( $state ) {
			return isset( $state[ $key ] ) ? (int) $state[ $key ] : 0;
		};
		if ( $count( 'int_modified' ) > 0 ) {
			/* translators: %s: number of files. */
			$parts[] = sprintf( _n( '%s file is modified', '%s files are modified', $count( 'int_modified' ), 'towerhound' ), Format::number( $count( 'int_modified' ) ) );
		}
		if ( $count( 'int_missing' ) > 0 ) {
			/* translators: %s: number of files. */
			$parts[] = sprintf( _n( '%s file is missing', '%s files are missing', $count( 'int_missing' ), 'towerhound' ), Format::number( $count( 'int_missing' ) ) );
		}
		if ( $count( 'int_unknown' ) > 0 ) {
			/* translators: %s: number of files. */
			$parts[] = sprintf( _n( '%s file is unknown', '%s files are unknown', $count( 'int_unknown' ), 'towerhound' ), Format::number( $count( 'int_unknown' ) ) );
		}
		if ( $count( 'int_unreadable' ) > 0 ) {
			/* translators: %s: number of files. */
			$parts[] = sprintf( _n( '%s file could not be read', '%s files could not be read', $count( 'int_unreadable' ), 'towerhound' ), Format::number( $count( 'int_unreadable' ) ) );
		}
		return empty( $parts ) ? __( 'All core files match', 'towerhound' ) : implode( ', ', $parts );
	}
}
