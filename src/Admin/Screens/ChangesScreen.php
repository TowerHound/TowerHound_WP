<?php
/**
 * File changes tab.
 *
 * @package TowerHound
 */

namespace TowerHound\Admin\Screens;

use TowerHound\Admin\AdminPage;
use TowerHound\Admin\Format;
use TowerHound\Admin\Labels;
use TowerHound\Admin\Ui;
use TowerHound\Scanner\ChangeGroups;
use TowerHound\Scanner\Origin;
use TowerHound\Scanner\Scans;
use TowerHound\Support\Network;

defined( 'ABSPATH' ) || exit;

/**
 * Added, modified and deleted files of one scan, grouped by folder.
 */
final class ChangesScreen {

	const ROWS    = 4;  // Files shown per folder.
	const MORE    = 50; // Files added by "Show more".
	const FOLDERS = 10; // Folders shown.
	const PAGE    = 5000;

	/**
	 * Prints the tab.
	 */
	public static function render() {
		$scans   = Scans::recent_completed( 30 );
		$wanted  = AdminPage::int_arg( 'scan' );
		$current = null;
		foreach ( $scans as $scan ) {
			if ( null === $current || $wanted === (int) $scan['id'] ) {
				$current = $scan;
			}
		}

		echo '<div class="th-page-head"><div><h1 class="th-h1-page">' . esc_html__( 'File changes', 'towerhound' ) . '</h1><p class="th-muted">' . esc_html__( 'What was added, modified or deleted since the scan before. Code files come first.', 'towerhound' ) . '</p></div>';
		if ( $current ) {
			self::scan_select( $scans, (int) $current['id'] );
		}
		echo '</div>';

		if ( ! $current ) {
			echo '<section class="th-card th-card-list"><div class="th-empty"><h2 class="th-h2">' . esc_html__( 'No scan has been completed yet', 'towerhound' ) . '</h2><p class="th-muted">' . esc_html__( 'The first scan records your files. From the second scan on, this page shows what changed in between.', 'towerhound' ) . '</p>';
			if ( ! Scans::running() ) {
				Ui::scan_button( __( 'Run the first scan', 'towerhound' ) );
			}
			echo '</div></section>';
			return;
		}
		if ( (int) $current['is_baseline'] ) {
			echo '<section class="th-card th-card-list">';
			Ui::nothing( __( 'This was the first scan', 'towerhound' ), __( 'It recorded your files, so there is nothing to compare yet. The next scan shows what changed.', 'towerhound' ) );
			echo '</section>';
			return;
		}
		self::report( (int) $current['id'] );
	}

	/**
	 * Prints the list of scans.
	 *
	 * @param array[] $scans   Completed scans.
	 * @param int     $current ID of the selected scan.
	 */
	private static function scan_select( array $scans, $current ) {
		echo '<form method="get" class="th-scan-select" data-th-autosubmit action="' . esc_url( Network::admin_url( 'admin.php' ) ) . '"><input type="hidden" name="page" value="' . esc_attr( AdminPage::SLUG ) . '"><input type="hidden" name="tab" value="changes"><label for="th-scan">' . esc_html__( 'Scan', 'towerhound' ) . '</label><span class="th-select"><select id="th-scan" name="scan">';
		foreach ( $scans as $scan ) {
			$count = $scan['files_added'] + $scan['files_modified'] + $scan['files_deleted'];
			$label = Format::full( (int) $scan['finished_at'] ) . ', ' . (
				(int) $scan['is_baseline']
					? __( 'first scan', 'towerhound' )
					/* translators: %s: number of files. */
					: sprintf( _n( '%s change', '%s changes', $count, 'towerhound' ), Format::number( $count ) )
			);
			echo '<option value="' . esc_attr( $scan['id'] ) . '"' . selected( (int) $scan['id'], $current, false ) . '>' . esc_html( $label ) . '</option>';
		}
		echo '</select>';
		Ui::icon( 'down', 16 );
		echo '</span><noscript><button type="submit" class="th-btn">' . esc_html__( 'Show', 'towerhound' ) . '</button></noscript></form>';
	}

	/**
	 * Prints filters and folders of a scan.
	 *
	 * @param int $scan_id Scan ID.
	 */
	private static function report( $scan_id ) {
		$type   = AdminPage::arg( 'type' );
		$type   = in_array( $type, array( 'added', 'modified', 'deleted' ), true ) ? $type : '';
		$search = AdminPage::arg( 's' );
		$folder = AdminPage::arg( 'folder' );
		$show   = AdminPage::int_arg( 'show', self::ROWS );
		$max    = AdminPage::int_arg( 'folders', self::FOLDERS );
		$filter = array(
			'scan'    => $scan_id,
			'type'    => $type,
			's'       => $search,
			'folders' => $max > self::FOLDERS ? $max : '',
		);
		$counts = Scans::count_changes( $scan_id );
		$total  = array_sum( $counts );

		echo '<div class="th-toolbar"><nav class="th-chips" aria-label="' . esc_attr__( 'Filter by change', 'towerhound' ) . '">';
		foreach ( array( '' => $total ) + $counts as $key => $count ) {
			Ui::chip( AdminPage::url( 'changes', array_merge( $filter, array( 'type' => $key ) ) ), '' === $key ? __( 'All', 'towerhound' ) : Labels::change( $key ), $count, $key === $type, $key );
		}
		echo '</nav><div class="th-toolbar-end">';
		Ui::search(
			'th-search',
			__( 'Search by file or folder', 'towerhound' ),
			$search,
			array_filter(
				array(
					'tab'  => 'changes',
					'scan' => $scan_id,
					'type' => $type,
				)
			)
		);
		echo '</div></div>';

		$groups = self::groups( $scan_id, $type, $search, '' === $folder && $show <= self::ROWS ? array() : array( $folder => $show ) );
		if ( empty( $groups ) ) {
			echo '<section class="th-card th-card-list">';
			if ( 0 === $total ) {
				Ui::nothing( __( 'No files changed', 'towerhound' ), __( 'Every file was the same as in the scan before.', 'towerhound' ) );
			} else {
				Ui::nothing( __( 'No changed files match', 'towerhound' ), __( 'Try another filter or a shorter search text.', 'towerhound' ) );
			}
			echo '</section>';
			return;
		}

		$ids = array();
		foreach ( array_slice( $groups, 0, $max ) as $group ) {
			$ids = array_merge( $ids, $group['rows'] );
		}
		$rows = Scans::changes_by_id( $ids );
		foreach ( array_slice( $groups, 0, $max ) as $group ) {
			self::folder( $group, $rows, $filter );
		}
		if ( count( $groups ) > $max ) {
			$left = count( $groups ) - $max;
			/* translators: %s: number of folders. */
			echo '<div><a class="th-btn" data-th-nav href="' . esc_url( AdminPage::url( 'changes', array_merge( $filter, array( 'folders' => $max + 25 ) ) ) ) . '">' . esc_html( sprintf( _n( 'Show %s more folder', 'Show %s more folders', $left, 'towerhound' ), Format::number( $left ) ) ) . '</a></div>';
		}
	}

	/**
	 * Groups the changes of a scan by folder.
	 *
	 * @param int    $scan_id Scan ID.
	 * @param string $type    Change type, empty for all.
	 * @param string $search  Part of the path, empty for all.
	 * @param int[]  $limits  Folder => number of files to show, where it differs.
	 * @return array[] See ChangeGroups::all().
	 */
	private static function groups( $scan_id, $type, $search, array $limits = array() ) {
		$groups = new ChangeGroups( self::ROWS, $limits );
		$after  = 0;
		do {
			$page  = Scans::change_paths( $scan_id, $type, $search, $after, self::PAGE );
			$count = count( $page );
			foreach ( $page as $row ) {
				$after = (int) $row['id'];
				$groups->add( $after, $row['path'], $row['change_type'] );
			}
		} while ( self::PAGE === $count );
		return $groups->all();
	}

	/**
	 * Prints the changes of one folder.
	 *
	 * @param array   $group  See ChangeGroups::all().
	 * @param array[] $rows   Change rows by ID.
	 * @param array   $filter Query arguments of the page.
	 */
	private static function folder( array $group, array $rows, array $filter ) {
		$parts = array();
		foreach ( array( 'added', 'modified', 'deleted' ) as $type ) {
			if ( $group[ $type ] > 0 ) {
				/* translators: 1: number of files, 2: added, modified or deleted. */
				$parts[] = sprintf( _x( '%1$s %2$s', 'number of changes', 'towerhound' ), Format::number( $group[ $type ] ), self::change_word( $type ) );
			}
		}

		echo '<section class="th-card th-card-list"><div class="th-folder-head"><h2>';
		Ui::icon( 'folder', 20 );
		echo '<span>' . esc_html( '' === $group['folder'] ? __( 'Site root', 'towerhound' ) : $group['folder'] ) . '</span></h2><p>' . esc_html( implode( ', ', $parts ) ) . '</p></div>';
		echo '<table class="th-table th-table-changes"><thead><tr><th scope="col">' . esc_html__( 'Change', 'towerhound' ) . '</th><th scope="col">' . esc_html__( 'File', 'towerhound' ) . '</th><th scope="col">' . esc_html__( 'Size', 'towerhound' ) . '</th><th scope="col">' . esc_html__( 'Modified', 'towerhound' ) . '</th><th scope="col">' . esc_html__( 'SHA-256', 'towerhound' ) . '</th></tr></thead><tbody>';
		foreach ( $group['rows'] as $id ) {
			if ( isset( $rows[ $id ] ) ) {
				self::file( $rows[ $id ], $group['folder'] );
			}
		}
		echo '</tbody></table>';

		$left = $group['total'] - count( $group['rows'] );
		if ( $left > 0 ) {
			$url = AdminPage::url(
				'changes',
				array_merge(
					$filter,
					array(
						'folder' => $group['folder'],
						'show'   => count( $group['rows'] ) + self::MORE,
					)
				)
			);
			/* translators: %s: number of files. */
			echo '<div class="th-list-foot"><a class="th-btn th-btn-small" data-th-nav href="' . esc_url( $url ) . '">' . esc_html( sprintf( __( 'Show %s more', 'towerhound' ), Format::number( min( $left, self::MORE ) ) ) ) . '</a></div>';
		}
		echo '</section>';
	}

	/**
	 * Prints one file.
	 *
	 * @param array  $row    Change row.
	 * @param string $folder Folder of the group.
	 */
	private static function file( array $row, $folder ) {
		$deleted = 'deleted' === $row['change_type'];
		$sha     = (string) ( $deleted ? $row['old_sha256'] : $row['sha256'] );
		$size    = Format::size( (int) ( $deleted ? $row['old_size'] : $row['size'] ) );
		if ( 'modified' === $row['change_type'] ) {
			/* translators: 1: file size, 2: previous file size. */
			$size = sprintf( __( '%1$s, was %2$s', 'towerhound' ), $size, Format::size( (int) $row['old_size'] ) );
		}

		echo '<tr><td>';
		Ui::pill( $row['change_type'], Labels::change( $row['change_type'] ) );
		echo '</td><td><span class="th-mono" title="' . esc_attr( $row['path'] ) . '">' . esc_html( (string) substr( $row['path'], strlen( $folder ) ) ) . '</span></td><td class="th-nowrap">' . esc_html( $size ) . '</td><td class="th-date">' . esc_html( (int) $row['mtime'] > 0 ? Format::when( (int) $row['mtime'] ) : '–' ) . '</td><td><span class="th-mono th-mono-muted" title="' . esc_attr( $sha ) . '">' . esc_html( '' !== $sha ? substr( $sha, 0, 8 ) . '…' : '–' ) . '</span></td></tr>';
	}

	/**
	 * Change type inside a sentence.
	 *
	 * @param string $type Change type.
	 * @return string
	 */
	private static function change_word( $type ) {
		$words = array(
			'added'    => _x( 'added', 'after a number of files', 'towerhound' ),
			'modified' => _x( 'modified', 'after a number of files', 'towerhound' ),
			'deleted'  => _x( 'deleted', 'after a number of files', 'towerhound' ),
		);
		return $words[ $type ];
	}

	/**
	 * Sentence about the modified files of a scan for the dashboard.
	 *
	 * @param array $scan Completed scan.
	 * @return string
	 */
	public static function modified_summary( array $scan ) {
		if ( $scan['files_modified'] > self::PAGE ) {
			return __( 'Expected if you updated WordPress, plugins or themes.', 'towerhound' );
		}
		$groups = self::groups( $scan['id'], 'modified', '' );
		if ( 1 === count( $groups ) ) {
			$owner = Origin::guess( $groups[0]['folder'] . '-', FindingsScreen::plugins(), FindingsScreen::themes() );
			if ( $owner && 'data' !== $owner['type'] ) {
				/* translators: 1: plugin or theme name. */
				return sprintf( __( 'All changes are in the folder of %s. Expected if you updated it.', 'towerhound' ), $owner['name'] );
			}
			/* translators: %s: folder. */
			return sprintf( __( 'All changes are in %s. Expected if you made them yourself.', 'towerhound' ), '' === $groups[0]['folder'] ? __( 'the site root', 'towerhound' ) : $groups[0]['folder'] );
		}
		/* translators: %s: number of folders. */
		return sprintf( _n( 'They are in %s folder. Expected if you updated WordPress, plugins or themes.', 'They are in %s folders. Expected if you updated WordPress, plugins or themes.', count( $groups ), 'towerhound' ), Format::number( count( $groups ) ) );
	}
}
