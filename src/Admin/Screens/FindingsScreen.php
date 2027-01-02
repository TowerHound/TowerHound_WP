<?php
/**
 * Scan results tab.
 *
 * @package TowerHound
 */

namespace TowerHound\Admin\Screens;

use TowerHound\Admin\AdminPage;
use TowerHound\Admin\Advice;
use TowerHound\Admin\Format;
use TowerHound\Admin\Labels;
use TowerHound\Admin\Ui;
use TowerHound\Repair\Originals;
use TowerHound\Repair\Repairs;
use TowerHound\Scanner\Findings;
use TowerHound\Scanner\Origin;
use TowerHound\Scanner\Preview;
use TowerHound\Scanner\Scans;
use TowerHound\Support\Paths;
use TowerHound\Vulnerabilities\Warnings;

defined( 'ABSPATH' ) || exit;

/**
 * List of findings with the selected one explained next to it.
 *
 * File names and file content come from the scanned site and may have been written by an attacker. They are only
 * ever printed as escaped text.
 */
final class FindingsScreen {

	const ROWS = 8;
	const MORE = 25;

	/**
	 * Prints the tab.
	 *
	 * @param array|null $running Running scan.
	 * @param array|null $last    Last completed scan.
	 */
	public static function render( $running, $last ) {
		$status   = 'ignored' === AdminPage::arg( 'status' ) ? 'ignored' : 'open';
		$severity = AdminPage::arg( 'severity' );
		$severity = in_array( $severity, array( 'high', 'medium', 'low', 'info' ), true ) ? $severity : '';
		$search   = AdminPage::arg( 's' );
		$latest   = Scans::latest_finished();
		$filter   = array(
			'view'     => 'list',
			'status'   => 'ignored' === $status ? $status : '',
			'severity' => $severity,
			's'        => $search,
		);

		echo '<div class="th-page-head"><div><h1 class="th-h1-page">' . ( 'ignored' === $status ? esc_html__( 'Ignored findings', 'towerhound' ) : esc_html__( 'Scan results', 'towerhound' ) ) . '</h1><p class="th-muted">' . esc_html( self::summary( $status, $last ) ) . '</p></div></div>';

		if ( $running ) {
			echo '<div class="th-note"><span class="th-spinner th-spinner-dark" aria-hidden="true"></span><p>' . esc_html__( 'A scan is running. New findings are added to this list as they are found.', 'towerhound' ) . '</p><a class="th-link" href="' . esc_url( AdminPage::url( 'findings' ) ) . '">' . esc_html__( 'See the progress', 'towerhound' ) . '</a></div>';
		} elseif ( $latest && 'failed' === $latest['status'] ) {
			/* translators: 1: day and time, 2: reason. */
			Ui::note( 'medium', sprintf( __( 'The scan on %1$s did not finish: %2$s The list below may be incomplete.', 'towerhound' ), Format::full( $latest['finished_at'] ? $latest['finished_at'] : $latest['started_at'] ), $latest['notes'] ) );
		} elseif ( $latest && 'cancelled' === $latest['status'] ) {
			/* translators: %s: day and time. */
			Ui::note( 'info', sprintf( __( 'The scan on %s was stopped before it finished. The list below may be incomplete.', 'towerhound' ), Format::full( $latest['finished_at'] ? $latest['finished_at'] : $latest['started_at'] ) ) );
		}
		if ( $last && '' !== (string) $last['notes'] ) {
			Ui::note( 'medium', $last['notes'] );
		}

		$counts = Findings::by_severity( $status );
		$total  = array_sum( $counts );
		if ( ! $last && ! $running && 0 === $total && 'open' === $status ) {
			echo '<section class="th-card th-card-list"><div class="th-empty"><h2 class="th-h2">' . esc_html__( 'No scan has been completed yet', 'towerhound' ) . '</h2><p class="th-muted">' . esc_html__( 'The first scan lists all files, compares WordPress with the official release and looks for malicious code. It only reads files and changes nothing.', 'towerhound' ) . '</p>';
			Ui::scan_button( __( 'Run the first scan', 'towerhound' ) );
			echo '</div></section>';
			return;
		}

		self::filters( $status, $severity, $search, $counts, $filter );

		$severities = 'high' === $severity ? array( 'critical', 'high' ) : ( '' === $severity ? array() : array( $severity ) );
		$ids        = Findings::ids( $status, $severities, $search, Labels::findings_like( $search ) );
		if ( empty( $ids ) ) {
			echo '<section class="th-card th-card-list">';
			self::nothing( $status, $total, null !== $last );
			echo '</section>';
			return;
		}

		$position = array_search( AdminPage::int_arg( 'finding' ), $ids, true );
		$position = false === $position ? 0 : $position;
		$show     = max( AdminPage::int_arg( 'show', self::ROWS ), $position + 1 );
		if ( $show > self::ROWS ) {
			$filter['show'] = $show;
		}
		$rows = Findings::by_ids( array_slice( $ids, 0, $show ) );

		if ( 'compare' === AdminPage::arg( 'do' ) && self::is_changed_core( $rows[ $position ] ) ) {
			self::detail( $rows[ $position ], $position, $ids, $filter ); // Lines of code need the whole width.
			return;
		}

		echo '<div class="th-split"><section class="th-card th-card-list">';
		self::table( $rows, $ids[ $position ], $filter );
		/* translators: 1: number of rows shown, 2: number of all rows. */
		echo '<div class="th-list-foot"><p>' . esc_html( sprintf( __( 'Showing %1$s of %2$s', 'towerhound' ), Format::number( count( $rows ) ), Format::number( count( $ids ) ) ) ) . '</p>';
		if ( count( $ids ) > $show ) {
			echo '<a class="th-btn th-btn-small" data-th-nav href="' . esc_url( AdminPage::url( 'findings', array_merge( $filter, array( 'finding' => $ids[ $position ], 'show' => $show + self::MORE ) ) ) ) . '">' . esc_html__( 'Show more', 'towerhound' ) . '</a>'; // phpcs:ignore WordPress.Arrays.ArrayDeclarationSpacing.AssociativeArrayFound -- one line of markup.
		}
		echo '</div></section>';
		foreach ( $rows as $row ) {
			if ( (int) $row['id'] === $ids[ $position ] ) {
				self::detail( $row, $position, $ids, $filter );
			}
		}
		echo '</div>';
	}

	/**
	 * Sentence below the page title.
	 *
	 * @param string     $status open or ignored.
	 * @param array|null $last   Last completed scan.
	 * @return string
	 */
	private static function summary( $status, $last ) {
		if ( 'ignored' === $status ) {
			return __( 'Findings you decided to ignore. One comes back to the open list when its file changes.', 'towerhound' );
		}
		if ( ! $last ) {
			return __( 'What TowerHound finds in your files is listed here.', 'towerhound' );
		}
		/* translators: 1: number of files, 2: duration, e.g. "1 minute". */
		$text   = sprintf( _n( '%1$s file indexed in %2$s.', '%1$s files indexed in %2$s.', $last['files_indexed'], 'towerhound' ), Format::number( $last['files_indexed'] ), human_time_diff( $last['started_at'], max( $last['finished_at'], $last['started_at'] + 1 ) ) );
		$recent = Scans::recent_completed( 2 );
		if ( ! isset( $recent[1] ) ) {
			return $text . ' ' . __( 'This was the first scan.', 'towerhound' );
		}
		$since = Format::scan_name( (int) $recent[1]['finished_at'] );
		if ( 0 === $last['findings_new'] ) {
			/* translators: %s: names a scan, e.g. "yesterday’s scan". */
			return $text . ' ' . sprintf( __( 'No new findings since %s.', 'towerhound' ), $since );
		}
		/* translators: 1: number of findings, 2: names a scan, e.g. "yesterday’s scan". */
		return $text . ' ' . sprintf( _n( '%1$s new finding since %2$s.', '%1$s new findings since %2$s.', $last['findings_new'], 'towerhound' ), Format::number( $last['findings_new'] ), $since );
	}

	/**
	 * Prints the severity filter, the link to the ignored findings and the search field.
	 *
	 * @param string $status   open or ignored.
	 * @param string $severity Active severity, empty for all.
	 * @param string $search   Search text.
	 * @param int[]  $counts   Findings by severity.
	 * @param array  $filter   Query arguments of the list.
	 */
	private static function filters( $status, $severity, $search, array $counts, array $filter ) {
		$groups = array(
			''       => array_sum( $counts ),
			'high'   => $counts['critical'] + $counts['high'],
			'medium' => $counts['medium'],
			'low'    => $counts['low'],
			'info'   => $counts['info'],
		);
		echo '<div class="th-toolbar"><nav class="th-chips" aria-label="' . esc_attr__( 'Filter by severity', 'towerhound' ) . '">';
		foreach ( $groups as $key => $count ) {
			Ui::chip( AdminPage::url( 'findings', array_merge( $filter, array( 'severity' => $key ) ) ), '' === $key ? __( 'All', 'towerhound' ) : Labels::severity( $key ), $count, $key === $severity, $key );
		}
		echo '</nav><div class="th-toolbar-end">';
		if ( 'ignored' === $status ) {
			/* translators: %s: number of findings. */
			$text = sprintf( __( 'Open findings (%s)', 'towerhound' ), Format::number( Findings::count( 'open' ) ) );
			$url  = AdminPage::url( 'findings', array( 'view' => 'list' ) );
		} else {
			/* translators: %s: number of findings. */
			$text = sprintf( __( 'Ignored (%s)', 'towerhound' ), Format::number( Findings::count( 'ignored' ) ) );
			$url  = AdminPage::url(
				'findings',
				array(
					'view'   => 'list',
					'status' => 'ignored',
				)
			);
		}
		echo '<a class="th-link" data-th-nav href="' . esc_url( $url ) . '">' . esc_html( $text ) . '</a>';
		/* translators: %s: number of files. */
		echo '<a class="th-link" data-th-nav href="' . esc_url( AdminPage::url( 'findings', array( 'view' => 'quarantine' ) ) ) . '">' . esc_html( sprintf( __( 'Quarantine (%s)', 'towerhound' ), Format::number( Repairs::count() ) ) ) . '</a>';
		/* translators: %s: number of plugins, themes and WordPress itself. */
		echo '<a class="th-link" data-th-nav href="' . esc_url( VulnerabilitiesScreen::url() ) . '">' . esc_html( sprintf( __( 'Known vulnerabilities (%s)', 'towerhound' ), Format::number( count( Warnings::all() ) ) ) ) . '</a>';
		echo '<a class="th-link" data-th-nav href="' . esc_url( RecoveryScreen::url() ) . '">' . esc_html__( 'After an attack', 'towerhound' ) . '</a>';
		Ui::search(
			'th-search',
			__( 'Search findings', 'towerhound' ),
			$search,
			array_filter(
				array(
					'tab'      => 'findings',
					'view'     => 'list',
					'status'   => $filter['status'],
					'severity' => $severity,
				)
			)
		);
		echo '</div></div>';
	}

	/**
	 * Prints the message of an empty list.
	 *
	 * @param string $status  open or ignored.
	 * @param int    $total   Findings with this status without filters.
	 * @param bool   $scanned Whether any scan has completed.
	 */
	private static function nothing( $status, $total, $scanned ) {
		if ( $total > 0 ) {
			Ui::nothing( __( 'No findings match', 'towerhound' ), __( 'Try another severity or a shorter search text.', 'towerhound' ) );
		} elseif ( 'ignored' === $status ) {
			Ui::nothing( __( 'You have not ignored any findings', 'towerhound' ), __( 'Ignore a finding when you know the file and trust it. It moves here and comes back if the file changes.', 'towerhound' ) );
		} elseif ( $scanned ) {
			Ui::nothing( __( 'No open findings', 'towerhound' ), __( 'Core files, new files and changed files are checked by every scan.', 'towerhound' ) );
		} else {
			Ui::nothing( __( 'No findings so far', 'towerhound' ), __( 'The first scan is still running.', 'towerhound' ) );
		}
	}

	/**
	 * Prints the list.
	 *
	 * @param array[] $rows     Findings.
	 * @param int     $selected ID of the selected finding.
	 * @param array   $filter   Query arguments of the list.
	 */
	private static function table( array $rows, $selected, array $filter ) {
		echo '<table class="th-table th-table-findings"><thead><tr><th scope="col">' . esc_html__( 'Severity', 'towerhound' ) . '</th><th scope="col">' . esc_html__( 'Finding', 'towerhound' ) . '</th><th scope="col">' . esc_html__( 'First seen', 'towerhound' ) . '</th></tr></thead><tbody>';
		foreach ( $rows as $row ) {
			$is_selected = (int) $row['id'] === $selected;
			echo '<tr' . ( $is_selected ? ' class="is-selected"' : '' ) . '><td>';
			Ui::severity( $row['severity'] );
			echo '</td><td><a class="th-finding" data-th-nav="detail" href="' . esc_url( AdminPage::url( 'findings', array_merge( $filter, array( 'finding' => $row['id'] ) ) ) ) . '"' . ( $is_selected ? ' aria-current="true"' : '' ) . '>' . esc_html( Labels::finding( $row['rule_id'] ) ) . '</a>';
			Ui::path( $row['path'] );
			echo '</td><td class="th-date"><time title="' . esc_attr( Format::full( (int) $row['first_seen'] ) ) . '">' . esc_html( Format::day( (int) $row['first_seen'] ) ) . '</time></td></tr>';
		}
		echo '</tbody></table>';
	}

	/**
	 * Prints the selected finding.
	 *
	 * @param array $row      Finding.
	 * @param int   $position Position in the list, from 0.
	 * @param int[] $ids      All findings of the list.
	 * @param array $filter   Query arguments of the list.
	 */
	private static function detail( array $row, $position, array $ids, array $filter ) {
		$abs     = Paths::abs( $row['path'] );
		$exists  = is_file( $abs );
		$preview = $exists ? Preview::read( $abs, (int) $row['line'], (string) $row['excerpt'] ) : null;
		$advice  = Advice::get( $row['rule_id'] );
		$origin  = Origin::guess( $row['path'], self::plugins(), self::themes() );
		$next    = isset( $ids[ $position + 1 ] ) ? $ids[ $position + 1 ] : 0;

		echo '<section class="th-card th-detail" id="th-detail" tabindex="-1" aria-labelledby="th-detail-title"><div class="th-detail-head"><div>';
		Ui::severity( $row['severity'] );
		/* translators: 1: position in the list, 2: number of findings in the list. */
		echo '<span class="th-detail-pos">' . esc_html( sprintf( __( '%1$s of %2$s', 'towerhound' ), Format::number( $position + 1 ), Format::number( count( $ids ) ) ) ) . '</span></div>';
		echo '<h2 class="th-h2-detail" id="th-detail-title">' . esc_html( Labels::finding( $row['rule_id'] ) ) . '</h2><div class="th-detail-path">';
		Ui::path( $row['path'] );
		echo '<button type="button" class="th-btn th-btn-small" data-th-copy="' . esc_attr( $row['path'] ) . '" hidden>';
		Ui::icon( 'copy', 16 );
		echo '<span>' . esc_html__( 'Copy', 'towerhound' ) . '</span><span class="screen-reader-text"> ' . esc_html__( 'the path', 'towerhound' ) . '</span></button></div></div>';

		$fields = array_filter(
			array(
				'id'          => (int) $row['id'],
				'next'        => $next,
				'list_status' => $filter['status'],
				'severity'    => $filter['severity'],
				's'           => $filter['s'],
				'show'        => isset( $filter['show'] ) ? $filter['show'] : '',
			)
		);
		$here   = array_merge( $filter, array( 'finding' => $row['id'] ) );
		if ( 'fix' === AdminPage::arg( 'do' ) && 'core.missing' !== $row['rule_id'] ) {
			FixPanel::render( $row, $fields, AdminPage::url( 'findings', $here ) );
			echo '</section>';
			return;
		}

		$is_changed = self::is_changed_core( $row );
		if ( $is_changed && 'compare' === AdminPage::arg( 'do' ) ) {
			ComparePanel::render( $row['path'], AdminPage::url( 'findings', $here ), AdminPage::url( 'findings', $here + array( 'do' => 'fix' ) ) );
			echo '</section>';
			return;
		}

		echo '<div class="th-block"><h3 class="th-h4">' . esc_html__( 'Why it was flagged', 'towerhound' ) . '</h3><p>' . esc_html( $advice['why'] ) . '</p></div>';

		if ( $origin ) {
			echo '<div class="th-block"><h3 class="th-h4">' . esc_html__( 'Where it may come from', 'towerhound' ) . '</h3><p>' . esc_html( self::origin_text( $origin ) ) . '</p></div>';
			if ( 'data' === $origin['type'] && 'location.php_in_uploads' === $row['rule_id'] && $preview && 'ok' === $preview['status'] ) {
				/* translators: %s: plugin name. */
				$advice['steps'][0] = sprintf( __( 'If you use %s and the lines below look harmless, ignore this finding.', 'towerhound' ), $origin['name'] );
			}
		}

		echo '<div class="th-block"><h3 class="th-h4">' . esc_html__( 'What to do', 'towerhound' ) . '</h3><ol>';
		foreach ( $advice['steps'] as $step ) {
			echo '<li>' . esc_html( $step ) . '</li>';
		}
		echo '</ol></div>';

		if ( $exists ) {
			self::preview( $preview );
			self::facts( $abs, (string) $row['sha256'] );
		} elseif ( 'core.missing' !== $row['rule_id'] ) {
			echo '<p class="th-muted">' . esc_html__( 'The file is not there any more. Check it again to close this finding.', 'towerhound' ) . '</p>';
		}

		$nonce = 'towerhound_finding_' . $row['id'];
		echo '<div class="th-actions">';
		if ( $exists ) {
			echo '<a class="th-btn th-btn-primary" data-th-nav="detail" href="' . esc_url( AdminPage::url( 'findings', $here + array( 'do' => 'fix' ) ) ) . '">';
			Ui::icon( 'check', 16, '2' );
			echo esc_html__( 'Fix this file', 'towerhound' ) . '</a>';
		}
		if ( $exists && $is_changed ) {
			echo '<a class="th-btn" data-th-nav="detail" href="' . esc_url( AdminPage::url( 'findings', $here + array( 'do' => 'compare' ) ) ) . '">';
			Ui::icon( 'file', 16 );
			echo esc_html__( 'Compare with the original', 'towerhound' ) . '</a>';
		}
		Ui::form( 'recheck', $nonce, $fields );
		echo '<button type="submit" class="th-btn' . ( $exists ? '' : ' th-btn-primary' ) . '">';
		Ui::icon( 'refresh', 16 );
		echo esc_html__( 'Check file again', 'towerhound' ) . '</button></form>';
		$ignored = 'ignored' === $row['status'];
		Ui::form( 'finding_status', $nonce, $fields + array( 'status' => $ignored ? 'open' : 'ignored' ) );
		echo '<button type="submit" class="th-btn">';
		Ui::icon( $ignored ? 'refresh' : 'hide', 16 );
		echo ( $ignored ? esc_html__( 'Stop ignoring', 'towerhound' ) : esc_html__( 'Ignore', 'towerhound' ) ) . '</button></form>';
		if ( $next ) {
			echo '<a class="th-btn th-btn-plain" data-th-nav="detail" href="' . esc_url( AdminPage::url( 'findings', array_merge( $filter, array( 'finding' => $next ) ) ) ) . '">' . esc_html__( 'Next', 'towerhound' ) . '<span class="screen-reader-text"> ' . esc_html__( 'finding', 'towerhound' ) . '</span></a>';
		}
		echo '</div></section>';
	}

	/**
	 * Whether a finding is about a file of WordPress that differs from the original. Malicious code in such a file is a finding
	 * of its own.
	 *
	 * @param array $row Finding.
	 * @return bool
	 */
	private static function is_changed_core( array $row ) {
		if ( 'core.modified' === $row['rule_id'] ) {
			return true;
		}
		if ( Findings::CATEGORY_FILE !== $row['category'] || ! Originals::is_core_path( $row['path'] ) ) {
			return false;
		}
		$change = Findings::find( $row['path'], 'core.modified' );
		return $change && 'resolved' !== $change['status'];
	}

	/**
	 * Prints the lines around the reported line. Nothing is shown of files that may hold credentials.
	 *
	 * @param array $preview See Preview::read().
	 */
	private static function preview( array $preview ) {
		if ( 'unavailable' === $preview['status'] ) {
			return;
		}
		/* translators: %s: line number. */
		$title = 'ok' !== $preview['status'] || 1 === $preview['first'] ? __( 'First lines of the file', 'towerhound' ) : sprintf( __( 'Lines from line %s', 'towerhound' ), Format::number( $preview['first'] ) );
		echo '<div class="th-block"><h3 class="th-h4">' . esc_html( $title ) . '</h3>';
		if ( 'secret' === $preview['status'] ) {
			echo '<p class="th-muted">' . esc_html__( 'Not shown, because this file may contain passwords or keys. Open it over SFTP to look at it.', 'towerhound' ) . '</p></div>';
			return;
		}
		$width = strlen( (string) ( $preview['first'] + count( $preview['lines'] ) - 1 ) );
		echo '<pre class="th-code" tabindex="0" aria-label="' . esc_attr( $title ) . '">';
		foreach ( $preview['lines'] as $i => $line ) {
			$number = $preview['first'] + $i;
			echo '<span' . ( $number === $preview['mark'] ? ' class="is-marked"' : '' ) . '><i>' . esc_html( str_pad( (string) $number, $width, ' ', STR_PAD_LEFT ) ) . '  </i>' . esc_html( $line ) . '</span>';
		}
		echo '</pre></div>';
	}

	/**
	 * Prints size, modification time and hash of a file.
	 *
	 * @param string $abs Absolute path.
	 * @param string $sha Hash stored with the finding.
	 */
	private static function facts( $abs, $sha ) {
		$size  = @filesize( $abs ); // phpcs:ignore WordPress.PHP.NoSilencedErrors -- the file may vanish or be unreadable.
		$mtime = @filemtime( $abs ); // phpcs:ignore WordPress.PHP.NoSilencedErrors -- the file may vanish or be unreadable.
		echo '<dl class="th-facts">';
		if ( false !== $size ) {
			echo '<div><dt>' . esc_html__( 'Size', 'towerhound' ) . '</dt><dd>' . esc_html( Format::size( $size, 1 ) ) . '</dd></div>';
		}
		if ( $mtime ) {
			echo '<div><dt>' . esc_html__( 'Modified', 'towerhound' ) . '</dt><dd>' . esc_html( Format::full( $mtime ) ) . '</dd></div>';
		}
		if ( '' !== $sha ) {
			echo '<div><dt>' . esc_html__( 'SHA-256', 'towerhound' ) . '</dt><dd title="' . esc_attr( $sha ) . '">' . esc_html( substr( $sha, 0, 8 ) . '…' . substr( $sha, -4 ) ) . '</dd></div>';
		}
		echo '</dl>';
	}

	/**
	 * Describes the likely owner of a file. A folder name is a hint and no proof, and the text says so.
	 *
	 * @param array $origin See Origin::guess().
	 * @return string
	 */
	private static function origin_text( array $origin ) {
		if ( 'plugin' === $origin['type'] ) {
			/* translators: %s: plugin name. */
			return sprintf( __( 'It is in the folder of the plugin %s. It may be part of the plugin or may have been added later, so compare it with a fresh copy of the plugin.', 'towerhound' ), $origin['name'] );
		}
		if ( 'theme' === $origin['type'] ) {
			/* translators: %s: theme name. */
			return sprintf( __( 'It is in the folder of the theme %s. It may be part of the theme or may have been added later, so compare it with a fresh copy of the theme.', 'towerhound' ), $origin['name'] );
		}
		/* translators: %s: plugin name. */
		return sprintf( __( 'The folder name matches the plugin %s, which stores its own files there. Anyone can use that name, so check the content as well.', 'towerhound' ), $origin['name'] );
	}

	/**
	 * Installed plugins.
	 *
	 * @return string[] Directory name => plugin name.
	 */
	public static function plugins() {
		if ( ! function_exists( 'get_plugins' ) ) {
			require_once ABSPATH . 'wp-admin/includes/plugin.php';
		}
		$names = array();
		foreach ( get_plugins() as $file => $data ) {
			$dir = dirname( $file );
			if ( '.' !== $dir && ! isset( $names[ $dir ] ) ) {
				$names[ $dir ] = '' !== $data['Name'] ? $data['Name'] : $dir;
			}
		}
		return $names;
	}

	/**
	 * Installed themes.
	 *
	 * @return string[] Directory name => theme name.
	 */
	public static function themes() {
		$names = array();
		foreach ( wp_get_themes() as $dir => $theme ) {
			$name          = (string) $theme->get( 'Name' );
			$names[ $dir ] = '' !== $name ? $name : $dir;
		}
		return $names;
	}
}
