<?php
/**
 * Known vulnerabilities in WordPress, plugins and themes.
 *
 * @package TowerHound
 */

namespace TowerHound\Admin\Screens;

use TowerHound\Admin\AdminPage;
use TowerHound\Admin\Format;
use TowerHound\Admin\Ui;
use TowerHound\Connect\Connection;
use TowerHound\Support\Network;
use TowerHound\Vulnerabilities\Installed;
use TowerHound\Vulnerabilities\KnownList;
use TowerHound\Vulnerabilities\Versions;
use TowerHound\Vulnerabilities\Warnings;

defined( 'ABSPATH' ) || exit;

/**
 * View of the scan results tab with the installed versions that have a known vulnerability.
 *
 * The titles come from the list and the names from plugin headers. Both are only ever printed as escaped text.
 */
final class VulnerabilitiesScreen {

	const VIEW = 'vulnerabilities';

	/** Records shown at once for one plugin. The others are behind a click. */
	const RECORDS = 3;

	/** Days after which the list is called old. */
	const OLD_DAYS = 4;

	/**
	 * Address of the view.
	 *
	 * @param bool $ignored Whether to list what was set aside.
	 * @return string
	 */
	public static function url( $ignored = false ) {
		$args = array(
			'view'   => self::VIEW,
			'status' => $ignored ? 'ignored' : '',
		);
		return AdminPage::url( 'findings', $args );
	}

	/**
	 * Prints the view.
	 */
	public static function render() {
		$is_aside = 'ignored' === AdminPage::arg( 'status' );
		$head     = KnownList::head();
		$items    = Warnings::all( $is_aside );

		echo '<div class="th-page-head"><div><h1 class="th-h1-page">' . ( $is_aside ? esc_html__( 'Ignored vulnerabilities', 'towerhound' ) : esc_html__( 'Known vulnerabilities', 'towerhound' ) ) . '</h1><p class="th-muted">';
		echo $is_aside
			? esc_html__( 'Warnings you decided to ignore. One comes back when the version changes or another vulnerability becomes known.', 'towerhound' )
			: esc_html__( 'Installed versions of WordPress, plugins and themes that are known to be vulnerable. The comparison runs on your site. If it is connected, the versions listed here are shown in the panel too; what else you have installed is not sent.', 'towerhound' );
		echo '</p></div><a class="th-link" data-th-nav href="' . esc_url( AdminPage::url( 'findings', array( 'view' => 'list' ) ) ) . '">' . esc_html__( 'Back to the findings', 'towerhound' ) . '</a></div>';

		if ( ! $head ) {
			echo '<section class="th-card th-card-list">';
			Ui::nothing(
				__( 'There is no list to compare with yet', 'towerhound' ),
				Connection::is_active() ? __( 'TowerHound downloads it within the next hours.', 'towerhound' ) : __( 'Connect this site on the dashboard. TowerHound then downloads the list and checks your versions every day.', 'towerhound' )
			);
			echo '</section>';
			return;
		}
		if ( $head['issued_at'] < time() - self::OLD_DAYS * DAY_IN_SECONDS && ! Connection::is_active() ) {
			/* translators: %s: day and time. */
			Ui::note( 'medium', sprintf( __( 'The list is from %s. This site is not connected, so newer vulnerabilities are missing.', 'towerhound' ), Format::full( $head['issued_at'] ) ) );
		}

		$others = count( Warnings::all( ! $is_aside ) );
		if ( $is_aside || $others > 0 ) {
			/* translators: %s: number of plugins, themes and WordPress itself. */
			$text = $is_aside ? sprintf( __( 'Open warnings (%s)', 'towerhound' ), Format::number( $others ) ) : sprintf( __( 'Ignored (%s)', 'towerhound' ), Format::number( $others ) );
			echo '<div class="th-toolbar"><div class="th-toolbar-end"><a class="th-link" data-th-nav href="' . esc_url( self::url( ! $is_aside ) ) . '">' . esc_html( $text ) . '</a></div></div>';
		}
		if ( ! $items ) {
			echo '<section class="th-card th-card-list">';
			if ( $is_aside ) {
				Ui::nothing( __( 'You have not ignored any warnings', 'towerhound' ) );
			} else {
				Ui::nothing( __( 'No known vulnerabilities', 'towerhound' ), __( 'None of the installed versions is on the list. Plugins and themes that are not widely known may be missing from it.', 'towerhound' ) );
			}
			echo '</section>';
		}
		foreach ( $items as $key => $item ) {
			self::card( $key, $item, $head['record_url'], $is_aside );
		}
		self::source( $head );
	}

	/**
	 * Prints the warning about one plugin, one theme or WordPress.
	 *
	 * @param string $key      Key of the item.
	 * @param array  $item     See Warnings::compare().
	 * @param string $base     Address of a record without its ID.
	 * @param bool   $is_aside Whether it was set aside.
	 */
	private static function card( $key, array $item, $base, $is_aside ) {
		$kinds   = array(
			Installed::CORE   => __( 'WordPress itself', 'towerhound' ),
			Installed::PLUGIN => $item['active'] ? __( 'Plugin', 'towerhound' ) : __( 'Plugin, not active', 'towerhound' ),
			Installed::THEME  => $item['active'] ? __( 'Theme', 'towerhound' ) : __( 'Theme, not active', 'towerhound' ),
		);
		$has_fix = '' !== $item['fix'];
		echo '<section class="th-card th-stack th-stack-16 th-vulnerable"><div class="th-card-head"><div><h2 class="th-h3">' . esc_html( $item['name'] ) . ' ' . esc_html( $item['version'] ) . '</h2><p class="th-muted">' . esc_html( $kinds[ $item['type'] ] ) . '</p></div>';
		/* translators: %s: version number. */
		Ui::pill( $has_fix ? 'medium' : 'high', $has_fix ? sprintf( __( 'Fixed in %s', 'towerhound' ), $item['fix'] ) : __( 'No fix known', 'towerhound' ) );
		echo '</div><p>' . esc_html( self::advice( $item ) ) . '</p>';

		self::records( array_slice( $item['records'], 0, self::RECORDS ), $base );
		$more = array_slice( $item['records'], self::RECORDS );
		if ( $more ) {
			/* translators: %s: number of vulnerabilities. */
			echo '<details><summary class="th-link">' . esc_html( sprintf( _n( '%s more vulnerability', '%s more vulnerabilities', count( $more ), 'towerhound' ), Format::number( count( $more ) ) ) ) . '</summary>';
			self::records( $more, $base );
			echo '</details>';
		}

		echo '<div class="th-actions">';
		if ( $has_fix && ! $is_aside ) {
			echo '<a class="th-btn th-btn-primary" href="' . esc_url( Network::admin_url( 'update-core.php' ) ) . '">' . esc_html__( 'Go to the updates', 'towerhound' ) . '</a>';
		}
		$fields = array(
			'key'    => rawurlencode( $key ),
			'ignore' => $is_aside ? '0' : '1',
		);
		Ui::form( 'ignore_vulnerability', 'towerhound_vulnerability', $fields );
		echo '<button type="submit" class="th-btn">' . ( $is_aside ? esc_html__( 'Show again', 'towerhound' ) : esc_html__( 'Ignore', 'towerhound' ) ) . '<span class="screen-reader-text"> ' . esc_html( $item['name'] ) . '</span></button></form></div></section>';
	}

	/**
	 * What to do about a vulnerable version.
	 *
	 * @param array $item See Warnings::compare().
	 * @return string
	 */
	private static function advice( array $item ) {
		if ( '' !== $item['fix'] ) {
			/* translators: %s: version number. */
			return sprintf( __( 'Update to version %s or newer.', 'towerhound' ), $item['fix'] );
		}
		if ( Installed::CORE === $item['type'] ) {
			return __( 'No version with a fix is known yet. Install the next update of WordPress as soon as it is out.', 'towerhound' );
		}
		return $item['active']
			? __( 'At least one of these has no known fix. Look for an update. If there is none, replace it with something else.', 'towerhound' )
			: __( 'At least one of these has no known fix, and this is not in use. Delete it: its files can be reached even while it is not active.', 'towerhound' );
	}

	/**
	 * Prints records with the versions they are about and the link to their source, which the licence of the list requires.
	 *
	 * @param array[] $records See Warnings::compare().
	 * @param string  $base    Address of a record without its ID.
	 */
	private static function records( array $records, $base ) {
		echo '<ul class="th-records">';
		foreach ( $records as $record ) {
			/* translators: %s: range of version numbers, e.g. "<= 2.3". */
			$affected = Versions::ANY === $record['affected'] ? __( 'Affects all versions.', 'towerhound' ) : sprintf( __( 'Affected versions: %s.', 'towerhound' ), $record['affected'] );
			/* translators: %s: version number. */
			$fix = '' === $record['fix'] ? __( 'No fix known.', 'towerhound' ) : sprintf( __( 'Fixed in %s.', 'towerhound' ), $record['fix'] );
			echo '<li><b>' . esc_html( $record['title'] ) . '</b><span class="th-muted">' . esc_html( $affected . ' ' . $fix ) . ' <a class="th-link" target="_blank" rel="noopener noreferrer" href="' . esc_url( $base . $record['id'] ) . '">' . esc_html__( 'Details at Wordfence Intelligence', 'towerhound' ) . '<span class="screen-reader-text"> ' . esc_html__( '(opens in a new tab)', 'towerhound' ) . '</span></a></span></li>';
		}
		echo '</ul>';
	}

	/**
	 * Prints where the list comes from.
	 *
	 * @param array $head See KnownList::head().
	 */
	private static function source( array $head ) {
		/* translators: 1: copyright notice, 2: day and time. */
		echo '<div class="th-source th-muted"><p>' . esc_html( sprintf( __( 'Vulnerability data: Wordfence Intelligence. %1$s List from %2$s.', 'towerhound' ), $head['copyright'], Format::full( $head['issued_at'] ) ) ) . '</p><details><summary class="th-link">' . esc_html__( 'License of the data', 'towerhound' ) . '</summary><p>' . esc_html( $head['license'] ) . ' <a class="th-link" target="_blank" rel="noopener noreferrer" href="' . esc_url( $head['license_url'] ) . '">' . esc_html__( 'Terms', 'towerhound' ) . '</a></p></details></div>';
	}
}
