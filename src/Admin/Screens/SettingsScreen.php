<?php
/**
 * Settings tab.
 *
 * @package TowerHound
 */

namespace TowerHound\Admin\Screens;

use TowerHound\Admin\AdminPage;
use TowerHound\Admin\Format;
use TowerHound\Admin\Ui;
use TowerHound\Connect\AttackReports;
use TowerHound\Connect\RuleUpdates;
use TowerHound\Scanner\Findings;
use TowerHound\Scanner\ScanRunner;
use TowerHound\Support\Settings;

defined( 'ABSPATH' ) || exit;

/**
 * Scan and data settings.
 */
final class SettingsScreen {

	/**
	 * Prints the tab.
	 */
	public static function render() {
		$s       = Settings::all();
		$next    = Format::next_scan( true );
		$skipped = Findings::count_rule( 'scan.too_large' );
		$engine  = ScanRunner::engine();

		echo '<div class="th-page-head"><div><h1 class="th-h1-page">' . esc_html__( 'Settings', 'towerhound' ) . '</h1><p class="th-muted">' . esc_html__( 'How TowerHound scans your site and what it keeps.', 'towerhound' ) . '</p></div></div>';
		ConnectScreen::elsewhere();
		ConnectScreen::settings();
		Ui::form( 'save_settings', 'towerhound_settings', array( 'section' => 'scan' ), 'th-form' );

		echo '<section class="th-card th-settings"><h2 class="th-h2">' . esc_html__( 'Scanning', 'towerhound' ) . '</h2>';
		$help = __( 'Runs once a day with WP-Cron.', 'towerhound' );
		if ( '' !== $next ) {
			/* translators: %s: day and time, e.g. "tomorrow at about 2:43 pm". */
			$help .= ' ' . sprintf( __( 'Next one %s.', 'towerhound' ), $next );
		}
		Ui::row( 'scan_daily', __( 'Automatic scan', 'towerhound' ), $help, false );
		Ui::toggle( 'scan_daily', 'daily' === $s['scan_schedule'] );
		Ui::row_end();

		Ui::row( 'scan_exclude', __( 'Skip these paths', 'towerhound' ), __( 'One path per line, relative to the WordPress root. Files below them are not indexed or scanned.', 'towerhound' ) );
		echo '<textarea class="th-input th-textarea" id="th-scan_exclude" name="scan_exclude" rows="5" spellcheck="false" aria-describedby="th-scan_exclude-help">' . esc_textarea( implode( "\n", (array) $s['scan_exclude'] ) ) . '</textarea>';
		Ui::row_end();

		$help = __( 'Bigger code files are listed as “not checked”.', 'towerhound' );
		if ( $skipped > 0 ) {
			/* translators: %s: number of files. */
			$help .= ' ' . sprintf( _n( 'The last scan skipped %s.', 'The last scan skipped %s.', $skipped, 'towerhound' ), Format::number( $skipped ) );
		}
		Ui::row( 'scan_max_file_mb', __( 'Largest file to check', 'towerhound' ), $help );
		echo '<div class="th-inline">';
		Ui::number( 'scan_max_file_mb', $s['scan_max_file_mb'], 1, 32, __( 'Largest file to check in megabytes', 'towerhound' ) );
		echo '<span>MB</span></div>';
		Ui::row_end();
		echo '</section>';

		echo '<section class="th-card th-settings"><h2 class="th-h2">' . esc_html__( 'Your data', 'towerhound' ) . '</h2>';
		Ui::row( 'keep_data_on_uninstall', __( 'Keep data after uninstalling', 'towerhound' ), __( 'Scan history, logs, settings and quarantined files stay when the plugin is deleted. Otherwise quarantined files are deleted with it.', 'towerhound' ), false );
		Ui::toggle( 'keep_data_on_uninstall', $s['keep_data_on_uninstall'] );
		Ui::row_end();
		Ui::row( 'attack_statistics', __( 'Report blocked attacks', 'towerhound' ), __( 'For the public statistics on towerhound.com, while the site is connected.', 'towerhound' ) . ' ' . ConnectScreen::statistics_text(), false );
		Ui::toggle( 'attack_statistics', AttackReports::is_on() );
		Ui::row_end();
		echo '</section>';

		ConnectScreen::sent();

		echo '<section class="th-card th-line">';
		Ui::icon( 'wall', 22 );
		echo '<p>' . esc_html__( 'Looking for login limits or allowed addresses? They are under Firewall.', 'towerhound' ) . '</p><a class="th-link" href="' . esc_url( AdminPage::url( 'firewall', array( 'view' => 'settings' ) ) ) . '">' . esc_html__( 'Open firewall settings', 'towerhound' ) . '</a></section>';

		echo '<section class="th-card th-about">';
		Ui::mark( 52 );
		/* translators: %s: version number. */
		echo '<div><h2 class="th-h3">' . esc_html( sprintf( __( 'TowerHound %s', 'towerhound' ), TOWERHOUND_VERSION ) ) . '</h2><p class="th-muted">';
		/* translators: 1: version of the signature set, 2: number of signatures. */
		echo esc_html( sprintf( _n( 'Signature set %1$s with %2$s signature.', 'Signature set %1$s with %2$s signatures.', $engine->count(), 'towerhound' ), $engine->version(), Format::number( $engine->count() ) ) );
		echo ' ' . esc_html__( 'During a scan TowerHound downloads checksums of WordPress and of your plugins, and the originals of your themes, from WordPress.org. It also downloads the original of a file that you choose to replace.', 'towerhound' ) . '</p>';
		if ( ! in_array( RuleUpdates::state()['problem'], array( '', 'unreachable' ), true ) ) {
			echo '<p class="th-muted">' . esc_html__( 'The last signature update could not be used. TowerHound goes on with the set above and tries again in a few hours.', 'towerhound' ) . '</p>';
		}
		echo '</div></section>';

		Ui::save_bar();
		echo '</form>';
	}
}
