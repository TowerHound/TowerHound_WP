<?php
/**
 * Quarantine: files that can be put back.
 *
 * @package TowerHound
 */

namespace TowerHound\Admin\Screens;

use TowerHound\Admin\AdminPage;
use TowerHound\Admin\Confirm;
use TowerHound\Admin\Format;
use TowerHound\Admin\Labels;
use TowerHound\Admin\Ui;
use TowerHound\Repair\Repairs;

defined( 'ABSPATH' ) || exit;

/**
 * View of the scan results tab with quarantined and replaced files.
 */
final class QuarantineScreen {

	const ROWS = 25;

	/**
	 * Prints the view.
	 */
	public static function render() {
		Repairs::settle();
		echo '<div class="th-page-head"><div><h1 class="th-h1-page">' . esc_html__( 'Quarantine', 'towerhound' ) . '</h1><p class="th-muted">' . esc_html__( 'Files you moved to quarantine, and earlier versions of files you replaced. They are stored in a form that cannot run.', 'towerhound' ) . '</p></div><a class="th-link" data-th-nav href="' . esc_url( AdminPage::url( 'findings', array( 'view' => 'list' ) ) ) . '">' . esc_html__( 'Back to the findings', 'towerhound' ) . '</a></div>';

		$item = Repairs::get( AdminPage::int_arg( 'item' ) );
		if ( $item ) {
			self::confirm( $item );
		}

		$show  = AdminPage::int_arg( 'show', self::ROWS );
		$total = Repairs::count();
		echo '<section class="th-card th-card-list">';
		if ( 0 === $total ) {
			Ui::nothing( __( 'Quarantine is empty', 'towerhound' ), __( 'Open a finding and choose “Fix this file” to move its file here.', 'towerhound' ) );
			echo '</section>';
			return;
		}
		$rows = Repairs::all( $show );
		echo '<table class="th-table th-table-quarantine"><thead><tr><th scope="col">' . esc_html__( 'File', 'towerhound' ) . '</th><th scope="col">' . esc_html__( 'What was done', 'towerhound' ) . '</th><th scope="col">' . esc_html__( 'When', 'towerhound' ) . '</th><th scope="col"><span class="screen-reader-text">' . esc_html__( 'Action', 'towerhound' ) . '</span></th></tr></thead><tbody>';
		foreach ( $rows as $row ) {
			$user = get_userdata( (int) $row['user_id'] );
			echo '<tr' . ( $item && $item['id'] === $row['id'] ? ' class="is-selected"' : '' ) . '><td><b>' . esc_html( Labels::finding( $row['rule_id'] ) ) . '</b>';
			Ui::path( $row['path'] );
			echo '</td><td>' . ( Repairs::REPLACE === $row['kind'] ? esc_html__( 'Replaced with the original', 'towerhound' ) : esc_html__( 'Moved to quarantine', 'towerhound' ) );
			if ( $user ) {
				/* translators: %s: name of a user. */
				echo '<br><span class="th-muted">' . esc_html( sprintf( __( 'by %s', 'towerhound' ), $user->display_name ) ) . '</span>';
			} elseif ( 0 === (int) $row['user_id'] ) {
				echo '<br><span class="th-muted">' . esc_html__( 'from the TowerHound panel', 'towerhound' ) . '</span>';
			}
			$args = array(
				'view' => 'quarantine',
				'item' => $row['id'],
				'show' => $show > self::ROWS ? $show : '',
			);
			echo '</td><td class="th-date">' . esc_html( Format::when( (int) $row['created_at'] ) ) . '</td><td class="th-end"><a class="th-btn th-btn-small" data-th-nav href="' . esc_url( AdminPage::url( 'findings', $args ) ) . '">' . esc_html__( 'Put back', 'towerhound' ) . '<span class="screen-reader-text"> ' . esc_html( $row['path'] ) . '</span></a></td></tr>';
		}
		echo '</tbody></table>';
		/* translators: 1: number of rows shown, 2: number of all rows. */
		echo '<div class="th-list-foot"><p>' . esc_html( sprintf( __( 'Showing %1$s of %2$s', 'towerhound' ), Format::number( count( $rows ) ), Format::number( $total ) ) ) . '</p>';
		if ( $total > $show ) {
			$args = array(
				'view' => 'quarantine',
				'show' => $show + self::ROWS,
			);
			echo '<a class="th-btn th-btn-small" data-th-nav href="' . esc_url( AdminPage::url( 'findings', $args ) ) . '">' . esc_html__( 'Show more', 'towerhound' ) . '</a>';
		}
		echo '</div></section>';
	}

	/**
	 * Prints the form that puts a file back.
	 *
	 * @param array $item Row.
	 */
	private static function confirm( array $item ) {
		$text = Repairs::REPLACE === $item['kind']
			? __( 'The earlier version takes the place of the original from WordPress.org. If it was malicious, it can run again.', 'towerhound' )
			: __( 'The file goes back to where it was, with the same content and permissions. If it is malicious, it can run again.', 'towerhound' );
		echo '<section class="th-card th-stack th-stack-16" aria-labelledby="th-restore-title"><div><h2 class="th-h3" id="th-restore-title">' . esc_html__( 'Put this file back?', 'towerhound' ) . '</h2>';
		Ui::path( $item['path'] );
		echo '</div>';
		Ui::note( 'medium', $text );
		Ui::form( 'restore_file', 'towerhound_restore_' . $item['id'], array( 'id' => (int) $item['id'] ), 'th-fix-form' );
		Confirm::field();
		echo '<div class="th-actions"><button type="submit" class="th-btn th-btn-primary">' . esc_html__( 'Put back', 'towerhound' ) . '</button><a class="th-btn" data-th-nav href="' . esc_url( AdminPage::url( 'findings', array( 'view' => 'quarantine' ) ) ) . '">' . esc_html__( 'Cancel', 'towerhound' ) . '</a></div></form></section>';
	}
}
