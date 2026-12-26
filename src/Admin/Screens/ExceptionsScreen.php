<?php
/**
 * Exceptions view of the firewall tab.
 *
 * @package TowerHound
 */

namespace TowerHound\Admin\Screens;

use TowerHound\Admin\AdminPage;
use TowerHound\Admin\Format;
use TowerHound\Admin\Labels;
use TowerHound\Admin\Ui;
use TowerHound\Firewall\Exceptions;

defined( 'ABSPATH' ) || exit;

/**
 * The list of exceptions, and the button that the log shows for a request.
 */
final class ExceptionsScreen {

	/**
	 * Prints the view.
	 */
	public static function render() {
		$list = Exceptions::all();

		echo '<section class="th-card th-card-list" id="th-exceptions"><div class="th-list-head"><div><h2 class="th-h3">' . esc_html__( 'Exceptions', 'towerhound' ) . '</h2><p class="th-muted">' . esc_html__( 'Each one turns off a single rule for one part of the requests to one path. Everything else is still checked.', 'towerhound' ) . '</p></div></div>';
		if ( empty( $list ) ) {
			Ui::nothing( __( 'No exceptions', 'towerhound' ), __( 'If the firewall stops a harmless request, add an exception with the button next to it under Activity.', 'towerhound' ) );
			echo '</section>';
			return;
		}

		echo '<table class="th-table th-table-exceptions"><thead><tr><th scope="col">' . esc_html__( 'Rule', 'towerhound' ) . '</th><th scope="col">' . esc_html__( 'Not checked', 'towerhound' ) . '</th><th scope="col">' . esc_html__( 'Path', 'towerhound' ) . '</th><th scope="col">' . esc_html__( 'Added', 'towerhound' ) . '</th><th scope="col"><span class="screen-reader-text">' . esc_html__( 'Action', 'towerhound' ) . '</span></th></tr></thead><tbody>';
		foreach ( $list as $key => $item ) {
			echo '<tr><td>' . esc_html( Labels::firewall_category( $item['category'] ) ) . '<br><span class="th-mono th-mono-muted">' . esc_html( $item['rule_id'] ) . '</span></td>';
			echo '<td>' . esc_html( Labels::location( $item['location'] ) ) . '</td><td><span class="th-mono">' . esc_html( Labels::destination( $item['path'], $item['target'] ) ) . '</span></td>';
			echo '<td class="th-date">' . esc_html( Format::when( (int) $item['created_at'] ) ) . '</td><td class="th-end">';
			Ui::form( 'remove_exception', 'towerhound_remove_exception_' . $key, array( 'key' => $key ) );
			echo '<button type="submit" class="th-btn th-btn-small">' . esc_html__( 'Remove', 'towerhound' ) . '<span class="screen-reader-text"> ' . esc_html( $item['rule_id'] . ', ' . $item['path'] ) . '</span></button></form></td></tr>';
		}
		echo '</tbody></table>';
		/* translators: %s: number of exceptions. */
		echo '<div class="th-list-foot"><p>' . esc_html( sprintf( __( 'There can be up to %s exceptions.', 'towerhound' ), Format::number( Exceptions::MAX ) ) ) . '</p></div></section>';
	}

	/**
	 * Prints the button that makes an exception from a log entry, or the way to the exception that covers it already.
	 *
	 * @param array   $row        Log entry.
	 * @param array[] $exceptions Exceptions, see Exceptions::all().
	 */
	public static function button( array $row, array $exceptions ) {
		$item = Exceptions::from_entry( $row );
		if ( null === $item ) {
			return;
		}
		if ( isset( $exceptions[ Exceptions::key( $item ) ] ) ) {
			echo '<a class="th-link" href="' . esc_url( AdminPage::url( 'firewall', array( 'view' => 'exceptions' ) ) ) . '">' . esc_html__( 'Exception added', 'towerhound' ) . '</a>';
			return;
		}
		/* translators: 1: rule ID, 2: part of a request, e.g. Form field “comment”, 3: path. */
		$text = sprintf( __( 'The rule %1$s will no longer check this part of the requests to %3$s: %2$s. This applies to all visitors, so only do it if the request was harmless. Other rules, fields and paths are not affected. Pages and forms that share this path, for example /?page_id=1 and /?page_id=2, share the exception.', 'towerhound' ), $item['rule_id'], Labels::location( $item['location'] ), Labels::destination( $item['path'], $item['target'] ) );
		Ui::form( 'add_exception', 'towerhound_add_exception_' . $row['id'], array( 'id' => $row['id'] ) );
		echo '<button type="submit" class="th-btn th-btn-small" data-th-confirm="' . esc_attr__( 'Add an exception?', 'towerhound' ) . '" data-th-confirm-text="' . esc_attr( $text ) . '" data-th-confirm-ok="' . esc_attr__( 'Add exception', 'towerhound' ) . '">' . esc_html__( 'Add exception', 'towerhound' ) . '</button></form>';
	}
}
