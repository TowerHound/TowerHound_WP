<?php
/**
 * Live traffic view of the firewall tab.
 *
 * @package TowerHound
 */

namespace TowerHound\Admin\Screens;

use TowerHound\Admin\Format;
use TowerHound\Admin\Ui;
use TowerHound\Firewall\Traffic;

defined( 'ABSPATH' ) || exit;

/**
 * Requests as they arrive. admin.js asks for new rows for as long as the view is open, which keeps the recording going.
 */
final class TrafficScreen {

	const ROWS = 50;

	/**
	 * Prints the view and starts the recording.
	 */
	public static function render() {
		Traffic::watch();
		$rows = Traffic::latest( 0, self::ROWS );

		self::cache_note();
		echo '<section class="th-card th-card-list" id="th-traffic" data-th-traffic="' . (int) self::last_id( $rows, 0 ) . '"><div class="th-list-head"><h2 class="th-h3">' . esc_html__( 'Live traffic', 'towerhound' ) . '</h2><div class="th-actions">';
		echo '<button type="button" class="th-btn th-btn-small" data-th-traffic-show hidden></button>';
		echo '<span class="th-recording" role="status" data-th-traffic-status>' . esc_html__( 'Recording', 'towerhound' ) . '</span>';
		echo '<button type="button" class="th-btn th-btn-small" data-th-traffic-pause hidden>' . esc_html__( 'Pause', 'towerhound' ) . '</button></div></div>';
		echo '<p class="th-pad" data-th-traffic-reload>' . esc_html__( 'Reload the page to see new requests.', 'towerhound' ) . '</p>'; // Hidden by admin.js.

		echo '<div data-th-traffic-empty' . ( $rows ? ' hidden' : '' ) . '>';
		Ui::nothing( __( 'Waiting for requests', 'towerhound' ), __( 'Requests appear here a few seconds after they arrive. Open your site in another window to try it.', 'towerhound' ) );
		echo '</div><table class="th-table th-table-traffic"' . ( $rows ? '' : ' hidden' ) . '><thead><tr><th scope="col">' . esc_html__( 'Time', 'towerhound' ) . '</th><th scope="col">' . esc_html__( 'IP address', 'towerhound' ) . '</th><th scope="col">' . esc_html__( 'Request', 'towerhound' ) . '</th><th scope="col">' . esc_html__( 'Answer', 'towerhound' ) . '</th><th scope="col"><span class="screen-reader-text">' . esc_html__( 'Action', 'towerhound' ) . '</span></th></tr></thead><tbody>';
		self::rows( $rows );
		echo '</tbody></table>';
		echo '<div class="th-list-foot"><p>' . esc_html__( 'Requests are recorded only while this page is open and visible. The recording stops at most 2 minutes after you leave or pause it, and every request is deleted within 48 hours. Query strings, form fields and cookies are never recorded.', 'towerhound' ) . '</p></div></section>';
	}

	/**
	 * Rows that arrived since the last question of admin.js.
	 *
	 * @param int $after Highest ID that the page has.
	 * @return array {last: int, rows: string}
	 */
	public static function news( $after ) {
		Traffic::watch();
		$rows = Traffic::latest( $after, self::ROWS );
		ob_start();
		self::rows( $rows );
		return array(
			'last' => self::last_id( $rows, $after ),
			'rows' => (string) ob_get_clean(),
		);
	}

	/**
	 * Says which requests TowerHound does not get to see.
	 */
	public static function cache_note() {
		Ui::note( 'info', __( 'Pages that come from a cache never reach WordPress. Requests answered by a page cache or by Cloudflare’s cache are not listed under Live traffic, and TowerHound cannot block them. To shut an address out completely, block it at Cloudflare or in the server’s firewall as well.', 'towerhound' ) );
	}

	/**
	 * Highest ID of a list that starts with the newest request.
	 *
	 * @param array[] $rows     Requests.
	 * @param int     $fallback Value for an empty list.
	 * @return int
	 */
	private static function last_id( array $rows, $fallback ) {
		return $rows ? (int) $rows[0]['id'] : (int) $fallback;
	}

	/**
	 * Prints table rows. Everything in them was sent by the visitor.
	 *
	 * @param array[] $rows Requests.
	 */
	private static function rows( array $rows ) {
		foreach ( $rows as $row ) {
			$time = (int) $row['created_at'];
			echo '<tr><td class="th-date"><time title="' . esc_attr( Format::full( $time ) ) . '">' . esc_html( 0 === Format::day_offset( $time ) ? Format::date( 'H:i:s', $time ) : Format::when( $time ) ) . '</time></td>';
			echo '<td><span class="th-mono">' . esc_html( $row['ip'] ) . '</span></td>';
			echo '<td><span class="th-mono th-mono-muted">' . esc_html( trim( $row['method'] . ' ' . $row['path'] ) ) . '</span>';
			if ( '' !== $row['user_agent'] ) {
				echo '<details class="th-reason" id="' . esc_attr( 'th-traffic-' . $row['id'] ) . '"><summary class="th-muted">' . esc_html__( 'Browser', 'towerhound' );
				Ui::icon( 'down', 14 );
				echo '</summary><p class="th-mono">' . esc_html( $row['user_agent'] ) . '</p></details>';
			}
			echo '</td><td>';
			if ( $row['blocked'] ) {
				Ui::pill( 'high', __( 'Blocked', 'towerhound' ) );
			} else {
				echo '<span class="th-mono">' . (int) $row['status'] . '</span>';
			}
			echo '</td><td class="th-end">';
			BlocksScreen::button( $row['ip'], 'live' );
			echo '</td></tr>';
		}
	}
}
