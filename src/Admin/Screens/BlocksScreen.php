<?php
/**
 * Blocked addresses view of the firewall tab.
 *
 * @package TowerHound
 */

namespace TowerHound\Admin\Screens;

use TowerHound\Admin\AdminPage;
use TowerHound\Admin\Format;
use TowerHound\Admin\Ui;
use TowerHound\Firewall\Blocks;
use TowerHound\Support\Ip;
use TowerHound\Support\Settings;

defined( 'ABSPATH' ) || exit;

/**
 * Form that blocks an address, the list of blocked addresses, and the buttons that other lists show for an address.
 */
final class BlocksScreen {

	const ROWS = 25;

	/**
	 * Prints the view.
	 */
	public static function render() {
		self::block_form();
		TrafficScreen::cache_note();
		self::blocks();
	}

	/**
	 * Prints the form that blocks an address or range.
	 */
	private static function block_form() {
		echo '<section class="th-card th-stack th-stack-16"><div><h2 class="th-h3">' . esc_html__( 'Block an address', 'towerhound' ) . '</h2><p class="th-muted" id="th-block-help">' . esc_html__( 'WordPress refuses every request from a blocked address. Always allowed addresses and logged-in administrators still get through.', 'towerhound' ) . '</p></div>';
		Ui::form( 'block_ip', 'towerhound_block_ip', array( 'from' => 'blocked' ), 'th-block-form' );
		echo '<div class="th-field"><label for="th-block-ip">' . esc_html__( 'IP address or CIDR range', 'towerhound' ) . '</label><input type="text" class="th-input th-input-text" id="th-block-ip" name="ip" required maxlength="49" autocomplete="off" autocapitalize="off" spellcheck="false" placeholder="203.0.113.7" aria-describedby="th-block-help"></div>';
		echo '<div class="th-field"><label for="th-block-duration">' . esc_html__( 'Duration', 'towerhound' ) . '</label><span class="th-select"><select id="th-block-duration" name="duration">';
		foreach ( self::durations() as $key => $label ) {
			echo '<option value="' . esc_attr( $key ) . '"' . selected( $key, 'day', false ) . '>' . esc_html( $label ) . '</option>';
		}
		echo '</select>';
		Ui::icon( 'down', 16 );
		echo '</span></div><button type="submit" class="th-btn th-btn-primary"';
		self::warn( __( 'Block this address?', 'towerhound' ) );
		echo '>' . esc_html__( 'Block address', 'towerhound' ) . '</button></form></section>';
	}

	/**
	 * Durations that can be chosen.
	 *
	 * @return string[]
	 */
	private static function durations() {
		return array(
			'hour'    => __( '1 hour', 'towerhound' ),
			'day'     => __( '24 hours', 'towerhound' ),
			'week'    => __( '7 days', 'towerhound' ),
			'forever' => __( 'Permanent', 'towerhound' ),
		);
	}

	/**
	 * Prints the blocked addresses.
	 */
	private static function blocks() {
		$search = AdminPage::arg( 's' );
		$show   = AdminPage::int_arg( 'show', self::ROWS );
		$blocks = Blocks::search( $search );
		$total  = count( $blocks );

		echo '<section class="th-card th-card-list" id="th-blocks"><div class="th-list-head"><h2 class="th-h3">' . esc_html__( 'Blocked addresses', 'towerhound' ) . '</h2>';
		if ( $total > 0 || '' !== $search ) {
			Ui::search(
				'th-search',
				__( 'Search by IP or range', 'towerhound' ),
				$search,
				array(
					'tab'  => 'firewall',
					'view' => 'blocked',
				)
			);
		}
		echo '</div>';
		if ( 0 === $total ) {
			if ( '' !== $search ) {
				Ui::nothing( __( 'No blocked addresses match', 'towerhound' ), __( 'Try part of an IP address, or a full address to find the range that contains it.', 'towerhound' ) );
			} else {
				Ui::nothing( __( 'No blocked addresses', 'towerhound' ), __( 'Block one above, or with the button next to a request under Activity and Live traffic.', 'towerhound' ) );
			}
			echo '</section>';
			return;
		}

		$allowed = (array) Settings::get( 'allowlist_ips' );
		echo '<table class="th-table th-table-blocks"><thead><tr><th scope="col">' . esc_html__( 'Address', 'towerhound' ) . '</th><th scope="col">' . esc_html__( 'Blocked', 'towerhound' ) . '</th><th scope="col">' . esc_html__( 'Until', 'towerhound' ) . '</th><th scope="col"><span class="screen-reader-text">' . esc_html__( 'Action', 'towerhound' ) . '</span></th></tr></thead><tbody>';
		foreach ( array_slice( $blocks, 0, $show, true ) as $range => $block ) {
			echo '<tr><td><span class="th-mono">' . esc_html( $range ) . '</span>';
			if ( Ip::is_inside( $range, $allowed ) ) {
				echo '<br><span class="th-muted">' . esc_html__( 'No effect, because it is always allowed', 'towerhound' ) . '</span>';
			}
			echo '</td><td class="th-date">' . esc_html( Format::when( (int) $block[0] ) ) . '</td><td>';
			if ( $block[1] > 0 ) {
				/* translators: before a date, on narrow screens that show no column titles. */
				echo '<span class="th-narrow">' . esc_html_x( 'Until', 'before a date', 'towerhound' ) . ' </span>' . esc_html( Format::when( (int) $block[1] ) );
			} else {
				esc_html_e( 'Permanent', 'towerhound' );
			}
			echo '</td><td class="th-end">';
			self::unblock_button( $range, 'blocked' );
			echo '</td></tr>';
		}
		echo '</tbody></table>';

		/* translators: 1: number of rows shown, 2: number of all rows. */
		$text = sprintf( __( 'Showing %1$s of %2$s.', 'towerhound' ), Format::number( min( $show, $total ) ), Format::number( $total ) );
		/* translators: %s: number of addresses. */
		$text .= ' ' . sprintf( __( 'Up to %s addresses and ranges can be blocked at the same time.', 'towerhound' ), Format::number( Blocks::MAX ) );
		echo '<div class="th-list-foot"><p>' . esc_html( $text ) . '</p>';
		if ( $total > $show ) {
			$url = AdminPage::url(
				'firewall',
				array(
					'view' => 'blocked',
					's'    => $search,
					'show' => $show + self::ROWS,
				)
			);
			echo '<div class="th-actions"><a class="th-btn th-btn-small" data-th-nav href="' . esc_url( $url ) . '">' . esc_html__( 'Show more', 'towerhound' ) . '</a></div>';
		}
		echo '</div></section>';
	}

	/**
	 * Prints what can be done about the address of a request: block it, or remove its block.
	 *
	 * @param string $ip   IP address or range.
	 * @param string $view View of the firewall tab that shows the button.
	 */
	public static function button( $ip, $view ) {
		if ( '' === $ip ) {
			return;
		}
		$range = Blocks::find( $ip );
		if ( Ip::is_inside( $ip, (array) Settings::get( 'allowlist_ips' ) ) ) {
			echo '<span class="th-muted">' . esc_html__( 'Allowed', 'towerhound' ) . '</span>';
		} elseif ( Ip::in_ranges( Ip::client( (string) Settings::get( 'ip_source' ) ), array( $ip ) ) ) {
			echo '<span class="th-muted">' . esc_html__( 'Your address', 'towerhound' ) . '</span>';
		} elseif ( '' === $range ) {
			$args = array(
				'ip'       => $ip,
				'duration' => 'day',
				'from'     => $view,
			);
			Ui::form( 'block_ip', 'towerhound_block_ip', $args );
			echo '<button type="submit" class="th-btn th-btn-small"';
			/* translators: %s: IP address. */
			self::warn( sprintf( __( 'Block %s?', 'towerhound' ), $ip ) );
			echo '>' . esc_html__( 'Block for 24 h', 'towerhound' ) . '<span class="screen-reader-text"> ' . esc_html( $ip ) . '</span></button></form>';
		} elseif ( false === strpos( $range, '/' ) ) {
			self::unblock_button( $range, $view );
		} else {
			// The button would unblock other addresses as well, so the range is shown first.
			$args = array(
				'view' => 'blocked',
				's'    => $range,
			);
			/* translators: %s: IP address range. */
			echo '<a class="th-link" href="' . esc_url( AdminPage::url( 'firewall', $args ) ) . '">' . esc_html( sprintf( __( 'Blocked with %s', 'towerhound' ), $range ) ) . '</a>';
		}
	}

	/**
	 * Prints the button that removes a block.
	 *
	 * @param string $range Blocked address or range.
	 * @param string $view  View of the firewall tab that shows the button.
	 */
	private static function unblock_button( $range, $view ) {
		$args = array(
			'ip'   => $range,
			'from' => $view,
		);
		Ui::form( 'unblock_ip', 'towerhound_unblock_' . $range, $args );
		echo '<button type="submit" class="th-btn th-btn-small">' . esc_html__( 'Unblock', 'towerhound' ) . '<span class="screen-reader-text"> ' . esc_html( $range ) . '</span></button></form>';
	}

	/**
	 * Prints the attributes that make a button ask first, if visitor addresses may be read from the wrong place.
	 *
	 * @param string $question Question.
	 */
	private static function warn( $question ) {
		$problem = self::source_problem();
		if ( '' !== $problem ) {
			echo ' data-th-confirm="' . esc_attr( $question ) . '" data-th-confirm-text="' . esc_attr( $problem ) . '" data-th-confirm-ok="' . esc_attr__( 'Block anyway', 'towerhound' ) . '"';
		}
	}

	/**
	 * Explains why the addresses of visitors are probably not right.
	 *
	 * @return string Empty when nothing is wrong.
	 */
	public static function source_problem() {
		switch ( Ip::source_problem( (string) Settings::get( 'ip_source' ), $_SERVER ) ) { // phpcs:ignore WordPress.Security.ValidatedSanitizedInput -- only valid IP addresses are used.
			case 'shared':
				return __( 'Your site seems to be behind a proxy, and TowerHound reads the address of the proxy instead of the visitor’s. Many visitors then share one address, and blocking it blocks all of them.', 'towerhound' );
			case 'unknown':
				return __( 'The selected header is not used, because this request was not sent by a proxy that TowerHound knows. If your site is behind a proxy with a public address, all visitors now share that address, and blocking it blocks all of them.', 'towerhound' );
			case 'missing':
				return __( 'The header that TowerHound should read the visitor’s address from is not sent to your site. Visitors can add it themselves, get around a block or make you block someone else.', 'towerhound' );
			default:
				return '';
		}
	}
}
