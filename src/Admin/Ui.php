<?php
/**
 * Building blocks of the admin screens.
 *
 * @package TowerHound
 */

namespace TowerHound\Admin;

use TowerHound\Connect\Connection;
use TowerHound\Support\Network;

defined( 'ABSPATH' ) || exit;

/**
 * Prints icons, labels and form controls. Every method escapes what it prints.
 */
final class Ui {

	/**
	 * Icon shapes on a 24 x 24 grid, drawn with the current text color.
	 */
	const ICONS = array(
		'home'     => '<path d="M3 11l9-7 9 7"/><path d="M5 10v10h14V10"/>',
		'search'   => '<circle cx="11" cy="11" r="7"/><path d="M20 20l-3.5-3.5"/>',
		'file'     => '<path d="M14 3H7a2 2 0 0 0-2 2v14a2 2 0 0 0 2 2h10a2 2 0 0 0 2-2V8z"/><path d="M14 3v5h5"/>',
		'wall'     => '<rect x="3" y="4" width="18" height="16" rx="1.5"/><path d="M3 9.3h18M3 14.6h18M9 4v5.3M15 9.3v5.3M9 14.6V20"/>',
		'shield'   => '<path d="M12 3l8 3v5c0 5-3.3 8.6-8 10-4.7-1.4-8-5-8-10V6z"/><path d="M8.5 12l2.5 2.5 4.5-5"/>',
		'gear'     => '<circle cx="12" cy="12" r="3"/><path d="M12 2v3M12 19v3M2 12h3M19 12h3M4.9 4.9l2.1 2.1M17 17l2.1 2.1M4.9 19.1L7 17M17 7l2.1-2.1"/>',
		'play'     => '<path d="M7 4l13 8-13 8z"/>',
		'stop'     => '<rect x="6" y="6" width="12" height="12" rx="1.5"/>',
		'clock'    => '<circle cx="12" cy="12" r="9"/><path d="M12 7v5l3 2"/>',
		'login'    => '<path d="M14 4h5a1 1 0 0 1 1 1v14a1 1 0 0 1-1 1h-5"/><path d="M4 12h11M11 8l4 4-4 4"/>',
		'right'    => '<path d="M9 6l6 6-6 6"/>',
		'down'     => '<path d="M6 9l6 6 6-6"/>',
		'close'    => '<path d="M6 6l12 12M18 6L6 18"/>',
		'check'    => '<path d="M5 12l5 5L20 7"/>',
		'ok'       => '<circle cx="12" cy="12" r="9"/><path d="M8 12l3 3 5-6"/>',
		'off'      => '<circle cx="12" cy="12" r="9"/><path d="M8 12h8"/>',
		'copy'     => '<rect x="9" y="9" width="11" height="11" rx="2"/><path d="M5 15V5a2 2 0 0 1 2-2h10"/>',
		'refresh'  => '<path d="M20 11a8 8 0 0 0-14.9-3M4 4v4h4"/><path d="M4 13a8 8 0 0 0 14.9 3M20 20v-4h-4"/>',
		'hide'     => '<path d="M3 3l18 18"/><path d="M10.6 6.1A9.8 9.8 0 0 1 12 6c6 0 10 6 10 6a17 17 0 0 1-3.2 3.7M6.6 6.6C3.9 8.3 2 12 2 12s4 6 10 6a9.4 9.4 0 0 0 4.3-1"/>',
		'folder'   => '<path d="M3 6a1 1 0 0 1 1-1h5l2 3h9a1 1 0 0 1 1 1v9a1 1 0 0 1-1 1H4a1 1 0 0 1-1-1z"/>',
		'high'     => '<path d="M8 3h8l5 5v8l-5 5H8l-5-5V8z"/><path d="M12 8v5M12 16h.01"/>',
		'medium'   => '<path d="M12 3l10 18H2z"/><path d="M12 10v5M12 18h.01"/>',
		'low'      => '<circle cx="12" cy="12" r="9"/><path d="M12 8v8M8.5 12.5L12 16l3.5-3.5"/>',
		'info'     => '<circle cx="12" cy="12" r="9"/><path d="M12 11v5M12 8h.01"/>',
		'added'    => '<path d="M12 5v14M5 12h14"/>',
		'modified' => '<path d="M4 20h4L19 9l-4-4L4 16z"/><path d="M13 7l4 4"/>',
		'deleted'  => '<path d="M5 12h14"/>',
	);

	/**
	 * Prints an icon. Icons are decoration: the text next to them carries the meaning.
	 *
	 * @param string $name   Icon name.
	 * @param int    $size   Width and height in pixels.
	 * @param string $stroke Line width.
	 */
	public static function icon( $name, $size = 18, $stroke = '1.8' ) {
		printf(
			'<svg class="th-icon th-icon-%1$s" viewBox="0 0 24 24" width="%2$d" height="%2$d" fill="none" stroke="currentColor" stroke-width="%3$s" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true" focusable="false">%4$s</svg>',
			esc_attr( $name ),
			(int) $size,
			esc_attr( $stroke ),
			self::ICONS[ $name ] // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- constant markup.
		);
	}

	/**
	 * Prints the TowerHound mark.
	 *
	 * @param int    $size  Width and height in pixels.
	 * @param string $bars  Color of the bars.
	 * @param string $eyes  Color of the two upper dots.
	 * @param string $feet  Color of the two lower dots.
	 */
	public static function mark( $size, $bars = '#0B1220', $eyes = '#F5B83D', $feet = '#1FA971' ) {
		printf(
			'<svg viewBox="0 0 64 64" width="%1$d" height="%1$d" aria-hidden="true" focusable="false"><g transform="translate(-3 1)"><g fill="%2$s"><rect x="22" y="8" width="18" height="6" rx="3"/><rect x="22" y="16" width="24" height="6" rx="3"/><rect x="22" y="24" width="34" height="6" rx="3"/><rect x="22" y="32" width="36" height="6" rx="3"/><rect x="22" y="40" width="20" height="6" rx="3"/><rect x="22" y="48" width="14" height="6" rx="3"/></g><circle cx="40" cy="19" r="1.7" fill="%3$s"/><circle cx="54.5" cy="35" r="2" fill="%3$s"/><circle cx="26" cy="43" r="1.3" fill="%4$s"/><circle cx="26" cy="51" r="1.3" fill="%4$s"/><rect x="12" y="13" width="8" height="30" rx="4" fill="#F5B83D"/></g></svg>',
			(int) $size,
			esc_attr( $bars ),
			esc_attr( $eyes ),
			esc_attr( $feet )
		);
	}

	/**
	 * Prints a label with color, icon and text.
	 *
	 * @param string $kind Icon name and color: high, medium, low, info, added, modified, deleted, ok or off.
	 * @param string $text Text.
	 */
	public static function pill( $kind, $text ) {
		echo '<span class="th-pill th-pill-' . esc_attr( $kind ) . '">';
		self::icon( $kind, 14, '2' );
		echo esc_html( $text ) . '</span>';
	}

	/**
	 * Prints a severity label.
	 *
	 * @param string $severity Severity.
	 */
	public static function severity( $severity ) {
		self::pill( self::severity_group( $severity ), Labels::severity( $severity ) );
	}

	/**
	 * Severity as shown in the admin: "critical" belongs to "high".
	 *
	 * @param string $severity Severity.
	 * @return string
	 */
	public static function severity_group( $severity ) {
		return 'critical' === $severity ? 'high' : $severity;
	}

	/**
	 * Prints a path with the file name emphasized.
	 *
	 * @param string $path Stored path.
	 */
	public static function path( $path ) {
		$cut = strrpos( $path, '/' );
		$cut = false === $cut ? 0 : $cut + 1;
		echo '<span class="th-path"><span class="th-dir">' . esc_html( substr( $path, 0, $cut ) ) . '</span><span class="th-file">' . esc_html( substr( $path, $cut ) ) . '</span></span>';
	}

	/**
	 * Prints a filter link that looks like a chip.
	 *
	 * @param string $url    URL.
	 * @param string $text   Text.
	 * @param int    $count  Number behind the text.
	 * @param bool   $active Whether this filter is active.
	 * @param string $icon   Icon name, empty for none.
	 */
	public static function chip( $url, $text, $count, $active, $icon = '' ) {
		echo '<a class="th-chip" data-th-nav href="' . esc_url( $url ) . '"' . ( $active ? ' aria-current="true"' : '' ) . '>';
		if ( '' !== $icon ) {
			echo '<span class="th-tone-' . esc_attr( $icon ) . '">';
			self::icon( $icon, 15, '2' );
			echo '</span>';
		}
		echo esc_html( $text ) . '<span class="th-chip-count">' . esc_html( Format::number( $count ) ) . '</span></a>';
	}

	/**
	 * Prints a search field that filters the current tab.
	 *
	 * @param string   $id    Field ID.
	 * @param string   $label Label and placeholder.
	 * @param string   $value Current value.
	 * @param string[] $args  Other query arguments to keep.
	 */
	public static function search( $id, $label, $value, array $args ) {
		echo '<form method="get" class="th-search" role="search" data-th-search action="' . esc_url( Network::admin_url( 'admin.php' ) ) . '">';
		foreach ( array_merge( array( 'page' => AdminPage::SLUG ), $args ) as $name => $arg ) {
			echo '<input type="hidden" name="' . esc_attr( $name ) . '" value="' . esc_attr( $arg ) . '">';
		}
		self::icon( 'search', 16 );
		printf(
			'<input type="search" id="%1$s" name="s" value="%2$s" aria-label="%3$s" placeholder="%3$s" autocomplete="off">',
			esc_attr( $id ),
			esc_attr( $value ),
			esc_attr( $label )
		);
		echo '</form>';
	}

	/**
	 * Opens a form for an action that is handled by admin-post.php.
	 *
	 * @param string $action Action without the plugin prefix.
	 * @param string $nonce  Nonce action.
	 * @param array  $fields Hidden fields.
	 * @param string $css    CSS class.
	 */
	public static function form( $action, $nonce, array $fields = array(), $css = 'th-inline-form' ) {
		echo '<form method="post" class="' . esc_attr( $css ) . '" action="' . esc_url( Network::handler_url( 'admin-post.php' ) ) . '">';
		echo '<input type="hidden" name="action" value="' . esc_attr( 'towerhound_' . $action ) . '">';
		foreach ( $fields as $name => $value ) {
			echo '<input type="hidden" name="' . esc_attr( $name ) . '" value="' . esc_attr( $value ) . '">';
		}
		wp_nonce_field( $nonce, '_wpnonce', false );
	}

	/**
	 * Prints a switch. The row() around it provides title and explanation.
	 *
	 * @param string $name    Field name.
	 * @param bool   $checked Whether it is on.
	 */
	public static function toggle( $name, $checked ) {
		printf(
			'<label class="th-switch"><input type="checkbox" role="switch" id="th-%1$s" name="%1$s" value="1" aria-labelledby="th-%1$s-title" aria-describedby="th-%1$s-help"%2$s><span class="th-switch-track" aria-hidden="true"></span><span class="th-switch-on" aria-hidden="true">%3$s</span><span class="th-switch-off" aria-hidden="true">%4$s</span></label>',
			esc_attr( $name ),
			checked( (bool) $checked, true, false ),
			esc_html__( 'On', 'towerhound' ),
			esc_html__( 'Off', 'towerhound' )
		);
	}

	/**
	 * Prints a number field.
	 *
	 * @param string $name  Field name.
	 * @param int    $value Value.
	 * @param int    $min   Minimum.
	 * @param int    $max   Maximum.
	 * @param string $label Accessible name.
	 */
	public static function number( $name, $value, $min, $max, $label ) {
		printf(
			'<input type="number" class="th-input th-input-number" id="th-%1$s" name="%1$s" value="%2$d" min="%3$d" max="%4$d" required aria-label="%5$s">',
			esc_attr( $name ),
			(int) $value,
			(int) $min,
			(int) $max,
			esc_attr( $label )
		);
	}

	/**
	 * Opens a row of a settings form: title and explanation on the left, the field follows on the right.
	 *
	 * @param string $name  Name of the field. The IDs of title and explanation are derived from it.
	 * @param string $title Title.
	 * @param string $help  Explanation.
	 * @param bool   $label Whether the title is a label for the field. A switch refers to the title by ID instead.
	 * @param string $risk  What may stop working, empty for nothing to say.
	 */
	public static function row( $name, $title, $help, $label = true, $risk = '' ) {
		echo '<div class="th-row"><div class="th-row-text">';
		if ( $label ) {
			echo '<label class="th-row-title" for="' . esc_attr( 'th-' . $name ) . '">' . esc_html( $title ) . '</label>';
		} else {
			echo '<span class="th-row-title" id="' . esc_attr( 'th-' . $name . '-title' ) . '">' . esc_html( $title ) . '</span>';
		}
		if ( '' === $risk ) {
			echo '<p class="th-muted" id="' . esc_attr( 'th-' . $name . '-help' ) . '">' . esc_html( $help ) . '</p>';
		} else {
			echo '<div class="th-row-help" id="' . esc_attr( 'th-' . $name . '-help' ) . '"><p class="th-muted">' . esc_html( $help ) . '</p>';
			self::risk( $risk );
			echo '</div>';
		}
		echo '</div><div class="th-row-field">';
	}

	/**
	 * Prints what may stop working with a setting.
	 *
	 * @param string $text Text.
	 */
	public static function risk( $text ) {
		echo '<p class="th-muted th-risk"><b>' . esc_html__( 'What can break:', 'towerhound' ) . '</b> ' . esc_html( $text ) . '</p>';
	}

	/**
	 * Closes a row opened with row().
	 */
	public static function row_end() {
		echo '</div></div>';
	}

	/**
	 * Prints a message box.
	 *
	 * @param string $icon Icon name.
	 * @param string $text Text; line breaks are kept.
	 */
	public static function note( $icon, $text ) {
		echo '<div class="th-note">';
		self::icon( $icon, 20 );
		echo '<p>' . nl2br( esc_html( $text ) ) . '</p></div>';
	}

	/**
	 * Prints a card for a list that has nothing to show.
	 *
	 * @param string $title Title.
	 * @param string $text  Text, may be empty.
	 */
	public static function nothing( $title, $text = '' ) {
		echo '<div class="th-empty"><h2 class="th-h2">' . esc_html( $title ) . '</h2>';
		if ( '' !== $text ) {
			echo '<p class="th-muted">' . esc_html( $text ) . '</p>';
		}
		echo '</div>';
	}

	/**
	 * Prints the button that starts a scan, or the way to a key when the site has none.
	 *
	 * @param string $text Text.
	 */
	public static function scan_button( $text ) {
		if ( ! Connection::can_scan() ) {
			echo '<a class="th-btn th-btn-primary" href="' . esc_url( AdminPage::url() ) . '">' . esc_html__( 'Connect this site to scan', 'towerhound' ) . '</a>';
			return;
		}
		self::form( 'scan_start', 'towerhound_scan_start' );
		echo '<button type="submit" class="th-btn th-btn-primary">' . esc_html( $text ) . '</button></form>';
	}

	/**
	 * Prints the bar that saves a settings form. It stays at the bottom of the screen.
	 *
	 * @param string $attributes More attributes for the button, escaped.
	 */
	public static function save_bar( $attributes = '' ) {
		echo '<div class="th-savebar"><p class="th-muted" role="status" data-th-dirty="' . esc_attr__( 'You have unsaved changes', 'towerhound' ) . '">' . esc_html__( 'No unsaved changes', 'towerhound' ) . '</p>';
		echo '<button type="submit" class="th-btn th-btn-primary"' . $attributes . '>' . esc_html__( 'Save settings', 'towerhound' ) . '</button></div>'; // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- escaped by the caller.
	}

	/**
	 * Prints blocked requests per hour as bars.
	 *
	 * @param int[] $bars  Requests per hour, oldest first.
	 * @param int   $since Unix time of the first hour.
	 * @param int   $height Height of the tallest bar in pixels.
	 */
	public static function hourly_chart( array $bars, $since, $height ) {
		$max = max( 1, max( $bars ) );
		$sum = array_sum( $bars );
		/* translators: 1: number of blocked requests, 2: highest number in one hour. */
		$text = 0 === $sum ? __( 'No blocked requests in the last 24 hours', 'towerhound' ) : sprintf( __( 'Blocked requests per hour over the last 24 hours, %1$s in total, at most %2$s in one hour', 'towerhound' ), Format::number( $sum ), Format::number( $max ) );
		echo '<div class="th-chart"><div class="th-bars" role="img" aria-label="' . esc_attr( $text ) . '" style="height:' . (int) $height . 'px">';
		foreach ( $bars as $i => $count ) {
			$bar = $count > 0 ? max( 3, (int) round( $height * $count / $max ) ) : 2;
			/* translators: 1: hour of the day, 2: number of requests. */
			$tip = sprintf( __( '%1$s: %2$s', 'towerhound' ), Format::hour( $since + $i * HOUR_IN_SECONDS ), Format::number( $count ) );
			echo '<span' . ( $count > 0 ? ' class="is-hit"' : '' ) . ' style="height:' . (int) $bar . 'px" title="' . esc_attr( $tip ) . '"></span>';
		}
		$middle = (int) floor( count( $bars ) / 2 );
		/* translators: %s: hour of the day, e.g. "3 pm". */
		$first = Format::day_offset( $since ) < 0 ? sprintf( __( '%s yesterday', 'towerhound' ), Format::hour( $since ) ) : Format::hour( $since );
		echo '</div><div class="th-axis"><span>' . esc_html( $first ) . '</span><span>' . esc_html( Format::hour( $since + $middle * HOUR_IN_SECONDS ) ) . '</span><span>' . esc_html__( 'Now', 'towerhound' ) . '</span></div></div>';
	}
}
