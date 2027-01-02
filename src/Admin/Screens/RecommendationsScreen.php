<?php
/**
 * View of the security tweaks tab with settings that are worth correcting.
 *
 * @package TowerHound
 */

namespace TowerHound\Admin\Screens;

use TowerHound\Admin\AdminPage;
use TowerHound\Admin\Format;
use TowerHound\Admin\Ui;
use TowerHound\Tweaks\Recommendations;

defined( 'ABSPATH' ) || exit;

/**
 * Says for every setting how it is, what can happen and what to do. There is nothing to switch here: the administrator makes the
 * change where the setting is.
 */
final class RecommendationsScreen {

	const VIEW = 'recommendations';

	/**
	 * Address of the view.
	 *
	 * @return string
	 */
	public static function url() {
		return AdminPage::url( 'tweaks', array( 'view' => self::VIEW ) );
	}

	/**
	 * Prints the view.
	 */
	public static function render() {
		$items = Recommendations::all( true );
		$open  = array_filter( $items, array( Recommendations::class, 'is_open' ) );

		echo '<div class="th-page-head"><div><h1 class="th-h1-page">' . esc_html__( 'Recommendations', 'towerhound' ) . '</h1><p class="th-muted">' . esc_html__( 'Settings of WordPress and your server that are risky and easy to correct. TowerHound only looks at them and changes none. You see here how they are right now, and nothing of it is sent.', 'towerhound' ) . '</p></div>';
		/* translators: %s: number of settings. */
		Ui::pill( $open ? reset( $open )['level'] : 'ok', $open ? sprintf( _n( '%s to correct', '%s to correct', count( $open ), 'towerhound' ), Format::number( count( $open ) ) ) : __( 'Nothing to correct', 'towerhound' ) );
		echo '</div>';
		TweaksScreen::subnav( self::VIEW );

		foreach ( $open as $name => $item ) {
			self::card( $name, $item );
		}
		self::fine( array_diff_key( $items, $open ) );
	}

	/**
	 * Prints one recommendation.
	 *
	 * @param string $name Name.
	 * @param array  $item See Recommendations::all().
	 */
	private static function card( $name, array $item ) {
		$facts = array(
			__( 'Now', 'towerhound' )        => $item['now'],
			__( 'Risk', 'towerhound' )       => $item['risk'],
			__( 'What to do', 'towerhound' ) => $item['fix'],
		);
		echo '<section class="th-card th-stack th-stack-16 th-recommendation" id="' . esc_attr( 'th-advice-' . $name ) . '" aria-labelledby="' . esc_attr( 'th-advice-' . $name . '-title' ) . '"><div class="th-card-head"><h2 class="th-h3" id="' . esc_attr( 'th-advice-' . $name . '-title' ) . '">' . esc_html( $item['title'] ) . '</h2>';
		Ui::severity( $item['level'] );
		echo '</div><dl>';
		foreach ( $facts as $label => $text ) {
			echo '<div><dt>' . esc_html( $label ) . '</dt><dd>' . esc_html( $text ) . '</dd></div>';
		}
		echo '</dl>';
		if ( $item['link'] ) {
			echo '<div class="th-actions"><a class="th-btn" href="' . esc_url( $item['link'][1] ) . '">' . esc_html( $item['link'][0] ) . '</a></div>';
		}
		echo '</section>';
	}

	/**
	 * Prints what is fine.
	 *
	 * @param array[] $items See Recommendations::all().
	 */
	private static function fine( array $items ) {
		if ( ! $items ) {
			return;
		}
		echo '<section class="th-card th-stack th-stack-16"><h2 class="th-h3">' . esc_html__( 'Nothing to do here', 'towerhound' ) . '</h2><ul class="th-records">';
		foreach ( $items as $item ) {
			echo '<li><b>' . esc_html( $item['title'] ) . '</b><span class="th-muted">' . esc_html( $item['now'] ) . '</span></li>';
		}
		echo '</ul></section>';
	}
}
