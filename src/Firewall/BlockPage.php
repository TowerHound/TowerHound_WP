<?php
/**
 * The page that a visitor sees instead of the site when the firewall refuses a request.
 *
 * @package TowerHound
 */

namespace TowerHound\Firewall;

if ( ! defined( 'TOWERHOUND_EARLY' ) ) {
	defined( 'ABSPATH' ) || exit;
}

/**
 * Builds the page for Firewall\Firewall and for Early\Guard, which has no WordPress. So nothing here may call WordPress,
 * except for translated().
 *
 * The page is complete in itself: it loads no styles, fonts, pictures or scripts, because the request for them could be refused
 * as well. It does not name or link to TowerHound, because plugins may show credits to visitors only if the owner of the site
 * agreed to that. The source of the country data is linked, because its licence wants that; the setting says so.
 */
final class BlockPage {

	/** Shapes on a 24 x 24 grid, one for each reason. */
	const ICONS = array(
		'attack'  => '<path d="M12 3l8 3v6c0 4.6-3.3 7.8-8 9-4.7-1.2-8-4.4-8-9V6z"/><path d="M9.5 9.5l5 5M14.5 9.5l-5 5"/>',
		'address' => '<circle cx="12" cy="12" r="9"/><path d="M5.7 5.7l12.6 12.6"/>',
		'listed'  => '<circle cx="12" cy="12" r="9"/><path d="M5.7 5.7l12.6 12.6"/>',
		'country' => '<circle cx="12" cy="12" r="9"/><path d="M3 12h18M12 3c2.5 2.6 3.7 5.6 3.7 9s-1.2 6.4-3.7 9c-2.5-2.6-3.7-5.6-3.7-9s1.2-6.4 3.7-9z"/>',
		'rate'    => '<circle cx="12" cy="12" r="9"/><path d="M12 7v5l3 2"/>',
	);

	/** The colors are those of the admin screens, see assets/admin.css. */
	const STYLE = '*{box-sizing:border-box;margin:0}'
		. 'html{color-scheme:light;-webkit-text-size-adjust:100%}'
		. 'body{display:flex;min-height:100vh;padding:24px 16px;background:#eef1f5;color:#0b1220;font:1rem/1.6 Inter,system-ui,-apple-system,"Segoe UI",Roboto,"Helvetica Neue",Arial,sans-serif;overflow-wrap:anywhere}'
		. 'main{display:flex;width:100%;max-width:760px;margin:auto;overflow:hidden;border:1px solid #d5dce6;border-radius:12px;background:#fff;box-shadow:0 12px 32px rgba(11,18,32,.08)}'
		. '.side{display:flex;flex:0 0 208px;flex-direction:column;justify-content:space-between;gap:24px;padding:40px 32px;background:#0b1220;color:#fff}'
		. '.side svg{display:block;width:56px;height:56px;margin-inline-start:-6px;color:#f5b83d}'
		. '.code{padding-inline-start:16px;border-inline-start:6px solid #f5b83d;font-size:.875rem;line-height:1.4;color:#c3ccd9}'
		. '.code b{display:block;font-size:2.5rem;font-weight:700;line-height:1.1;color:#fff}'
		. '.text{flex:1;min-width:0;padding:40px}'
		. '.site{margin-bottom:24px;padding-bottom:16px;border-bottom:1px solid #e3e8ef;font-weight:600}'
		. 'h1{margin-bottom:12px;font-size:1.75rem;font-weight:700;line-height:1.25;letter-spacing:-.01em}'
		. 'h2{margin:28px 0 4px;font-size:1rem;font-weight:600}'
		. '.text p{color:#3a475c}.text .site{color:#0b1220}'
		. '.text .time{margin-top:32px;font-size:.875rem;color:#5b6b82}.time a{color:inherit}.time a:focus-visible{outline:2px solid #0b1220;outline-offset:2px}'
		. '@media(max-width:640px){main{flex-direction:column}.side{flex:none;flex-direction:row;align-items:center;padding:24px}.side svg{width:44px;height:44px}.code b{font-size:2rem}.text{padding:28px 24px}h1{font-size:1.5rem}}';

	/**
	 * The texts in English. They are used whenever the request is refused before WordPress can translate.
	 *
	 * @param string $why "attack" when the request looks like one, "address" when its address is blocked, "listed" when it is
	 *                    on the list of TowerHound, "country" when its country is blocked, "rate" when there were too many
	 *                    requests.
	 * @return string[]
	 */
	public static function texts( $why ) {
		$reasons = array(
			'attack'  => array(
				'title'  => 'Request blocked',
				'reason' => 'This request was blocked by the site firewall because it looks like an attack.',
			),
			'address' => array(
				'title'  => 'Access blocked',
				'reason' => 'Your address was blocked by the administrator of this site.',
			),
			'listed'  => array(
				'title'  => 'Access blocked',
				'reason' => 'Your address is on a list of addresses that attacked websites. Someone else may have used it before you.',
			),
			'country' => array(
				'title'  => 'Not available in your country',
				'reason' => 'This site does not allow this request from the country your address belongs to. The country of an address can be wrong, for example when you use a VPN.',
			),
			'rate'    => array(
				'title'  => 'Too many requests',
				'reason' => 'Too many requests came from your address.',
				'advice' => 'Please wait a few minutes and try again.',
				'hint'   => '',
			),
		);
		return $reasons[ $why ] + array(
			'advice' => 'If you believe this is a mistake, contact the site administrator.',
			'hint'   => 'Mention the time shown below, so that the administrator can find your request.',
			'steps'  => 'What you can do',
			'error'  => 'Error',
			'time'   => 'Time',
		);
	}

	/**
	 * The same texts in the language of the site. Needs WordPress.
	 *
	 * @param string $why See texts().
	 * @return string[]
	 */
	public static function translated( $why ) {
		$reasons = array(
			'attack'  => array(
				'title'  => __( 'Request blocked', 'towerhound' ),
				'reason' => __( 'This request was blocked by the site firewall because it looks like an attack.', 'towerhound' ),
			),
			'address' => array(
				'title'  => __( 'Access blocked', 'towerhound' ),
				'reason' => __( 'Your address was blocked by the administrator of this site.', 'towerhound' ),
			),
			'listed'  => array(
				'title'  => __( 'Access blocked', 'towerhound' ),
				'reason' => __( 'Your address is on a list of addresses that attacked websites. Someone else may have used it before you.', 'towerhound' ),
			),
			'country' => array(
				'title'  => __( 'Not available in your country', 'towerhound' ),
				'reason' => __( 'This site does not allow this request from the country your address belongs to. The country of an address can be wrong, for example when you use a VPN.', 'towerhound' ),
			),
			'rate'    => array(
				'title'  => __( 'Too many requests', 'towerhound' ),
				'reason' => __( 'Too many requests came from your address.', 'towerhound' ),
				'advice' => __( 'Please wait a few minutes and try again.', 'towerhound' ),
				'hint'   => '',
			),
		);
		return $reasons[ $why ] + array(
			'advice' => __( 'If you believe this is a mistake, contact the site administrator.', 'towerhound' ),
			'hint'   => __( 'Mention the time shown below, so that the administrator can find your request.', 'towerhound' ),
			'steps'  => __( 'What you can do', 'towerhound' ),
			'error'  => __( 'Error', 'towerhound' ),
			'time'   => __( 'Time', 'towerhound' ),
		);
	}

	/**
	 * The page as HTML in UTF-8.
	 *
	 * @param string   $why    See texts().
	 * @param int      $status HTTP status.
	 * @param string[] $texts  From texts() or translated().
	 * @param string   $site   Name of the site as plain text, empty if it is not known.
	 * @param string   $lang   Language of the texts.
	 * @param bool     $rtl    Whether that language is written from right to left.
	 * @param array|null $source {name, url} of the data that this was decided with, if it has to be named.
	 * @return string
	 */
	public static function html( $why, $status, array $texts, $site = '', $lang = 'en', $rtl = false, $source = null ) {
		$texts = array_map( array( __CLASS__, 'escape' ), $texts );
		$site  = self::escape( trim( $site ) );
		$now   = time();
		return '<!DOCTYPE html><html lang="' . self::escape( $lang ) . '"' . ( $rtl ? ' dir="rtl"' : '' ) . '><head><meta charset="utf-8">'
			. '<meta name="viewport" content="width=device-width, initial-scale=1"><meta name="robots" content="noindex">'
			. '<title>' . $texts['title'] . ( '' === $site ? '' : ' - ' . $site ) . '</title><style>' . self::STYLE . '</style></head><body><main>'
			. '<div class="side"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true" focusable="false">' . self::ICONS[ $why ] . '</svg>'
			. '<p class="code">' . $texts['error'] . ' <b>' . (int) $status . '</b></p></div>'
			. '<div class="text">' . ( '' === $site ? '' : '<p class="site" dir="auto">' . $site . '</p>' )
			. '<h1>' . $texts['title'] . '</h1><p>' . $texts['reason'] . '</p>'
			. '<h2>' . $texts['steps'] . '</h2><p>' . trim( $texts['advice'] . ' ' . $texts['hint'] ) . '</p>'
			. '<p class="time">' . $texts['time'] . ': <time dir="ltr" datetime="' . gmdate( 'Y-m-d\TH:i:s\Z', $now ) . '">' . gmdate( 'Y-m-d H:i:s', $now ) . ' UTC</time></p>'
			. ( $source ? '<p class="time"><a href="' . self::escape( $source['url'] ) . '" rel="nofollow">' . self::escape( $source['name'] ) . '</a></p>' : '' )
			. '</div></main></body></html>';
	}

	/**
	 * Escapes text for HTML, also without WordPress.
	 *
	 * @param string $text Text.
	 * @return string
	 */
	private static function escape( $text ) {
		return htmlspecialchars( $text, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8' );
	}
}
