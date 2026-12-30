<?php
/**
 * Country blocking in the firewall settings.
 *
 * @package TowerHound
 */

namespace TowerHound\Admin\Screens;

use TowerHound\Admin\Countries;
use TowerHound\Admin\Format;
use TowerHound\Admin\Ui;
use TowerHound\Connect\CountryUpdates;
use TowerHound\Firewall\CountryList;
use TowerHound\Support\Ip;
use TowerHound\Support\Settings;

defined( 'ABSPATH' ) || exit;

/**
 * Part of the form of the firewall settings. The countries can be chosen before the data is there.
 */
final class CountryScreen {

	/**
	 * Prints the setting.
	 */
	public static function render() {
		$scope  = (string) Settings::get( 'country_scope' );
		$scopes = array(
			''      => __( 'Off', 'towerhound' ),
			'login' => __( 'Block logins', 'towerhound' ),
			'site'  => __( 'Block the whole site', 'towerhound' ),
		);
		Ui::row(
			'country_scope',
			__( 'Country blocking', 'towerhound' ),
			__( 'Refuses requests from the countries you select. Search engines such as Google and Bing get through whatever you select, and so do logged-in administrators, always allowed addresses and the site itself. Country blocking is part of the paid plans.', 'towerhound' ),
			true,
			__( 'Services that call your site, such as payment providers, can be in a blocked country. Add their addresses to the always allowed ones. The country of an address is not always right, and a VPN hides it.', 'towerhound' )
		);
		echo '<span class="th-select"><select id="th-country_scope" name="country_scope" aria-describedby="th-country_scope-help" data-th-shows="th-countries">';
		foreach ( $scopes as $key => $label ) {
			echo '<option value="' . esc_attr( $key ) . '"' . selected( $key, $scope, false ) . '>' . esc_html( $label ) . '</option>';
		}
		echo '</select>';
		Ui::icon( 'down', 16 );
		echo '</span>';
		Ui::row_end();

		echo '<div class="th-ip-list" id="th-countries">';
		$ip   = Ip::client( (string) Settings::get( 'ip_source' ) );
		$own  = CountryList::code_of( CountryList::file(), $ip );
		$head = '' === $scope ? null : CountryList::head();
		if ( '' !== $scope ) {
			self::problems( $ip, $own );
			FirewallScreen::list_state( CountryUpdates::state(), $head );
		}
		self::picker( $own, Ip::in_ranges( $ip, (array) Settings::get( 'allowlist_ips' ) ) );
		echo '<ul class="th-muted th-country-notes">';
		foreach ( array(
			__( 'Block logins: the login screen, the login forms of shops, logins with a link or through another service, XML-RPC and application passwords are refused. The pages of your site stay open to everyone, and nobody who is logged in is logged out.', 'towerhound' ),
			__( 'Block the whole site: every request that reaches WordPress is refused. Pages from a page cache or a CDN do not reach it and are still shown.', 'towerhound' ),
			__( 'Whoever is refused sees a short page with a link to DB-IP, where the data comes from. Its licence asks for that link.', 'towerhound' ),
		) as $text ) {
			echo '<li>' . esc_html( $text ) . '</li>';
		}
		echo '</ul>';
		if ( $head ) {
			$facts = array(
				__( 'List from', 'towerhound' )    => Format::full( $head['issued_at'] ),
				__( 'Your country', 'towerhound' ) => '' === $own ? __( 'Not known', 'towerhound' ) : Countries::name( $own ),
				/* translators: %s: number of days. */
				sprintf( __( 'Requests blocked in %s days', 'towerhound' ), Format::number( CountryList::DAYS ) ) => Format::number( CountryList::counted() ),
			);
			echo '<dl class="th-facts">';
			foreach ( $facts as $name => $value ) {
				echo '<div><dt>' . esc_html( $name ) . '</dt><dd>' . esc_html( $value ) . '</dd></div>';
			}
			echo '</dl>';
			FirewallScreen::list_sources( $head );
		}
		echo '</div>';
	}

	/**
	 * Says what the administrator should know about their own address.
	 *
	 * @param string $ip  Address of the administrator.
	 * @param string $own Their country, empty when it is not known.
	 */
	private static function problems( $ip, $own ) {
		if ( in_array( Ip::source_problem( (string) Settings::get( 'ip_source' ), $_SERVER ), array( 'shared', 'unknown' ), true ) ) { // phpcs:ignore WordPress.Security.ValidatedSanitizedInput -- only valid IP addresses are used.
			Ui::note( 'medium', __( 'Your site seems to be behind a proxy, and TowerHound reads the address of the proxy instead of the visitor’s. Every visitor then has the country of the proxy. Change “Where to read the visitor’s IP” first.', 'towerhound' ) );
		}
		if ( in_array( $own, (array) Settings::get( 'country_list' ), true ) && ! Ip::in_ranges( $ip, (array) Settings::get( 'allowlist_ips' ) ) ) {
			/* translators: 1: IP address, 2: country. */
			Ui::note( 'medium', sprintf( __( 'Your own address %1$s belongs to %2$s, which you block. You get through because you are logged in, and this browser gets through for 90 days after that. Add the address to the always allowed ones below if it is yours for good.', 'towerhound' ), $ip, Countries::name( $own ) ) );
		}
	}

	/**
	 * Prints the list of countries.
	 *
	 * @param string $own        Country of the administrator, empty when it is not known.
	 * @param bool   $is_allowed Whether their address is always allowed.
	 */
	private static function picker( $own, $is_allowed ) {
		$chosen = (array) Settings::get( 'country_list' );
		$names  = Countries::all();
		$asks   = '';
		if ( '' !== $own && ! $is_allowed ) {
			$asks = ' data-th-ask="' . esc_attr__( 'Block the country you are in?', 'towerhound' ) . '" data-th-ask-text="' . esc_attr__( 'You are in this country right now. When you are logged out, you only get in with a browser in which you were logged in within the last 90 days. If you lose that one, add define( \'TOWERHOUND_DISABLE_FIREWALL\', true ); to wp-config.php to get in.', 'towerhound' ) . '" data-th-ask-ok="' . esc_attr__( 'Block it anyway', 'towerhound' ) . '"';
		}
		echo '<fieldset class="th-countries"><legend class="th-row-title">' . esc_html__( 'Blocked countries', 'towerhound' ) . '</legend>';
		/* translators: 1: number of countries, 2: their names. */
		echo '<p class="th-muted" role="status" data-th-chosen="' . esc_attr__( '%1$s selected: %2$s', 'towerhound' ) . '" data-th-none="' . esc_attr__( 'None selected yet, so nobody is blocked.', 'towerhound' ) . '">';
		$listed = array_intersect_key( $names, array_flip( $chosen ) );
		/* translators: 1: number of countries, 2: their names. */
		echo esc_html( $listed ? sprintf( __( '%1$s selected: %2$s', 'towerhound' ), Format::number( count( $listed ) ), implode( ', ', $listed ) ) : __( 'None selected yet, so nobody is blocked.', 'towerhound' ) ) . '</p>';
		echo '<input type="search" class="th-input th-country-search" autocomplete="off" hidden data-th-filter placeholder="' . esc_attr__( 'Find a country', 'towerhound' ) . '" aria-label="' . esc_attr__( 'Find a country', 'towerhound' ) . '">';
		echo '<input type="hidden" name="own_country" value="" data-th-own><div class="th-country-list" tabindex="-1">';
		foreach ( $names as $code => $name ) {
			$is_own = $code === $own;
			echo '<label data-th-words="' . esc_attr( $code . ' ' . $name . ' ' . Countries::NAMES[ $code ] ) . '"><input type="checkbox" name="countries[]" value="' . esc_attr( $code ) . '"' . checked( isset( $listed[ $code ] ), true, false ) . ( $is_own ? $asks : '' ) . '><span>' . esc_html( $name ) . ( $is_own ? ' <span class="th-muted">' . esc_html__( '(you are here)', 'towerhound' ) . '</span>' : '' ) . '</span></label>'; // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- escaped above.
		}
		echo '</div><p class="th-muted" role="status" data-th-no-match="' . esc_attr__( 'No country with this name.', 'towerhound' ) . '"></p>';
		if ( '' !== $asks ) {
			echo '<noscript><label><input type="checkbox" name="own_country" value="' . esc_attr( $own ) . '"> ' . esc_html__( 'Block the country I am in as well, if I selected it', 'towerhound' ) . '</label></noscript>';
		}
		echo '</fieldset>';
	}
}
