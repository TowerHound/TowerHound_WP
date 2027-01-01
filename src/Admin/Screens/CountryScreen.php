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
		self::picker( $own );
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
		// Selected from elsewhere, or before the data was there.
		if ( in_array( $own, (array) Settings::get( 'country_list' ), true ) ) {
			/* translators: 1: IP address, 2: country. */
			Ui::note( 'medium', sprintf( __( 'Your own address %1$s belongs to %2$s, which is blocked. You still get through, because you are logged in. Nobody can select the country they are in, so %2$s is no longer blocked once you save these settings.', 'towerhound' ), $ip, Countries::name( $own ) ) );
		}
	}

	/**
	 * Prints the list of countries.
	 *
	 * @param string $own Country of the administrator, which cannot be selected. Empty when it is not known.
	 */
	private static function picker( $own ) {
		$chosen = array_diff( (array) Settings::get( 'country_list' ), array( $own ) );
		$listed = array_intersect_key( Countries::all(), array_flip( $chosen ) );
		echo '<fieldset class="th-countries"><legend class="th-row-title">' . esc_html__( 'Blocked countries', 'towerhound' ) . '</legend>';
		/* translators: 1: number of countries, 2: their names. */
		echo '<p class="th-muted" role="status" data-th-chosen="' . esc_attr__( '%1$s selected: %2$s', 'towerhound' ) . '" data-th-none="' . esc_attr__( 'None selected yet, so nobody is blocked.', 'towerhound' ) . '">';
		/* translators: 1: number of countries, 2: their names. */
		echo esc_html( $listed ? sprintf( __( '%1$s selected: %2$s', 'towerhound' ), Format::number( count( $listed ) ), implode( ', ', $listed ) ) : __( 'None selected yet, so nobody is blocked.', 'towerhound' ) ) . '</p>';
		if ( '' !== $own ) {
			/* translators: %s: country. */
			echo '<p class="th-muted" id="th-own-country">' . esc_html( sprintf( __( 'You are in %s right now. You cannot select this country, so that you do not lock yourself out.', 'towerhound' ), Countries::name( $own ) ) ) . '</p>';
		}
		echo '<input type="search" class="th-input th-country-search" autocomplete="off" hidden data-th-filter placeholder="' . esc_attr__( 'Find a country', 'towerhound' ) . '" aria-label="' . esc_attr__( 'Find a country', 'towerhound' ) . '">';
		echo '<div class="th-country-list" tabindex="-1">';
		foreach ( Countries::by_continent() as $key => $continent ) {
			self::continent( 'th-continent-' . $key, $continent['name'], $continent['countries'], $listed, $own );
		}
		echo '</div><p class="th-muted" role="status" data-th-no-match="' . esc_attr__( 'No country with this name.', 'towerhound' ) . '"></p></fieldset>';
	}

	/**
	 * Prints the countries of a continent. Its buttons need JavaScript, which shows them.
	 *
	 * @param string   $id        ID of the name in the page.
	 * @param string   $name      Name of the continent.
	 * @param string[] $countries Code => name.
	 * @param string[] $listed    Selected countries, by code.
	 * @param string   $own       See picker().
	 */
	private static function continent( $id, $name, array $countries, array $listed, $own ) {
		/* translators: 1: number of selected countries, 2: number of all countries of a continent. */
		$count = __( '%1$s of %2$s selected', 'towerhound' );
		echo '<div class="th-continent" role="group" aria-labelledby="' . esc_attr( $id ) . '"><div class="th-continent-head"><b id="' . esc_attr( $id ) . '">' . esc_html( $name ) . '</b>';
		echo '<span class="th-muted" data-th-count="' . esc_attr( $count ) . '">' . esc_html( sprintf( $count, Format::number( count( array_intersect_key( $countries, $listed ) ) ), Format::number( count( $countries ) ) ) ) . '</span>';
		echo '<span class="th-continent-all" hidden><button type="button" class="th-link" data-th-select="1" aria-describedby="' . esc_attr( $id ) . '">' . esc_html__( 'Select all', 'towerhound' ) . '</button>';
		echo '<button type="button" class="th-link" data-th-select="" aria-describedby="' . esc_attr( $id ) . '">' . esc_html__( 'Select none', 'towerhound' ) . '</button></span></div><div class="th-continent-list">';
		foreach ( $countries as $code => $country ) {
			$is_own = $code === $own;
			echo '<label data-th-words="' . esc_attr( $code . ' ' . $country . ' ' . Countries::NAMES[ $code ] ) . '"><input type="checkbox" name="countries[]" value="' . esc_attr( $code ) . '"' . checked( isset( $listed[ $code ] ), true, false ) . ( $is_own ? ' disabled aria-describedby="th-own-country"' : '' ) . '><span>' . esc_html( $country ) . ( $is_own ? ' <span class="th-muted">' . esc_html__( '(you are here)', 'towerhound' ) . '</span>' : '' ) . '</span></label>';
		}
		echo '</div></div>';
	}
}
