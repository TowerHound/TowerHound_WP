<?php

namespace TowerHound\Tests;

use PHPUnit\Framework\TestCase;
use TowerHound\Admin\Actions;
use TowerHound\Admin\Countries;
use TowerHound\Connect\Connection;
use TowerHound\Connect\CountryUpdates;
use TowerHound\Firewall\Blocks;
use TowerHound\Firewall\CountryList;
use TowerHound\Firewall\Firewall;
use TowerHound\Firewall\Log;
use TowerHound\Firewall\RuleSet;
use TowerHound\Firewall\Traffic;
use TowerHound\Support\Settings;

/**
 * Blocked countries: the data, the updates, and whom the firewall refuses where. What it shares with the list of known bad
 * addresses is in IpListTest.
 *
 * @runTestsInSeparateProcesses
 * @preserveGlobalState disabled
 */
final class CountryTest extends TestCase {

	const VERSION = 2026123001;
	const FOREIGN = '198.51.100.20'; // In "XB" below. Documentation addresses have no country in the real data.
	const POINTS  = array(
		'0.0.0.0'        => '',
		'9.0.0.0'        => 'XA',
		'9.0.1.0'        => '',
		'49.48.48.48'    => 'XB', // The text "1000" in binary: PHP takes it for a number unless it is told not to.
		'49.48.48.49'    => 'XA',
		'50.0.0.0'       => '',
		'198.51.100.0'   => 'XB',
		'198.51.101.0'   => '',
		'::'             => '',
		'2a00::'         => 'XB',
		'2a00:0:0:1::'   => 'XA',
		'2a00:0:0:2::'   => '',
	);

	protected function setUp(): void {
		require_once dirname( __DIR__ ) . '/iplist-stubs.php';
		$GLOBALS['th_options'] = array();
		$GLOBALS['th_events']  = array();
		$GLOBALS['th_users']   = array( 1 => array( 'user_pass' => 'hash', 'is_admin' => true ) );
		$GLOBALS['th_test']    = array( 'hooks' => array(), 'can' => false );
		$GLOBALS['th_site']    = array( 'sent' => array(), 'password' => 'hash' );
		$GLOBALS['wpdb']       = new \TowerHound_Log_Database();
		$_SERVER               = array( 'REMOTE_ADDR' => self::FOREIGN, 'REQUEST_METHOD' => 'GET', 'REQUEST_URI' => '/shop/', 'HTTP_USER_AGENT' => 'Mozilla/5.0' );
		$_COOKIE               = array();
		$_GET                  = array();
		$_REQUEST              = array();
		update_option( 'home', 'https://shop.example' );
		Settings::flush_cache();
		add_option( Settings::OPTION, Settings::defaults(), '', 'no' );
		Settings::update( array( 'country_scope' => 'site', 'country_list' => array( 'XB' ) ) );
		Blocks::install();
		RuleSet::install();
		Traffic::install();
	}

	protected function tearDown(): void {
		CountryList::destroy();
	}

	private static function install( array $points = self::POINTS, array $head = array() ) {
		return CountryList::install( towerhound_test_countries( $points, $head ), towerhound_test_keys() );
	}

	private static function code( $ip ) {
		return CountryList::code_of( CountryList::file(), $ip );
	}

	private static function connect() {
		Connection::save( array( 'state' => Connection::ACTIVE, 'site_id' => '01KD7Q3T5V7X9Z1B3D5F7H9K2M', 'seed' => 'ICEiIyQlJicoKSorLC0uLzAxMjM0NTY3ODk6Ozw9Pj8=', 'url' => 'https://shop.example' ) );
	}

	/** Whether a step of the firewall ends the request. */
	private function is_refused( $step = 'check_address' ) {
		Settings::flush_cache();
		$GLOBALS['wpdb']->queries = array();
		try {
			Firewall::$step();
			return false;
		} catch ( \TowerHound_Request_Ended $end ) {
			return true;
		}
	}

	/* ---- The data ---- */

	public function test_a_country_holds_up_to_the_next_point() {
		$this->assertSame( '', self::install() );
		foreach ( array(
			'9.0.0.0'                => 'XA',
			'9.0.0.255'              => 'XA',
			'::ffff:9.0.0.7'         => 'XA',
			'49.48.48.48'            => 'XB',
			'49.48.48.49'            => 'XA',
			'49.255.255.255'         => 'XA',
			'2a00::'                 => 'XB',
			'2a00::ffff:ffff:ffff:ffff' => 'XB',
			'2a00:0:0:1::5'          => 'XA',
			'0.0.0.0'                => '',
			'8.255.255.255'          => '',
			'9.0.1.0'                => '',
			'49.48.48.47'            => '',
			'255.255.255.255'        => '',
			'::1'                    => '',
			'2a00:0:0:2::'           => '',
			'ffff::'                 => '',
			''                       => '',
			'x'                      => '',
		) as $ip => $code ) {
			$this->assertSame( $code, self::code( $ip ), $ip );
		}
	}

	public function test_only_data_that_towerhound_signed_as_such_is_used() {
		$good = towerhound_test_countries( self::POINTS );
		foreach ( array(
			'bad_signature' => array( towerhound_test_countries( self::POINTS, array(), "towerhound-site-ips-v1\n" ), array( 'sig' => 'x' ) + $good ),
			'incomplete'    => array( null, array( 'state' => 'none' ) ),
			'too_large'     => array( array( 'list' => str_repeat( 'A', 8400000 ) ) + $good ),
			'unreadable'    => array(
				towerhound_test_countries( self::POINTS, array( 'v' => 2 ) ),
				towerhound_test_countries( self::POINTS, array( 'ipv4' => 2 ) ),
				towerhound_test_countries( self::POINTS, array( 'countries' => array( 'XA', 'xb' ) ) ),
				towerhound_test_countries( self::POINTS, array( 'countries' => array( 'XA', 5 ) ) ),
				towerhound_test_countries( self::POINTS, array( 'countries' => array( 'a' => 'XA' ) ) ),
				towerhound_test_countries( self::POINTS, array( 'data' => 5 ) ),
				towerhound_test_countries( self::POINTS, array( 'sources' => array() ) ),
			),
		) as $code => $envelopes ) {
			foreach ( $envelopes as $i => $envelope ) {
				$this->assertSame( $code, CountryList::install( $envelope, towerhound_test_keys() ), $code . $i );
			}
		}
		$this->assertSame( '', self::code( self::FOREIGN ) );
		$this->assertSame( '', self::install() );
		$this->assertSame( 'old_version', self::install( self::POINTS, array( 'version' => self::VERSION - 1 ) ) );
	}

	public function test_nobody_is_refused_without_usable_data() {
		$this->assertFalse( $this->is_refused(), 'none' );
		self::install( self::POINTS, array( 'issued_at' => time() - 31 * DAY_IN_SECONDS ) );
		$this->assertFalse( $this->is_refused(), 'too old' );
		self::install( self::POINTS, array( 'version' => self::VERSION + 1 ) );
		$this->assertTrue( $this->is_refused() );
		$this->assertCount( 1, CountryList::paths() );
		file_put_contents( CountryList::file(), 'x', FILE_APPEND );
		$this->assertFalse( $this->is_refused(), 'damaged' );
		$this->assertSame( array(), CountryList::paths(), 'the scanner looks at a file that somebody changed' );
		// A point for a country that is not there.
		self::install( self::POINTS, array( 'version' => self::VERSION + 2, 'countries' => array( 'XA' ) ) );
		$this->assertSame( array( 'XA', '' ), array( self::code( '9.0.0.1' ), self::code( self::FOREIGN ) ) );
	}

	/* ---- The whole site ---- */

	public function test_a_blocked_country_is_refused_logged_and_counted() {
		self::install();
		for ( $i = 0; $i < 3; $i++ ) {
			$this->assertTrue( $this->is_refused() );
		}
		$log = $GLOBALS['wpdb']->log;
		$this->assertCount( 1, $log );
		$this->assertSame( array( 'ip.country', 'country', self::FOREIGN, 'XB', Log::REFUSED ), array( $log[0]['rule_id'], $log[0]['category'], $log[0]['ip'], $log[0]['excerpt'], $log[0]['log_only'] ) );
		$this->assertSame( 3, CountryList::counted() );
	}

	public function test_a_request_from_elsewhere_costs_no_query() {
		self::install();
		foreach ( array( '9.0.0.1', '203.0.113.9' ) as $ip ) { // Another country, and none.
			$_SERVER['REMOTE_ADDR'] = $ip;
			$this->assertFalse( $this->is_refused() );
			$this->assertSame( array(), $GLOBALS['wpdb']->queries );
		}
	}

	public function test_visitors_from_a_country_do_not_fill_the_log() {
		self::install();
		for ( $i = 1; $i <= Log::MAX_COUNTRY + 5; $i++ ) {
			$_SERVER['REMOTE_ADDR'] = '198.51.100.' . $i;
			$this->assertTrue( $this->is_refused() );
		}
		$this->assertCount( Log::MAX_COUNTRY, $GLOBALS['wpdb']->log );
		$this->assertSame( Log::MAX_COUNTRY + 5, CountryList::counted() );
	}

	public function test_nothing_happens_while_it_is_off_or_no_country_is_selected() {
		self::install();
		Settings::update( array( 'country_list' => array() ) );
		$this->assertFalse( $this->is_refused() );
		$this->assertSame( array( '', array() ), array( Settings::boot()['country'], Settings::boot()['countries'] ) );
		Settings::update( array( 'country_list' => array( 'XB' ), 'country_scope' => '' ) );
		$this->assertFalse( $this->is_refused() );
		$this->assertSame( array( '', array() ), array( Settings::boot()['country'], Settings::boot()['countries'] ) );
	}

	public function test_log_only_lets_through_and_does_not_count() {
		self::install();
		Settings::update( array( 'firewall_log_only' => true, 'firewall_enabled' => false ) );
		$this->assertTrue( Settings::firewall_log_only() );
		$this->assertFalse( $this->is_refused() );
		$this->assertSame( Log::LOG_ONLY, $GLOBALS['wpdb']->log[0]['log_only'] );
		$this->assertSame( 0, CountryList::counted() );
	}

	private static function cookie( $id ) {
		$until = time() + DAY_IN_SECONDS;
		return $id . '.' . $until . '.' . hash_hmac( 'sha256', 'towerhound-admin|' . $id . '|' . $until . '|hash', wp_salt( 'auth' ) );
	}

	public function test_allowed_addresses_administrators_and_the_site_get_through() {
		self::install();
		foreach ( array( 'check_address', 'check_login' ) as $step ) {
			$GLOBALS['th_test']['can'] = true;
			$this->assertFalse( $this->is_refused( $step ) );
			$GLOBALS['th_test']['can'] = false;
			$_SERVER['SERVER_ADDR']    = self::FOREIGN;
			$this->assertFalse( $this->is_refused( $step ) );
			unset( $_SERVER['SERVER_ADDR'] );
			$_COOKIE = array( 'towerhound_admin_x' => self::cookie( 1 ) );
			$this->assertFalse( $this->is_refused( $step ) );
			$_COOKIE = array();
			Settings::update( array( 'allowlist_ips' => '198.51.100.16/28' ) );
			$this->assertFalse( $this->is_refused( $step ) );
			Settings::update( array( 'allowlist_ips' => '' ) );
			$this->assertTrue( $this->is_refused( $step ) );
		}
	}

	public function test_behind_cloudflare_the_visitor_counts_and_not_the_edge() {
		self::install( array( '0.0.0.0' => '', '104.16.0.0' => 'XB', '104.17.0.0' => '', '198.51.100.0' => 'XB', '198.51.101.0' => '' ) );
		update_option( 'siteurl', 'https://example.org', true );
		$GLOBALS['th_dns']                = array( 'answer' => array( '104.21.5.6' ) );
		$_SERVER['REMOTE_ADDR']           = '104.16.9.9';
		$_SERVER['HTTP_CF_CONNECTING_IP'] = self::FOREIGN;
		$this->assertTrue( $this->is_refused() );
		$_SERVER['HTTP_CF_CONNECTING_IP'] = '203.0.113.9';
		$this->assertFalse( $this->is_refused() );
		// Somebody who does not come through Cloudflare cannot pass for another address.
		$_SERVER['REMOTE_ADDR'] = self::FOREIGN;
		$this->assertTrue( $this->is_refused() );
	}

	public function test_towerhound_can_wake_the_site_from_anywhere() {
		self::install();
		$server_before = $_SERVER;
		foreach ( array( '', '/blog' ) as $path ) {
			update_option( 'home', 'https://shop.example' . $path );
			$wake = array( 'REQUEST_METHOD' => 'POST', 'REQUEST_URI' => $path . '/?towerhound-wake=1' ) + $server_before;
			foreach ( array(
				'as TowerHound sends it' => array( array(), array(), false ),
				'with an empty body'     => array( array( 'CONTENT_LENGTH' => '0' ), array(), false ),
				'GET'                    => array( array( 'REQUEST_METHOD' => 'GET' ), array(), true ),
				'another page'           => array( array( 'REQUEST_URI' => $path . '/shop/?towerhound-wake=1' ), array(), true ),
				'more in the query'      => array( array( 'REQUEST_URI' => $path . '/?towerhound-wake=1&a=b' ), array( '_GET' => array( 'towerhound-wake' => '1', 'a' => 'b' ) ), true ),
				'another value'          => array( array( 'REQUEST_URI' => $path . '/?towerhound-wake=2' ), array( '_GET' => array( 'towerhound-wake' => '2' ) ), true ),
				'an array'               => array( array(), array( '_GET' => array( 'towerhound-wake' => array( '1' ) ) ), true ),
				'a form'                 => array( array(), array( '_POST' => array( 'a' => 'b' ) ), true ),
				'a file'                 => array( array(), array( '_FILES' => array( 'a' => array() ) ), true ),
				'a cookie'               => array( array(), array( '_COOKIE' => array( 'a' => 'b' ) ), true ),
				'a body'                 => array( array( 'CONTENT_LENGTH' => '2' ), array(), true ),
				'a body in pieces'       => array( array( 'HTTP_TRANSFER_ENCODING' => 'chunked' ), array(), true ),
			) as $name => list( $server, $input, $is_refused ) ) {
				$_SERVER = $server + $wake;
				$_GET    = array( 'towerhound-wake' => '1' );
				$_POST   = array();
				$_FILES  = array();
				$_COOKIE = array();
				foreach ( $input as $global => $value ) {
					$GLOBALS[ $global ] = $value;
				}
				$this->assertSame( $is_refused, $this->is_refused(), $path . ' ' . $name );
			}
		}
	}

	/* ---- Logins only ---- */

	public function test_only_the_login_is_refused() {
		self::install();
		Settings::update( array( 'country_scope' => 'login' ) );
		$this->assertSame( 'login', Settings::boot()['country'] );
		$this->assertFalse( $this->is_refused() );
		$this->assertSame( array(), $GLOBALS['wpdb']->queries );
		foreach ( array(
			array( array(), array(), true ),
			array( array( 'action' => 'lostpassword' ), array(), true ),
			array( array( 'action' => 'register' ), array(), true ),
			array( array( 'action' => array( 'postpass' ) ), array(), true ),
			array( array( 'action' => 'postpass' ), array( 'key' => 'x' ), true ),
			array( array( 'action' => 'postpass' ), array(), false ),
			array( array( 'action' => 'logout' ), array(), false ),
			array( array( 'action' => 'confirmaction' ), array(), false ),
		) as list( $request, $get, $is_refused ) ) {
			$_REQUEST = $request + $get;
			$_GET     = $get;
			$this->assertSame( $is_refused, $this->is_refused( 'check_login' ), json_encode( $request ) );
		}
		$_SERVER['REMOTE_ADDR'] = '9.0.0.1';
		$_REQUEST               = array();
		$this->assertFalse( $this->is_refused( 'check_login' ) );
	}

	public function test_a_password_is_refused_wherever_it_is_entered() {
		self::install();
		Settings::update( array( 'country_scope' => 'login' ) );
		$user = (object) array( 'ID' => 2 );
		$this->assertSame( array( 'towerhound_country' ), Firewall::check_credentials( $user )->codes );
		$this->assertSame( array( 'wp_login_failed' ), $GLOBALS['th_removed'], 'and is no failed attempt that leads to a lockout' );
		$error                     = new \WP_Error();
		$GLOBALS['th_test']['can'] = true; // Not asked for: with WordPress that would never end here.
		Firewall::check_application_password( $error );
		$this->assertSame( array( 'towerhound_country' ), $error->codes );

		$_SERVER['REMOTE_ADDR'] = '9.0.0.1';
		$this->assertSame( $user, Firewall::check_credentials( $user ) );
		$error = new \WP_Error();
		Firewall::check_application_password( $error );
		$this->assertSame( array(), $error->codes );
	}

	/** Whether the cookie that logs a user in is refused. */
	private function is_cookie_refused( $id ) {
		try {
			Firewall::check_cookie( 'x', 0, 0, $id );
			return false;
		} catch ( \TowerHound_Request_Ended $end ) {
			return true;
		}
	}

	public function test_a_login_without_a_password_is_refused() {
		self::install();
		Settings::update( array( 'country_scope' => 'login' ) );
		$GLOBALS['th_users'][2]    = array( 'user_pass' => 'hash' );
		$GLOBALS['th_users'][3]    = array( 'user_pass' => 'hash' );
		$GLOBALS['th_test']['can'] = true; // Such plugins set the current user first.
		$this->assertTrue( $this->is_cookie_refused( 1 ) );
		$this->assertTrue( $this->is_cookie_refused( 2 ) );
		$_COOKIE = array( 'towerhound_admin_x' => self::cookie( 1 ) );
		$this->assertFalse( $this->is_cookie_refused( 2 ) );
		$_COOKIE = array();
		Settings::update( array( 'allowlist_ips' => self::FOREIGN ) );
		$this->assertFalse( $this->is_cookie_refused( 2 ) );
		Settings::update( array( 'allowlist_ips' => '', 'firewall_log_only' => true ) );
		$this->assertFalse( $this->is_cookie_refused( 2 ) );
		Settings::update( array( 'firewall_log_only' => false ) );
		// Who creates an account at the checkout is logged in with it.
		Firewall::remember_created( 3 );
		$this->assertFalse( $this->is_cookie_refused( 3 ) );
		$this->assertTrue( $this->is_cookie_refused( 2 ) );
		// Who is logged in stays so with a new password, but cannot become somebody else.
		Firewall::remember_visitor( array(), get_userdata( 2 ) );
		$this->assertFalse( $this->is_cookie_refused( 2 ) );
		$this->assertTrue( $this->is_cookie_refused( 1 ) );
		Firewall::remember_visitor( array(), get_userdata( 1 ) );
		$this->assertFalse( $this->is_cookie_refused( 2 ), 'an administrator who switches to another user' );
		$_SERVER['REMOTE_ADDR'] = '9.0.0.1';
		Firewall::remember_visitor( array(), (object) array( 'ID' => 0 ) );
		$this->assertFalse( $this->is_cookie_refused( 2 ) );
	}

	/* ---- Settings ---- */

	public function test_only_codes_and_known_scopes_are_stored() {
		Settings::update( array( 'country_scope' => 'x', 'country_list' => array( 'XB', 'XA', 'XB', 'xa', 'X', "XC\n", array( 'XD' ), 5 ) ) );
		$this->assertSame( array( '', array( 'XA', 'XB' ) ), array( Settings::get( 'country_scope' ), Settings::get( 'country_list' ) ) );
		Settings::update( array( 'country_list' => 'XA' ) );
		$this->assertSame( array(), Settings::get( 'country_list' ) );
	}

	/** Saves the selection like the form does. */
	private static function save( array $countries, $confirmed = '' ) {
		$method = new \ReflectionMethod( Actions::class, 'save_countries' );
		$method->setAccessible( true );
		return $method->invoke( null, $countries, Settings::blocked_countries(), $confirmed );
	}

	public function test_the_own_country_is_only_blocked_when_the_administrator_says_so() {
		Settings::update( array( 'country_list' => array() ) );
		self::install();
		$this->assertSame( 'country_left_out', self::save( array( 'XA', 'XB' ) ) );
		$this->assertSame( array( 'XA' ), Settings::get( 'country_list' ) );
		$this->assertSame( 'country_left_out', self::save( array( 'XA', 'XB' ), 'XA' ), 'another one was confirmed' );
		$this->assertSame( 'saved', self::save( array( 'XA', 'XB' ), 'XB' ) );
		$this->assertSame( array( 'XA', 'XB' ), Settings::get( 'country_list' ) );
		$this->assertSame( 'saved', self::save( array( 'XB' ) ), 'it is blocked already' );
		// It was selected while nothing was blocked, so nobody was asked.
		Settings::update( array( 'country_scope' => '' ) );
		$before = Settings::blocked_countries();
		Settings::update( array( 'country_scope' => 'login' ) );
		self::install();
		$method = new \ReflectionMethod( Actions::class, 'save_countries' );
		$method->setAccessible( true );
		$this->assertSame( 'country_left_out', $method->invoke( null, array( 'XB' ), $before, '' ) );
		$this->assertSame( array(), Settings::get( 'country_list' ) );
		// An address that is always allowed cannot lock itself out.
		Settings::update( array( 'allowlist_ips' => self::FOREIGN ) );
		$this->assertSame( 'saved', self::save( array( 'XB' ) ) );
	}

	public function test_the_administrator_learns_that_their_country_could_not_be_checked() {
		Settings::update( array( 'country_list' => array() ) );
		$this->assertSame( 'saved', self::save( array() ), 'nothing is blocked' );
		$this->assertSame( 'country_unknown', self::save( array( 'XB' ) ) );
		$this->assertSame( array( 'XB' ), Settings::get( 'country_list' ) );
		self::install( self::POINTS, array( 'issued_at' => time() - 31 * DAY_IN_SECONDS ) );
		$this->assertSame( 'country_unknown', self::save( array( 'XB' ) ) );
	}

	public function test_every_country_has_a_name() {
		$this->assertSame( array_keys( Countries::NAMES ), preg_grep( '/^[A-Z]{2}$/D', array_keys( Countries::NAMES ) ) );
		$this->assertSame( array(), array_diff( array( 'TR', 'DE', 'US', 'CN', 'RU', 'GB' ), array_keys( Countries::NAMES ) ) );
		$this->assertGreaterThan( 240, count( Countries::NAMES ) );
		$this->assertNotContains( '', Countries::NAMES );
	}

	/* ---- Updates ---- */

	public function test_the_data_is_only_asked_for_while_it_is_used_and_no_country_is_named() {
		$GLOBALS['th_site']['api'] = function () {
			return array( 200, json_encode( array( 'state' => 'update' ) + towerhound_test_countries( self::POINTS ) ) );
		};
		self::connect();
		$this->assertTrue( CountryUpdates::run( null, towerhound_test_keys() ) );
		$this->assertStringEndsWith( '/countries', $GLOBALS['th_site']['sent'][0]['url'] );
		$this->assertNull( $GLOBALS['th_site']['sent'][0]['body'] );
		$this->assertSame( 'XB', self::code( self::FOREIGN ) );
		$dir = dirname( CountryList::file() );
		Settings::update( array( 'country_scope' => 'login' ) );
		$this->assertDirectoryExists( $dir );
		Settings::update( array( 'country_scope' => '' ) );
		$this->assertDirectoryDoesNotExist( $dir );
		$this->assertFalse( get_option( CountryList::OPTION ) );
		$GLOBALS['th_site']['sent'] = array();
		$this->assertFalse( CountryUpdates::run( null, towerhound_test_keys() ) );
		$this->assertSame( array(), $GLOBALS['th_site']['sent'] );
	}

	public function test_the_largest_data_fits_into_an_answer() {
		$this->assertLessThan( CountryUpdates::MAX_ANSWER, 4 * CountryList::MAX_PACKED / 3 * ( 1 + 1 / 64 ) + 1000 );
	}
}
