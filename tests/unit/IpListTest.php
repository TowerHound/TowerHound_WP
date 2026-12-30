<?php

namespace TowerHound\Tests;

use PHPUnit\Framework\TestCase;
use TowerHound\Connect\Connection;
use TowerHound\Connect\IpUpdates;
use TowerHound\Firewall\AdminCookie;
use TowerHound\Firewall\Blocks;
use TowerHound\Firewall\Firewall;
use TowerHound\Firewall\IpList;
use TowerHound\Firewall\Log;
use TowerHound\Firewall\RuleSet;
use TowerHound\Firewall\Traffic;
use TowerHound\Support\Settings;
use TowerHound\Support\Store;

/**
 * Known bad addresses: the signed list, the updates and what the firewall does with it.
 *
 * @runTestsInSeparateProcesses
 * @preserveGlobalState disabled
 */
final class IpListTest extends TestCase {

	const VERSION = 2026122801;
	const BAD     = '198.51.100.20'; // Documentation addresses are never on a real list.

	protected function setUp(): void {
		require_once dirname( __DIR__ ) . '/iplist-stubs.php';
		$GLOBALS['th_options'] = array();
		$GLOBALS['th_events']  = array();
		$GLOBALS['th_users']   = array( 1 => array( 'user_pass' => 'hash', 'is_admin' => true ), 2 => array( 'user_pass' => 'hash' ) );
		$GLOBALS['th_test']    = array( 'hooks' => array(), 'can' => false );
		$GLOBALS['th_site']    = array( 'sent' => array(), 'password' => 'hash' );
		$GLOBALS['wpdb']       = new \TowerHound_Log_Database();
		$_SERVER               = array( 'REMOTE_ADDR' => self::BAD, 'REQUEST_METHOD' => 'GET', 'REQUEST_URI' => '/shop/', 'HTTP_USER_AGENT' => 'Mozilla/5.0' );
		$_COOKIE               = array();
		update_option( 'home', 'https://shop.example' );
		Settings::flush_cache();
		add_option( Settings::OPTION, Settings::defaults(), '', 'no' );
		Settings::update( array( 'ip_list_enabled' => true ) );
		Blocks::install();
		RuleSet::install();
		Traffic::install();
	}

	protected function tearDown(): void {
		IpList::destroy();
	}

	private static function install( array $ranges, array $head = array() ) {
		return IpList::install( towerhound_test_list( $ranges, $head ), towerhound_test_keys() );
	}

	private static function has( $ip ) {
		return IpList::has( IpList::file(), $ip );
	}

	/* ---- The list ---- */

	public function test_addresses_are_found_at_the_edges_of_every_range() {
		// "49.48.48.48" is the text "1000" in binary: PHP takes it for a number unless it is told not to.
		$ranges = array( '9.0.0.0-9.0.0.0', '9.0.0.2-9.0.0.7', '49.46.48.48-49.48.48.48', '57.57.57.57-57.57.57.58', '223.255.255.255-223.255.255.255', '2a00::-2a00::ffff', '2a01::1-2a01::1' );
		$this->assertSame( '', self::install( $ranges ) );
		foreach ( array( '9.0.0.0', '9.0.0.2', '9.0.0.5', '9.0.0.7', '49.46.48.48', '49.47.1.1', '49.48.48.48', '57.57.57.57', '57.57.57.58', '223.255.255.255', '::ffff:9.0.0.0', '2a00::', '2a00::1', '2A00::FFFF', '2a01::1' ) as $ip ) {
			$this->assertTrue( self::has( $ip ), $ip );
		}
		foreach ( array( '', 'x', '0.0.0.0', '8.255.255.255', '9.0.0.1', '9.0.0.8', '49.46.48.47', '49.48.48.49', '57.57.57.59', '255.255.255.255', '::', '::1', '29ff:ffff::', '2a00::1:0', '2a01::', '2a01::2', 'ffff::' ) as $ip ) {
			$this->assertFalse( self::has( $ip ), $ip );
		}
	}

	public function test_a_lookup_agrees_with_a_plain_search() {
		mt_srand( 5 );
		$ranges = array();
		$next   = 16777216;
		for ( $i = 0; $i < 1000; $i++ ) {
			$next    += mt_rand( 2, 2000000 );
			$last     = $next + ( mt_rand( 0, 2 ) ? 0 : mt_rand( 0, 5000 ) );
			$ranges[] = array( $next, $last );
			$next     = $last;
		}
		$this->assertSame( '', self::install( array_map( function ( $range ) {
			return long2ip( $range[0] ) . '-' . long2ip( $range[1] );
		}, $ranges ) ) );
		$wrong = 0;
		for ( $i = 0; $i < 1500; $i++ ) {
			$range    = $ranges[ mt_rand( 0, 999 ) ];
			$ip       = $range[ mt_rand( 0, 1 ) ] + mt_rand( -1, 1 );
			$expected = (bool) array_filter( $ranges, function ( $r ) use ( $ip ) {
				return $ip >= $r[0] && $ip <= $r[1];
			} );
			$wrong   += self::has( long2ip( $ip ) ) === $expected ? 0 : 1;
		}
		$this->assertSame( 0, $wrong );
	}

	public function test_only_a_list_that_towerhound_signed_is_used() {
		$this->assertSame( '', self::install( array( '9.0.0.1-9.0.0.1' ) ) );
		$good  = towerhound_test_list( array( '9.0.0.2-9.0.0.2' ) );
		$other = towerhound_test_list( array( '9.0.0.3-9.0.0.3' ) );
		$cases = array(
			'bad_signature' => array( array( 'sig' => $other['sig'] ) + $good, array( 'list' => 'x' ) + $good, towerhound_test_list( array( '9.0.0.2-9.0.0.2' ), array(), "towerhound-site-rules-v1\n" ) ),
			'unknown_key'   => array( array( 'key_id' => 'rules-2026-a-other' ) + $good ),
			'incomplete'    => array( null, array(), array( 'list' => 5 ) + $good, array( 'state' => 'none' ) ),
			'too_large'     => array( array( 'list' => str_repeat( 'A', 4300000 ) ) + $good ),
			'unreadable'    => array(
				towerhound_test_list( array( '9.0.0.2-9.0.0.2' ), array( 'v' => 2 ) ),
				towerhound_test_list( array( '9.0.0.2-9.0.0.2' ), array( 'ipv4' => 2 ) ),
				towerhound_test_list( array( '9.0.0.2-9.0.0.2' ), array( 'version' => '5' ) ),
				towerhound_test_list( array( '9.0.0.2-9.0.0.2' ), array( 'sources' => array( array( 'name' => 'x', 'url' => 'javascript:alert(1)', 'notice' => '' ) ) ) ),
			),
			'old_version'   => array( towerhound_test_list( array( '9.0.0.2-9.0.0.2' ), array( 'version' => self::VERSION - 1 ) ) ),
		);
		foreach ( $cases as $code => $envelopes ) {
			foreach ( $envelopes as $envelope ) {
				$this->assertSame( $code, IpList::install( $envelope, towerhound_test_keys() ) );
			}
		}
		$this->assertTrue( self::has( '9.0.0.1' ), 'the one before stays' );
		$this->assertFalse( self::has( '9.0.0.2' ) );
		$this->assertSame( 'unknown_key', IpList::install( $good ), 'the keys of the plugin' );
	}

	public function test_an_older_list_does_not_come_back_after_the_file_was_deleted() {
		self::install( array( '9.0.0.1-9.0.0.1' ) );
		unlink( IpList::file() );
		$this->assertNull( IpList::head() );
		$this->assertFalse( self::has( '9.0.0.1' ) );
		$this->assertSame( 'old_version', self::install( array( '9.0.0.1-9.0.0.1' ), array( 'version' => self::VERSION - 1 ) ) );
		$this->assertSame( '', self::install( array( '9.0.0.1-9.0.0.1' ) ), 'the same one does' );
	}

	public function test_an_empty_list_blocks_nobody() {
		self::install( array( '9.0.0.1-9.0.0.1' ) );
		$this->assertSame( '', self::install( array(), array( 'version' => self::VERSION + 1 ) ) );
		$this->assertFalse( self::has( '9.0.0.1' ) );
	}

	public function test_an_old_or_damaged_list_is_not_used() {
		self::install( array( '9.0.0.1-9.0.0.1' ), array( 'issued_at' => time() - 29 * DAY_IN_SECONDS ) );
		$this->assertTrue( self::has( '9.0.0.1' ) );
		$this->assertCount( 1, IpList::paths() );
		self::install( array( '9.0.0.1-9.0.0.1' ), array( 'issued_at' => time() - 31 * DAY_IN_SECONDS, 'version' => self::VERSION + 1 ) );
		$this->assertFalse( self::has( '9.0.0.1' ) );

		self::install( array( '9.0.0.1-9.0.0.1' ), array( 'version' => self::VERSION + 2 ) );
		file_put_contents( IpList::file(), 'x', FILE_APPEND );
		$this->assertFalse( self::has( '9.0.0.1' ) );
		$this->assertSame( array(), IpList::paths(), 'the scanner looks at a file that somebody changed' );
	}

	/* ---- The firewall ---- */

	/** Whether a request is refused. */
	private function is_refused() {
		Settings::flush_cache();
		$GLOBALS['wpdb']->queries = array();
		try {
			Firewall::check_address();
			return false;
		} catch ( \TowerHound_Request_Ended $end ) {
			return true;
		}
	}

	public function test_an_address_on_the_list_is_refused_logged_once_and_counted() {
		self::install( array( '198.51.100.0-198.51.100.255' ) );
		$this->assertTrue( $this->is_refused() );
		$this->assertTrue( $this->is_refused() );
		$this->assertTrue( $this->is_refused() );
		$this->assertCount( 1, $GLOBALS['wpdb']->log );
		$this->assertSame( array( 'ip.listed', 'list', self::BAD, Log::REFUSED ), array( $GLOBALS['wpdb']->log[0]['rule_id'], $GLOBALS['wpdb']->log[0]['category'], $GLOBALS['wpdb']->log[0]['ip'], $GLOBALS['wpdb']->log[0]['log_only'] ) );
		$this->assertSame( 3, IpList::counted() );
	}

	public function test_a_clean_request_costs_no_query() {
		self::install( array( '9.0.0.1-9.0.0.1' ) );
		$this->assertFalse( $this->is_refused() );
		$this->assertSame( array(), $GLOBALS['wpdb']->queries );
	}

	public function test_nothing_happens_while_it_is_off_or_there_is_no_list() {
		$this->assertFalse( $this->is_refused() );
		self::install( array( '198.51.100.0-198.51.100.255' ) );
		Settings::update( array( 'ip_list_enabled' => false ) );
		$this->assertFalse( $this->is_refused() );
		$this->assertSame( array(), $GLOBALS['wpdb']->queries );
	}

	public function test_log_only_lets_through_and_does_not_count() {
		self::install( array( '198.51.100.0-198.51.100.255' ) );
		Settings::update( array( 'firewall_log_only' => true, 'firewall_enabled' => false ) );
		$this->assertTrue( Settings::firewall_log_only() );
		$this->assertFalse( $this->is_refused() );
		$this->assertSame( Log::LOG_ONLY, $GLOBALS['wpdb']->log[0]['log_only'] );
		$this->assertSame( 0, IpList::counted() );
	}

	public function test_allowed_addresses_administrators_and_the_site_get_through() {
		self::install( array( '198.51.100.0-198.51.100.255' ) );
		$GLOBALS['th_test']['can'] = true;
		$this->assertFalse( $this->is_refused() );
		$GLOBALS['th_test']['can'] = false;
		$_SERVER['SERVER_ADDR']    = self::BAD;
		$this->assertFalse( $this->is_refused() );
		unset( $_SERVER['SERVER_ADDR'] );
		$this->assertTrue( $this->is_refused() );
		Settings::update( array( 'allowlist_ips' => '198.51.100.16/28' ) );
		$this->assertFalse( $this->is_refused() );
		$this->assertCount( 1, $GLOBALS['wpdb']->log );
	}

	public function test_behind_cloudflare_the_visitor_counts_and_not_the_edge() {
		self::install( array( '198.51.100.20-198.51.100.20' ) );
		update_option( 'siteurl', 'https://example.org', true );
		$GLOBALS['th_dns']                = array( 'answer' => array( '104.21.5.6' ) );
		$_SERVER['REMOTE_ADDR']           = '104.16.9.9';
		$_SERVER['HTTP_CF_CONNECTING_IP'] = self::BAD;
		$this->assertTrue( $this->is_refused() );
		$_SERVER['HTTP_CF_CONNECTING_IP'] = '198.51.100.21';
		$this->assertFalse( $this->is_refused() );
		// Somebody who does not come through Cloudflare cannot pass for another address, or for a listed one.
		$_SERVER['REMOTE_ADDR']           = '198.51.100.21';
		$_SERVER['HTTP_CF_CONNECTING_IP'] = self::BAD;
		$this->assertFalse( $this->is_refused() );
	}

	private static function cookie( $id, $until, $password = 'hash' ) {
		return $id . '.' . $until . '.' . hash_hmac( 'sha256', 'towerhound-admin|' . $id . '|' . $until . '|' . $password, wp_salt( 'auth' ) );
	}

	public function test_the_browser_of_an_administrator_gets_to_the_login() {
		self::install( array( '198.51.100.0-198.51.100.255' ) );
		$until = time() + DAY_IN_SECONDS;
		foreach ( array(
			array( self::cookie( 1, $until ), false, 'an administrator' ),
			array( self::cookie( 2, $until ), true, 'another user' ),
			array( self::cookie( 3, $until ), true, 'a user that is gone' ),
			array( self::cookie( 1, $until, 'old' ), true, 'before the password was changed' ),
			array( self::cookie( 1, time() - 1 ), true, 'too old' ),
			array( str_replace( $until, $until + 1, self::cookie( 1, $until ) ), true, 'made longer' ),
			array( 'x', true, 'nonsense' ),
			array( array( 'x' ), true, 'a list' ),
		) as list( $cookie, $is_refused, $what ) ) {
			$_COOKIE = array( 'towerhound_admin_x' => $cookie );
			$this->assertSame( $is_refused, $this->is_refused(), $what );
		}
		// It opens nothing else.
		$_COOKIE = array( 'towerhound_admin_x' => self::cookie( 1, $until ) );
		Blocks::add( self::BAD, 'hour' );
		$this->assertTrue( $this->is_refused() );
	}

	/* ---- Updates ---- */

	private static function answer( $status, array $data ) {
		$GLOBALS['th_site']['sent'] = array();
		$GLOBALS['th_site']['api']  = function () use ( $status, $data ) {
			return array( $status, json_encode( $data ) );
		};
	}

	private static function run_later( $seconds, $hint = null ) {
		$state = IpUpdates::state();
		foreach ( array( 'asked_at', 'retry_at' ) as $field ) {
			$state[ $field ] = max( 0, $state[ $field ] - $seconds );
		}
		Store::set( IpUpdates::NAME, json_encode( $state ) );
		return IpUpdates::run( $hint, towerhound_test_keys() );
	}

	public function test_updates() {
		self::answer( 200, array( 'state' => 'update' ) + towerhound_test_list( array( '9.0.0.1-9.0.0.1' ) ) );
		$this->assertFalse( self::run_later( 0 ), 'not connected' );
		Connection::save( array( 'state' => Connection::ACTIVE, 'site_id' => '01KD7Q3T5V7X9Z1B3D5F7H9K2M', 'seed' => 'ICEiIyQlJicoKSorLC0uLzAxMjM0NTY3ODk6Ozw9Pj8=', 'url' => 'https://shop.example' ) );
		Settings::update( array( 'ip_list_enabled' => false ) );
		$this->assertFalse( self::run_later( 0 ), 'switched off' );
		$this->assertSame( array(), $GLOBALS['th_site']['sent'] );

		Settings::update( array( 'ip_list_enabled' => true ) );
		$this->assertTrue( self::run_later( 0 ) );
		$this->assertStringEndsWith( '/ip-list', $GLOBALS['th_site']['sent'][0]['url'] );
		$this->assertNull( $GLOBALS['th_site']['sent'][0]['body'] );
		$this->assertTrue( self::has( '9.0.0.1' ) );
		$this->assertFalse( self::run_later( 60, array( 'version' => self::VERSION + 1 ) ), 'asked a minute ago' );

		self::answer( 200, array( 'state' => 'current' ) );
		$this->assertFalse( self::run_later( HOUR_IN_SECONDS, array( 'version' => self::VERSION ) ) );
		$this->assertSame( array(), $GLOBALS['th_site']['sent'] );
		self::answer( 200, array( 'state' => 'update' ) + towerhound_test_list( array( '9.0.0.2-9.0.0.2' ), array( 'version' => self::VERSION + 1 ) ) );
		$this->assertTrue( self::run_later( 0, array( 'version' => self::VERSION + 1 ) ) );
		$this->assertStringEndsWith( '/ip-list?version=' . self::VERSION, $GLOBALS['th_site']['sent'][0]['url'] );

		// Nothing in an answer that is not signed switches the protection off.
		foreach ( array( array( 'none', true ), array( 'not_included', false ), array( 'current', true ) ) as list( $state, $included ) ) {
			self::answer( 200, array( 'state' => $state ) );
			$this->assertFalse( self::run_later( DAY_IN_SECONDS ) );
			$this->assertSame( array( '', $included ), array( IpUpdates::state()['problem'], IpUpdates::state()['included'] ) );
			$this->assertTrue( self::has( '9.0.0.2' ) );
		}
		self::answer( 200, array( 'state' => 'update', 'list' => 'x', 'sig' => 'x', 'key_id' => 'rules-test' ) );
		$this->assertFalse( self::run_later( DAY_IN_SECONDS ) );
		$this->assertSame( 'bad_signature', IpUpdates::state()['problem'] );
		self::answer( 503, array() );
		$this->assertFalse( self::run_later( DAY_IN_SECONDS ) );
		$this->assertSame( 'unreachable', IpUpdates::state()['problem'] );
		$this->assertTrue( self::has( '9.0.0.2' ) );
	}

	public function test_switching_it_off_deletes_the_list() {
		Connection::save( array( 'state' => Connection::ACTIVE, 'site_id' => '01KD7Q3T5V7X9Z1B3D5F7H9K2M', 'seed' => 'ICEiIyQlJicoKSorLC0uLzAxMjM0NTY3ODk6Ozw9Pj8=', 'url' => 'https://shop.example' ) );
		$list = array( 'state' => 'update' ) + towerhound_test_list( array( '9.0.0.1-9.0.0.1' ) );
		self::answer( 200, $list );
		$this->assertTrue( IpUpdates::run( null, towerhound_test_keys() ) );
		$file = IpList::file();
		$this->assertFileExists( $file );
		Settings::update( array( 'firewall_enabled' => false ) );
		$this->assertFileExists( $file, 'another setting' );
		Settings::update( array( 'ip_list_enabled' => false ) );
		$this->assertDirectoryDoesNotExist( dirname( $file ) );
		$this->assertFalse( get_option( IpList::OPTION ) );

		// Asked for right away, although the last answer is only a moment old.
		self::answer( 200, $list );
		Settings::update( array( 'ip_list_enabled' => true ) );
		$this->assertTrue( IpUpdates::run( null, towerhound_test_keys() ) );
		$this->assertTrue( self::has( '9.0.0.1' ) );

		// One that arrives while it is switched off goes with the next report.
		Settings::update( array( 'ip_list_enabled' => false ) );
		self::install( array( '9.0.0.1-9.0.0.1' ) );
		$this->assertFileExists( IpList::file() );
		$this->assertFalse( IpUpdates::run() );
		$this->assertSame( '', IpList::file() );
	}

	public function test_the_largest_list_fits_into_an_answer() {
		$this->assertLessThan( IpUpdates::MAX_ANSWER, 4 * IpList::MAX_PACKED / 3 * ( 1 + 1 / 64 ) + 1000 );
	}
}
