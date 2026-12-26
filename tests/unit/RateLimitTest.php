<?php

namespace TowerHound\Tests;

use PHPUnit\Framework\TestCase;
use TowerHound\Firewall\Blocks;
use TowerHound\Firewall\Exceptions;
use TowerHound\Firewall\Firewall;
use TowerHound\Firewall\Log;
use TowerHound\Firewall\RateLimit;
use TowerHound\Support\Ip;
use TowerHound\Support\Settings;

/**
 * The limit for the requests of one address. That the database does what its stub does here was tried on MariaDB.
 */
final class RateLimitTest extends TestCase {

	const LIMIT = 30; // The lowest that can be set.

	private $globals;

	protected function setUp(): void {
		require_once dirname( __DIR__ ) . '/admin-stubs.php';
		require_once dirname( __DIR__ ) . '/rate-stubs.php';
		$this->globals               = array( $_GET, $_POST, $_SERVER );
		$GLOBALS['wpdb']             = new \TowerHound_Rate_Database();
		$GLOBALS['th_options']       = array();
		$GLOBALS['th_events']        = array();
		$GLOBALS['th_cache']         = null;
		$GLOBALS['th_cache_is_down'] = false;
		$GLOBALS['th_test']          = array(
			'hooks' => array(),
			'can'   => false,
		);

		Settings::flush_cache();
		add_option( Settings::OPTION, Settings::defaults(), '', 'no' );
		add_option( Ip::OWN_OPTION, array( '203.0.113.80' ), '', false );
		Settings::sync_boot();
		Blocks::install();
	}

	protected function tearDown(): void {
		list( $_GET, $_POST, $_SERVER ) = $this->globals;
		Settings::flush_cache();
		unset( $GLOBALS['wpdb'], $GLOBALS['th_cache'], $GLOBALS['th_cache_is_down'] );
	}

	private function switch_on( array $more = array() ) {
		Settings::update( $more + array( 'rate_limit_enabled' => '1', 'rate_limit_requests' => (string) self::LIMIT, 'rate_limit_minutes' => '10' ) );
	}

	/**
	 * Sends requests.
	 *
	 * @param int    $times  Number of requests.
	 * @param string $ip     Address of the visitor.
	 * @param array  $server More server variables.
	 * @return int How many were refused.
	 */
	private function send( $times, $ip = '198.51.100.20', array $server = array() ) {
		$_GET    = array();
		$_POST   = array();
		$_SERVER = $server + array(
			'REMOTE_ADDR'     => $ip,
			'REQUEST_METHOD'  => 'GET',
			'REQUEST_URI'     => '/shop/',
			'HTTP_USER_AGENT' => 'Mozilla/5.0',
		);
		$refused = 0;
		for ( $i = 0; $i < $times; $i++ ) {
			Settings::flush_cache();
			$GLOBALS['wpdb']->queries = array();
			try {
				Firewall::limit_rate();
			} catch ( \TowerHound_Request_Ended $end ) {
				++$refused;
			}
		}
		return $refused;
	}

	private function log_entries() {
		$entries = array();
		foreach ( preg_grep( '/^INSERT wp_th_firewall_log /', $GLOBALS['wpdb']->queries ) as $query ) {
			$entries[] = json_decode( substr( $query, strlen( 'INSERT wp_th_firewall_log ' ) ), true );
		}
		return $entries;
	}

	public function test_it_is_off_by_default_and_costs_nothing() {
		$this->assertFalse( Settings::defaults()['rate_limit_enabled'] );
		$this->assertSame( 0, Settings::boot()['rate_limit'] );
		$this->assertSame( 0, $this->send( 1000 ) );
		$this->assertSame( array(), $GLOBALS['wpdb']->queries );
	}

	public function test_flags_from_before_the_update_leave_it_off() {
		update_option( Settings::BOOT_OPTION, array( 'firewall' => true, 'login' => true, 'ip_source' => 'remote_addr' ), true );
		$this->assertSame( 0, $this->send( 1000 ) );
	}

	public function test_the_first_request_over_the_limit_is_refused() {
		$this->switch_on();
		$this->assertSame( 0, $this->send( self::LIMIT ) );
		$this->assertSame( 1, $this->send( 1 ) );
		$this->assertSame( 5, $this->send( 5 ) );
		$this->assertSame( 0, $this->send( 1, '198.51.100.21' ), 'another visitor' );
	}

	public function test_a_request_below_the_limit_costs_one_statement() {
		$this->switch_on();
		$this->send( 1 );
		$this->assertCount( 1, preg_grep( '/^DELETE/', $GLOBALS['wpdb']->queries, PREG_GREP_INVERT ) );
	}

	public function test_the_limit_ends_after_the_time_that_was_set_and_is_not_extended() {
		$this->switch_on();
		$this->send( self::LIMIT + 1 );
		$until = $GLOBALS['wpdb']->rates['198.51.100.20'][1];
		$this->assertEqualsWithDelta( time() + 600, $until, 2 );
		$this->send( 1 );
		$row = $GLOBALS['wpdb']->rates['198.51.100.20'];
		$this->assertSame( 50, $this->send( 50 ) );
		$this->assertSame( $row, $GLOBALS['wpdb']->rates['198.51.100.20'], 'a flood changes nothing in the row' );
		$this->assertSame( $until, $row[1] );

		$GLOBALS['wpdb']->rates['198.51.100.20'][1] = time();
		$this->assertSame( 0, $this->send( self::LIMIT ) );
		$this->assertSame( 1, $this->send( 1 ) );
	}

	public function test_counts_start_again_every_minute() {
		$this->switch_on();
		$this->send( self::LIMIT );
		$this->assertEqualsWithDelta( time() + 60, $GLOBALS['wpdb']->rates['198.51.100.20'][1], 2 );
		$GLOBALS['wpdb']->rates['198.51.100.20'][1] = time();
		$this->assertSame( 0, $this->send( self::LIMIT ) );
	}

	public function test_a_refused_request_is_logged() {
		$this->switch_on();
		$this->send( self::LIMIT + 1 );
		$entries = $this->log_entries();
		$this->assertCount( 1, $entries );
		$this->assertSame( array( 'rate.limit', 'rate', '198.51.100.20', Log::REFUSED, '30/min' ), array( $entries[0]['rule_id'], $entries[0]['category'], $entries[0]['ip'], $entries[0]['log_only'], $entries[0]['excerpt'] ) );
		$this->assertNull( Exceptions::from_entry( $entries[0] ), 'there is no rule to make an exception from' );

		$GLOBALS['wpdb']->var = '17'; // An entry of the last minute.
		$this->send( 1 );
		$this->assertSame( array(), $this->log_entries() );
	}

	public function test_log_only_mode_records_and_lets_through() {
		$this->switch_on( array( 'firewall_log_only' => true ) );
		$this->assertSame( 0, $this->send( self::LIMIT + 1 ) );
		$this->assertSame( Log::LOG_ONLY, $this->log_entries()[0]['log_only'] );
	}

	public function test_log_only_mode_counts_without_the_inspection() {
		$this->switch_on( array( 'firewall_log_only' => true, 'firewall_enabled' => false ) );
		$this->assertTrue( Settings::firewall_log_only() );
		$this->assertSame( 0, $this->send( self::LIMIT + 5 ) );
	}

	public function test_administrators_are_not_limited() {
		$this->switch_on();
		$GLOBALS['th_test']['can'] = true;
		$this->assertSame( 0, $this->send( 3 * self::LIMIT ) );
		$this->assertSame( array(), $this->log_entries() );
	}

	public function test_always_allowed_addresses_are_not_limited() {
		$this->switch_on( array( 'allowlist_ips' => '198.51.100.0/24' ) );
		$this->assertSame( 0, $this->send( 3 * self::LIMIT ) );
		$this->assertSame( 0, $this->send( 3 * self::LIMIT, '::ffff:198.51.100.20' ) );
	}

	public function test_the_site_itself_is_not_limited() {
		$this->switch_on();
		$this->assertSame( 0, $this->send( 3 * self::LIMIT, '203.0.113.80' ), 'noted earlier' );
		$this->assertSame( 0, $this->send( 3 * self::LIMIT, '192.0.2.5', array( 'SERVER_ADDR' => '192.0.2.5' ) ) );
	}

	/**
	 * Addresses that a proxy next to the web server has.
	 */
	public function test_internal_addresses_are_not_counted() {
		$this->switch_on();
		foreach ( array( '127.0.0.1', '::1', '10.0.0.7', '172.17.0.1', '::ffff:172.17.0.1', 'fd00::1' ) as $ip ) {
			$this->assertSame( 0, $this->send( 2 * self::LIMIT, $ip ), $ip );
		}
		$this->assertSame( array(), $GLOBALS['wpdb']->rates );
	}

	public function test_visitors_behind_a_proxy_are_counted_one_by_one() {
		$this->switch_on( array( 'ip_source' => 'x_forwarded_for' ) );
		for ( $i = 1; $i <= 3; $i++ ) {
			$this->assertSame( 0, $this->send( self::LIMIT, '10.0.0.7', array( 'HTTP_X_FORWARDED_FOR' => '198.51.100.' . $i ) ) );
		}
		// What the visitor writes into the header does not make another visitor.
		$this->assertSame( 1, $this->send( 1, '10.0.0.7', array( 'HTTP_X_FORWARDED_FOR' => '192.0.2.99, 198.51.100.3' ) ) );
	}

	public function test_a_made_up_header_does_not_get_around_the_limit() {
		$this->switch_on();
		$this->send( self::LIMIT, '198.51.100.20', array( 'HTTP_X_FORWARDED_FOR' => '192.0.2.1', 'HTTP_CF_CONNECTING_IP' => '192.0.2.1' ) );
		$this->assertSame( 1, $this->send( 1, '198.51.100.20', array( 'HTTP_X_FORWARDED_FOR' => '192.0.2.2', 'HTTP_CF_CONNECTING_IP' => '192.0.2.2' ) ) );
	}

	public function test_an_ipv6_network_counts_as_one_address() {
		$this->switch_on();
		for ( $i = 1; $i <= self::LIMIT; $i++ ) {
			$this->assertSame( 0, $this->send( 1, '2a01:4f8:1:2::' . dechex( $i ) ) );
		}
		$this->assertSame( 1, $this->send( 1, '2a01:4f8:1:2:ffff::1' ) );
		$this->assertSame( 0, $this->send( 1, '2a01:4f8:1:3::1' ) );
		$this->assertSame( array( '2a01:4f8:1:2::/64', '2a01:4f8:1:3::/64' ), array_keys( $GLOBALS['wpdb']->rates ) );
	}

	/**
	 * A server that listens for both names IPv4 visitors like this. They must not end up in one network.
	 */
	public function test_ipv4_addresses_in_their_ipv6_form() {
		$this->switch_on();
		$this->send( 1, '::ffff:198.51.100.20' );
		$this->send( 1, '::ffff:198.51.100.21' );
		$this->assertSame( array( '198.51.100.20', '198.51.100.21' ), array_keys( $GLOBALS['wpdb']->rates ) );
		$this->assertSame( array( '', '::1', '198.51.100.20', 'x' ), array_map( array( Ip::class, 'unmap' ), array( '', '::1', '198.51.100.20', 'x' ) ) );
	}

	/**
	 * @testWith ["104.16.9.9"]
	 *           ["::ffff:104.16.9.9"]
	 */
	public function test_visitors_behind_cloudflare_are_counted_one_by_one( $edge ) {
		$this->switch_on();
		update_option( 'siteurl', 'https://example.org', true );
		$GLOBALS['th_dns'] = array( 'answer' => array( '104.21.5.6' ) );
		$this->assertSame( 5, $this->send( self::LIMIT + 5, $edge, array( 'HTTP_CF_CONNECTING_IP' => '198.51.100.66' ) ) );
		$this->assertSame( 0, $this->send( 1, $edge, array( 'HTTP_CF_CONNECTING_IP' => '198.51.100.67' ) ) );
	}

	/**
	 * With the address itself in the log, a network could add an entry for each address it has.
	 */
	public function test_the_log_names_the_ipv6_network() {
		$this->switch_on();
		$this->send( self::LIMIT, '2a01:4f8:1:2::1' );
		foreach ( array( '2a01:4f8:1:2::5', '2a01:4f8:1:2::6' ) as $ip ) {
			$this->assertSame( 1, $this->send( 1, $ip ) );
			$entry = $this->log_entries()[0];
			$this->assertSame( array( '2a01:4f8:1:2::/64', '30/min, ' . $ip ), array( $entry['ip'], $entry['excerpt'] ) );
			$this->assertCount( 1, preg_grep( "/SELECT id .* ip = '2a01:4f8:1:2::\/64'/", $GLOBALS['wpdb']->queries ) );
		}
		$this->assertTrue( Settings::allow_ip( $entry['ip'] ) );
		$this->assertSame( 0, $this->send( 5, '2a01:4f8:1:2::7' ) );
		$this->assertFalse( Settings::allow_ip( '2a01:4f8:1:2::/640' ) );
	}

	public function test_the_settings_find_out_whether_it_works() {
		$this->assertTrue( RateLimit::works() );
		$GLOBALS['wpdb']->is_down = true; // For example SQLite, which does not know the statement.
		$this->assertFalse( RateLimit::works() );
		$this->assertFalse( $GLOBALS['wpdb']->is_quiet, 'other errors are logged as before' );
		$GLOBALS['th_cache'] = array();
		$this->assertTrue( RateLimit::works() );
	}

	public function test_an_object_cache_replaces_the_table() {
		$GLOBALS['th_cache'] = array();
		$this->switch_on();
		// The minute can end in between.
		$refused = $this->send( self::LIMIT ) + $this->send( self::LIMIT );
		$this->assertGreaterThan( 0, $refused );
		$this->assertSame( array(), $GLOBALS['wpdb']->rates );
		$limited = 'limited_' . md5( '198.51.100.20' );
		$this->assertSame( 600, $GLOBALS['th_cache'][ $limited ][1] );
		$this->assertSame( 1, $this->send( 1 ) );

		unset( $GLOBALS['th_cache'][ $limited ] );
		$this->assertSame( 0, $this->send( 1, '198.51.100.21' ) );
		$this->assertSame( array(), $GLOBALS['wpdb']->queries );
	}

	public function test_the_table_counts_when_the_object_cache_cannot() {
		$GLOBALS['th_cache']         = array();
		$GLOBALS['th_cache_is_down'] = true;
		$this->switch_on();
		$this->assertSame( 0, $this->send( self::LIMIT ) );
		$this->assertSame( 1, $this->send( 1 ) );
	}

	public function test_requests_go_on_when_the_database_fails() {
		$this->switch_on();
		$GLOBALS['wpdb']->insert_id = 999; // Of an earlier statement.
		$GLOBALS['wpdb']->is_down   = true;
		$this->assertSame( 0, $this->send( 2 * self::LIMIT ) );
	}

	public function test_a_lower_limit_counts_at_once() {
		$this->switch_on( array( 'rate_limit_requests' => 1000 ) );
		$this->assertSame( 0, $this->send( 100 ) );
		$this->switch_on();
		$this->assertSame( 1, $this->send( 1 ) );
	}

	public function test_settings_stay_within_their_range() {
		$low  = array( 'rate_limit_requests' => 30, 'rate_limit_minutes' => 1 );
		$high = array( 'rate_limit_requests' => 100000, 'rate_limit_minutes' => 1440 );
		$this->assertSame( $low, Settings::sanitize( array( 'rate_limit_requests' => '0', 'rate_limit_minutes' => '-5' ) ) );
		$this->assertSame( $low, Settings::sanitize( array( 'rate_limit_requests' => 'x', 'rate_limit_minutes' => array() ) ) );
		$this->assertSame( $high, Settings::sanitize( array( 'rate_limit_requests' => '999999999', 'rate_limit_minutes' => '99999' ) ) );
	}

	public function test_old_rows_are_deleted() {
		RateLimit::prune( 2000 );
		$this->assertMatchesRegularExpression( '/^DELETE FROM wp_th_rates WHERE ends_at <= \d+ LIMIT 2000$/', end( $GLOBALS['wpdb']->queries ) );
	}
}
