<?php

namespace TowerHound\Tests;

use PHPUnit\Framework\TestCase;
use TowerHound\Firewall\Blocks;
use TowerHound\Firewall\Firewall;
use TowerHound\Firewall\RuleSet;
use TowerHound\Firewall\Traffic;
use TowerHound\Support\Ip;
use TowerHound\Support\Schema;
use TowerHound\Support\Settings;

/**
 * Blocked addresses and what a request costs.
 */
final class BlocksTest extends TestCase {

	private $globals;

	protected function setUp(): void {
		require_once dirname( __DIR__ ) . '/admin-stubs.php';
		require_once dirname( __DIR__ ) . '/option-stubs.php';
		$this->globals         = array( $_GET, $_POST, $_SERVER );
		$GLOBALS['wpdb']       = new \TowerHound_Counting_Database();
		$GLOBALS['th_options'] = array();
		$GLOBALS['th_events']  = array();
		$GLOBALS['th_test']    = array(
			'hooks' => array(),
			'can'   => false,
		);
		$_GET                  = array( 's' => 'boots' );
		$_POST                 = array();
		$_SERVER               = array(
			'REMOTE_ADDR'     => '198.51.100.20',
			'REQUEST_METHOD'  => 'GET',
			'REQUEST_URI'     => '/shop/?s=boots',
			'HTTP_USER_AGENT' => 'Mozilla/5.0',
		);

		// The state after activation.
		Settings::flush_cache();
		add_option( Settings::OPTION, Settings::defaults(), '', 'no' );
		Settings::sync_boot();
		Blocks::install();
		RuleSet::install();
		Traffic::install();
		update_option( Schema::VERSION_OPTION, Schema::VERSION, true );
		$this->new_request();
	}

	protected function tearDown(): void {
		list( $_GET, $_POST, $_SERVER ) = $this->globals;
		Settings::flush_cache();
		unset( $GLOBALS['wpdb'] );
	}

	private function new_request() {
		Settings::flush_cache();
		RuleSet::forget();
		$GLOBALS['wpdb']->queries = array();
	}

	/**
	 * Everything the plugin does for a visitor before and after WordPress builds the page.
	 */
	private function visit() {
		Schema::maybe_upgrade();
		Settings::boot();
		Traffic::register();
		Firewall::check_address();
		Firewall::inspect();
	}

	public function test_a_clean_request_costs_no_query() {
		$this->visit();
		$this->assertSame( array(), $GLOBALS['wpdb']->queries );
	}

	public function test_a_clean_request_costs_no_query_with_a_full_list() {
		for ( $i = 0; $i < Blocks::MAX; $i++ ) {
			$range = $i % 2 ? '10.' . intdiv( $i, 256 ) . '.' . $i % 256 . '.0/24' : '192.0.' . intdiv( $i, 256 ) . '.' . $i % 256;
			$this->assertSame( 'ip_blocked', Blocks::add( $range, 'forever' ) );
		}
		$this->assertCount( Blocks::MAX, Blocks::active() );
		$this->new_request();
		$this->visit();
		$this->assertSame( array(), $GLOBALS['wpdb']->queries );
	}

	public function test_the_query_counter_notices_options_that_are_not_autoloaded() {
		Settings::get( 'ip_source' );
		$this->assertSame( array( 'SELECT option towerhound_settings' ), $GLOBALS['wpdb']->queries );
	}

	public function test_a_blocked_address_is_refused_and_logged() {
		Blocks::add( '198.51.100.0/24', 'hour' );
		$this->new_request();
		try {
			$this->visit();
			$this->fail( 'not refused' );
		} catch ( \TowerHound_Request_Ended $end ) {
			$log = preg_grep( '/^INSERT wp_th_firewall_log .*"ip.blocked"/', $GLOBALS['wpdb']->queries );
			$this->assertCount( 1, $log );
		}
	}

	public function test_a_blocked_address_fills_the_log_only_once_a_minute() {
		Blocks::add( '198.51.100.20', 'hour' );
		$GLOBALS['wpdb']->var = '17'; // An entry of the last minute.
		$this->new_request();
		try {
			$this->visit();
			$this->fail( 'not refused' );
		} catch ( \TowerHound_Request_Ended $end ) {
			$this->assertSame( array(), preg_grep( '/^INSERT/', $GLOBALS['wpdb']->queries ) );
		}
	}

	public function test_always_allowed_addresses_and_administrators_get_through() {
		Blocks::add( '198.51.100.0/24', 'hour' );
		$GLOBALS['th_test']['can'] = true;
		$this->visit();

		$GLOBALS['th_test']['can'] = false;
		Settings::update( array( 'allowlist_ips' => "198.51.100.20\n" ) );
		$this->visit();
		$this->addToAssertionCount( 1 ); // Neither request was ended.
	}

	public function test_the_address_comes_from_the_selected_source() {
		Settings::update( array( 'ip_source' => 'x_real_ip' ) );
		Blocks::add( '203.0.113.9', 'hour' );
		$_SERVER['HTTP_X_REAL_IP'] = '203.0.113.9';
		$this->visit(); // Not sent by a proxy.
		$_SERVER['REMOTE_ADDR'] = '10.0.0.2';
		$this->expectException( \TowerHound_Request_Ended::class );
		$this->visit();
	}

	public function test_an_address_that_was_blocked_in_its_ipv6_form_stays_blocked() {
		Blocks::add( '::ffff:198.51.100.20', 'hour' );
		$this->assertSame( '::ffff:198.51.100.20', Blocks::find( '198.51.100.20' ) );
		$this->assertSame( '', Blocks::find( '198.51.100.21' ) );
		$this->assertSame( 'ip_unblocked', Blocks::remove( Blocks::find( '198.51.100.20' ) ) );
	}

	public function test_durations_and_end() {
		$now = time();
		foreach ( array(
			'hour'    => 3600,
			'day'     => 86400,
			'week'    => 604800,
			'forever' => 0,
		) as $duration => $seconds ) {
			Blocks::add( '203.0.113.9', $duration );
			$until = Blocks::active()['203.0.113.9'][1];
			$this->assertEqualsWithDelta( $seconds > 0 ? $now + $seconds : 0, $until, 2, $duration );
		}
		$this->assertCount( 1, Blocks::active() );

		update_option( Blocks::OPTION, array( '203.0.113.9' => array( $now - 7200, $now - 1 ) ), true );
		$this->assertSame( '', Blocks::find( '203.0.113.9' ) );
		$this->assertSame( array(), Blocks::active() );
		Blocks::prune();
		$this->assertSame( array(), get_option( Blocks::OPTION ) );
	}

	public function test_the_list_holds_1000_and_ended_blocks_make_room() {
		$now  = time();
		$list = array();
		for ( $i = 0; $i < 1000; $i++ ) {
			$list[ '10.0.' . intdiv( $i, 256 ) . '.' . $i % 256 ] = array( $now, 0 );
		}
		update_option( Blocks::OPTION, $list, true );
		$this->assertSame( 'block_full', Blocks::add( '203.0.113.9', 'hour' ) );
		$this->assertSame( 'ip_blocked', Blocks::add( '10.0.0.5', 'hour' ), 'a block that exists can be changed' );
		$this->assertCount( 1000, Blocks::active() );

		$list['10.0.0.1'][1] = $now - 1;
		update_option( Blocks::OPTION, $list, true );
		$this->assertSame( 'ip_blocked', Blocks::add( '203.0.113.9', 'hour' ) );
	}

	public function test_find_remove_and_search() {
		Blocks::add( '203.0.113.0/24', 'week' );
		Blocks::add( '2001:db8:1::/48', 'week' );
		$this->assertSame( '203.0.113.0/24', Blocks::find( '203.0.113.200' ) );
		$this->assertSame( '2001:db8:1::/48', Blocks::find( '2001:db8:1:2::3' ) );
		$this->assertSame( '', Blocks::find( '203.0.114.1' ) );
		$this->assertSame( '', Blocks::find( '' ) );
		$this->assertSame( array( '203.0.113.0/24' ), array_keys( Blocks::search( '203.0.113.77' ) ) );
		$this->assertSame( array( '2001:db8:1::/48' ), array_keys( Blocks::search( 'DB8' ) ) );
		$this->assertSame( 'ip_unblocked', Blocks::remove( '203.0.113.0/24' ) );
		$this->assertSame( 'block_missing', Blocks::remove( '203.0.113.0/24' ) );
		$this->assertSame( '', Blocks::find( '203.0.113.200' ) );
	}

	public function test_a_block_that_could_not_be_stored_is_not_called_a_success() {
		Blocks::add( '203.0.113.9', 'week' );
		$GLOBALS['wpdb']->is_locked = true;
		$this->assertSame( 'block_failed', Blocks::add( '203.0.113.10', 'week' ) );
		$this->assertSame( 'block_failed', Blocks::remove( '203.0.113.9' ) );
	}

	public function refusals() {
		return array(
			'other address'               => array( '203.0.113.9', '' ),
			'other range'                 => array( '203.0.113.0/24', '' ),
			'own address'                 => array( '198.51.100.20', 'block_self' ),
			'range with own address'      => array( '198.51.100.99/16', 'block_self' ),
			'server'                      => array( '192.0.2.1', 'block_server' ),
			'range with the server'       => array( '192.0.2.0/28', 'block_server' ),
			'loopback'                    => array( '::1', 'block_server' ),
			'allowed address'             => array( '203.0.114.5', 'block_allowed' ),
			'inside an allowed range'     => array( '10.1.2.0/24', 'block_allowed' ),
			'range around an allowed one' => array( '203.0.114.0/24', '' ),
			'too large'                   => array( '64.0.0.0/7', 'block_invalid' ),
			'too large in IPv6 form'      => array( '::ffff:64.0.0.0/98', 'block_invalid' ),
			'own address in IPv6 form'    => array( '::ffff:198.51.100.20', 'block_self' ),
			'allowed in IPv6 form'        => array( '::ffff:10.1.2.0/120', 'block_allowed' ),
			'too large IPv6'              => array( '2000::/3', 'block_invalid' ),
			'no address'                  => array( 'example.org', 'block_invalid' ),
			'empty'                       => array( '', 'block_invalid' ),
		);
	}

	/**
	 * @dataProvider refusals
	 */
	public function test_refusal( $typed, $code ) {
		$allowed = array( '203.0.114.5', '10.0.0.0/8' );
		$this->assertSame( $code, Blocks::refusal( Ip::normalize_range( $typed ), '198.51.100.20', array( '127.0.0.1', '::1', '192.0.2.1', '' ), $allowed ) );
	}
}
