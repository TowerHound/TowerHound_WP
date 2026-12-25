<?php

namespace TowerHound\Tests;

use PHPUnit\Framework\TestCase;
use TowerHound\Connect\Connection;
use TowerHound\Connect\PanelTraffic;
use TowerHound\Connect\Sync;
use TowerHound\Firewall\Traffic;
use TowerHound\Support\Store;

/**
 * Live traffic in the panel: what leaves the site, when it starts, and that it always ends.
 *
 * @runTestsInSeparateProcesses
 * @preserveGlobalState disabled
 */
final class PanelTrafficTest extends TestCase {

	const ID   = '01KD7Q3T5V7X9Z1B3D5F7H9K2M';
	const SEED = 'ICEiIyQlJicoKSorLC0uLzAxMjM0NTY3ODk6Ozw9Pj8=';

	/** Seconds that TowerHound answers. */
	private $seconds = 100;

	/** Answer to a delivery, null for one that worked. */
	private $refusal = null;

	protected function setUp(): void {
		require_once dirname( __DIR__ ) . '/connect-stubs.php';
		$GLOBALS['th_options'] = array();
		$GLOBALS['th_events']  = array();
		$GLOBALS['th_site']    = array(
			'sent' => array(),
			'api'  => function ( $path, $body ) {
				if ( '/traffic' === $path ) {
					return $this->refusal ? $this->refusal : array( 200, json_encode( array( 'accepted' => count( $body['requests'] ), 'live_traffic' => $this->seconds ) ) );
				}
				return array(
					200,
					json_encode(
						array(
							'address'      => array( 'state' => 'confirmed', 'registered_url' => 'https://shop.example' ),
							'entitlements' => array( 'plan' => 'paid', 'findings' => false, 'remote_actions' => true ),
							'settings'     => array( 'sync_interval' => 900, 'live_traffic' => $this->seconds ),
						)
					),
				);
			},
		);

		// Rows of the traffic table, as the two queries of the Traffic class read them.
		$GLOBALS['wpdb'] = new class() extends \TowerHound_Command_Database {
			public $traffic = array();
			public function get_var( $sql ) {
				return 'SELECT MAX(id) FROM wp_th_traffic' === $sql ? ( $this->traffic ? max( array_keys( $this->traffic ) ) : null ) : parent::get_var( $sql );
			}
			public function get_results( $sql ) {
				if ( ! preg_match( '/FROM wp_th_traffic WHERE id > (\d+) AND created_at > \d+ ORDER BY id DESC LIMIT (\d+)$/', $sql, $m ) ) {
					return parent::get_results( $sql );
				}
				$rows = array_filter(
					$this->traffic,
					function ( $row ) use ( $m ) {
						return $row['id'] > $m[1];
					}
				);
				return array_slice( array_reverse( $rows ), 0, (int) $m[2] );
			}
		};
		update_option( 'home', 'https://shop.example' );
		Traffic::install();
		Connection::fresh();
		Connection::save( array( 'state' => Connection::ACTIVE, 'site_id' => self::ID, 'seed' => self::SEED, 'url' => 'https://shop.example' ) );
	}

	protected function tearDown(): void {
		unset( $GLOBALS['wpdb'] );
	}

	private static function visit( $id, array $changes = array() ) {
		$GLOBALS['wpdb']->traffic[ $id ] = $changes + array( 'id' => (string) $id, 'created_at' => (string) time(), 'ip' => '203.0.113.9', 'method' => 'GET', 'path' => '/a', 'status' => '200', 'blocked' => '0', 'user_agent' => 'Mozilla/5.0' );
	}

	/** Lets the pause between two deliveries be over. */
	private static function later() {
		$mark = explode( '|', Store::get( PanelTraffic::MARK ) );
		Store::set( PanelTraffic::MARK, $mark[0] . '|' . ( time() - PanelTraffic::EVERY ) );
	}

	/** @return array[] Bodies of the deliveries. */
	private static function deliveries() {
		$out = array();
		foreach ( $GLOBALS['th_site']['sent'] as $request ) {
			if ( '/traffic' === substr( $request['url'], -8 ) ) {
				$out[] = json_decode( $request['body'], true );
			}
		}
		return $out;
	}

	public function test_a_visitor_costs_no_query_and_nothing_is_recorded_until_somebody_watches() {
		self::visit( 1 );
		$GLOBALS['wpdb']->queries = array();
		$this->assertFalse( Traffic::is_recording() );
		PanelTraffic::finish();
		PanelTraffic::send( true );
		$this->assertSame( array(), $GLOBALS['wpdb']->queries );
		$this->assertSame( array(), self::deliveries() );
	}

	public function test_the_report_starts_it_and_only_later_requests_are_sent() {
		self::visit( 1 ); // Recorded for the screen in WordPress.
		Sync::run();
		$this->assertTrue( Traffic::is_recording() );
		$this->assertSame( array(), self::deliveries() );

		self::visit( 2, array( 'method' => 'POST', 'path' => '/wp-login.php', 'status' => '403', 'blocked' => '1' ) );
		self::visit( 3, array( 'ip' => '' ) );
		PanelTraffic::send( false );
		$sent = self::deliveries();
		$this->assertCount( 1, $sent );
		$this->assertSame( array( 'v', 'site', 'now', 'requests' ), array_keys( $sent[0] ) );
		$this->assertSame( array( 'url' => 'https://shop.example' ), $sent[0]['site'] );
		$this->assertSame(
			array(
				array( 'id' => 2, 'at' => $sent[0]['requests'][0]['at'], 'ip' => '203.0.113.9', 'method' => 'POST', 'path' => '/wp-login.php', 'status' => 403, 'blocked' => true ),
				array( 'id' => 3, 'at' => $sent[0]['requests'][1]['at'], 'ip' => null, 'method' => 'GET', 'path' => '/a', 'status' => 200, 'blocked' => false ),
			),
			$sent[0]['requests']
		);
		$this->assertStringNotContainsString( 'Mozilla', end( $GLOBALS['th_site']['sent'] )['body'] );
	}

	public function test_at_most_every_five_seconds_and_the_newest_when_there_are_many() {
		PanelTraffic::watch( 100, self::ID );
		self::visit( 1 );
		PanelTraffic::send( false );
		self::visit( 2 );
		PanelTraffic::send( false );
		$this->assertCount( 1, self::deliveries() );

		$this->assertSame( 5, PanelTraffic::delay( 1000, 1000 ) );
		$this->assertSame( 2, PanelTraffic::delay( 1003, 1000 ) );
		$this->assertSame( 0, PanelTraffic::delay( 1005, 1000 ) );
		$this->assertSame( 5, PanelTraffic::delay( 1000, 9000 ), 'the clock was changed' );

		for ( $id = 3; $id <= 300; $id++ ) {
			self::visit( $id );
		}
		self::later();
		PanelTraffic::send( false );
		$ids = array_column( self::deliveries()[1]['requests'], 'id' );
		$this->assertSame( range( 101, 300 ), $ids );
	}

	public function test_it_ends_by_itself_and_never_goes_on_longer_than_two_minutes() {
		foreach ( array( 100000, 121 ) as $seconds ) {
			PanelTraffic::stop();
			PanelTraffic::watch( $seconds, self::ID );
			$this->assertSame( 120, Traffic::panel_end() - time() );
		}
		foreach ( array( '100', 1.5, null, -5, array(), true ) as $seconds ) {
			PanelTraffic::stop();
			PanelTraffic::watch( $seconds, self::ID );
			$this->assertFalse( Traffic::is_recording(), json_encode( $seconds ) );
		}

		// Nobody moves the end any more.
		PanelTraffic::watch( 100, self::ID );
		update_option( Traffic::PANEL, time(), true );
		self::visit( 1 );
		$this->assertFalse( Traffic::is_recording() );
		PanelTraffic::send( false );
		$this->assertSame( array(), self::deliveries() );
	}

	public function test_an_end_that_hardly_moves_is_not_written_again() {
		PanelTraffic::watch( 100, self::ID );
		$GLOBALS['wpdb']->queries = array();
		PanelTraffic::watch( 100, self::ID );
		$this->assertSame( array(), $GLOBALS['wpdb']->queries );
		update_option( Traffic::PANEL, time() + 79, true );
		PanelTraffic::watch( 100, self::ID );
		$this->assertGreaterThanOrEqual( 99, Traffic::panel_end() - time() );
	}

	public function answers() {
		return array(
			'nobody watches any more' => array( null, 0 ),
			'unreachable'             => array( array( 0, '' ), 100 ),
			'too many'                => array( array( 429, '{"error":{"code":"rate_limited"}}' ), 100 ),
			'an older service'        => array( array( 404, 'Not found' ), 100 ),
			'something else'          => array( array( 200, '{"live_traffic":"100"}' ), 100 ),
		);
	}

	/**
	 * @dataProvider answers
	 */
	public function test_it_stops_on_every_other_answer_and_forgets_what_was_not_sent( $refusal, $seconds ) {
		PanelTraffic::watch( 100, self::ID );
		self::visit( 1 );
		$this->refusal = $refusal;
		$this->seconds = $seconds;
		PanelTraffic::send( true );
		$this->assertCount( 1, self::deliveries() );
		$this->assertFalse( Traffic::is_recording() );
		$this->assertSame( '', Store::get( PanelTraffic::MARK ) );
		$this->assertTrue( Connection::is_active(), 'only a report ends the connection' );

		$this->refusal = null;
		$this->seconds = 100;
		PanelTraffic::watch( 100, self::ID );
		PanelTraffic::send( false );
		$this->assertCount( 1, self::deliveries(), 'an old request is not sent later' );
	}

	public function test_a_moved_copied_or_disconnected_site_sends_nothing() {
		PanelTraffic::watch( 100, self::ID );
		self::visit( 1 );
		update_option( 'home', 'https://staging.example' );
		PanelTraffic::send( false );
		$this->assertFalse( Traffic::is_recording() );

		update_option( 'home', 'https://shop.example' );
		PanelTraffic::watch( 100, self::ID );
		self::visit( 2 );
		Connection::end();
		$this->assertFalse( Traffic::is_recording() );
		PanelTraffic::send( false );
		$this->assertSame( array(), self::deliveries() );
	}

	public function test_a_connection_that_ends_before_the_answer_is_there_stops_it() {
		$answer = $GLOBALS['th_site']['api'];
		// Another request ends the connection; this one still has the settings from before.
		$GLOBALS['th_site']['api'] = function ( $path, $body ) use ( $answer ) {
			$end = get_option( Traffic::PANEL, 0 );
			Connection::end();
			update_option( Traffic::PANEL, $end, true );
			return $answer( $path, $body );
		};
		PanelTraffic::watch( 60, self::ID );
		self::visit( 1 );
		PanelTraffic::send( true );
		$this->assertCount( 1, self::deliveries() );
		$this->assertSame( 0, Traffic::panel_end() );
		$this->assertSame( '', Store::get( PanelTraffic::MARK ) );

		// The same with the answer to a report, and with an answer for the connection from before.
		Connection::save( array( 'state' => Connection::ACTIVE, 'site_id' => self::ID, 'seed' => self::SEED, 'url' => 'https://shop.example' ) );
		Sync::run();
		$this->assertSame( 0, Traffic::panel_end() );
		$GLOBALS['th_site']['api'] = $answer;
		Connection::save( array( 'state' => Connection::ACTIVE, 'site_id' => self::ID, 'seed' => self::SEED, 'url' => 'https://shop.example' ) );
		PanelTraffic::watch( 100, '01KD7Q3T5V7X9Z1B3D5F7H9K2N' );
		$this->assertSame( 0, Traffic::panel_end() );
		PanelTraffic::watch( 100, self::ID );
		$this->assertGreaterThan( 0, Traffic::panel_end() );
	}

	public function test_the_deletion_is_planned_for_the_panel_too() {
		PanelTraffic::watch( 100, self::ID );
		$this->assertLessThan( time() + Traffic::KEEP, wp_next_scheduled( Traffic::HOOK ) );
		Traffic::clear();
		$this->assertFalse( Traffic::is_recording() );
	}

	public function test_the_owner_of_the_site_can_switch_it_off() {
		define( 'TOWERHOUND_NO_PANEL_TRAFFIC', true );
		Sync::run();
		$this->assertSame( 'off', json_decode( $GLOBALS['th_site']['sent'][0]['body'], true )['live_traffic'] );
		$this->assertFalse( Traffic::is_recording() );
	}
}
