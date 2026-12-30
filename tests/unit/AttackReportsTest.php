<?php

namespace TowerHound\Tests;

use PHPUnit\Framework\TestCase;
use TowerHound\Connect\AttackReports;
use TowerHound\Connect\Connection;
use TowerHound\Connect\Sync;
use TowerHound\Support\Settings;

/**
 * Numbers of blocked attacks: sent only after an administrator agreed, and nothing but the numbers.
 *
 * @runTestsInSeparateProcesses
 * @preserveGlobalState disabled
 */
final class AttackReportsTest extends TestCase {

	const ID       = '01KD7Q3T5V7X9Z1B3D5F7H9K2M';
	const SEED     = 'ICEiIyQlJicoKSorLC0uLzAxMjM0NTY3ODk6Ozw9Pj8=';
	const ATTACKER = '45.10.20.30';

	/** What the answer to a report says about the statistics. */
	private $wanted = true;

	/** Answer to a delivery, null for one that worked. */
	private $refusal = null;

	protected function setUp(): void {
		require_once dirname( __DIR__ ) . '/connect-stubs.php';
		$GLOBALS['th_options'] = array();
		$GLOBALS['th_events']  = array();
		$GLOBALS['th_site']    = array(
			'sent' => array(),
			'api'  => function ( $path, $body ) {
				if ( '/attacks' === $path ) {
					return $this->refusal ? $this->refusal : array( 200, json_encode( array( 'accepted' => count( $body['items'] ), 'rejected' => 0, 'attack_statistics' => true ) ) );
				}
				return array(
					200,
					json_encode(
						array(
							'address'      => array( 'state' => 'confirmed', 'registered_url' => 'https://shop.example' ),
							'entitlements' => array( 'plan' => 'free', 'findings' => false, 'remote_actions' => false ),
							'settings'     => array( 'sync_interval' => 900, 'live_traffic' => 0, 'attack_statistics' => $this->wanted ),
						)
					),
				);
			},
		);

		// The firewall log is a real table, so that the query is tried as well.
		$GLOBALS['wpdb'] = new class() extends \TowerHound_Command_Database {
			public $log;
			public function get_results( $sql ) {
				return false === strpos( $sql, 'wp_th_firewall_log' ) ? parent::get_results( $sql ) : $this->log->query( $sql )->fetchAll( \PDO::FETCH_ASSOC );
			}
		};
		$GLOBALS['wpdb']->log = new \PDO( 'sqlite::memory:' );
		$GLOBALS['wpdb']->log->exec( 'CREATE TABLE wp_th_firewall_log (created_at INT, log_only INT, ip TEXT, rule_id TEXT, category TEXT, uri TEXT, excerpt TEXT, user_agent TEXT)' );
		update_option( 'home', 'https://shop.example' );
		Settings::flush_cache();
		Connection::fresh();
		Connection::save( array( 'state' => Connection::ACTIVE, 'site_id' => self::ID, 'seed' => self::SEED, 'url' => 'https://shop.example' ) );
	}

	protected function tearDown(): void {
		unset( $GLOBALS['wpdb'] );
	}

	/** Start of the hour that many hours ago. */
	private static function hour( $ago ) {
		return time() - time() % 3600 - 3600 * $ago;
	}

	private static function blocked( $time, $ip = self::ATTACKER, $category = 'sqli', $rule = 'sqli.union_select', $log_only = 0, $times = 1 ) {
		$insert = $GLOBALS['wpdb']->log->prepare( 'INSERT INTO wp_th_firewall_log VALUES (?, ?, ?, ?, ?, ?, ?, ?)' );
		for ( $i = 0; $i < $times; $i++ ) {
			$insert->execute( array( $time, $log_only, $ip, $rule, $category, '/secret-page?token=abc', 'jane@example.com', 'Mozilla/5.0' ) );
		}
	}

	/** An administrator agreed that many hours ago. */
	private static function agreed( $hours ) {
		Settings::update( array( 'attack_statistics' => 'on' ) );
		self::change( array( 'since' => self::hour( $hours ) ) );
	}

	private static function change( array $changes ) {
		\TowerHound\Support\Store::set( AttackReports::NAME, json_encode( $changes + AttackReports::state() ) );
	}

	/** Bodies of the deliveries. */
	private static function deliveries() {
		$sent = array_filter(
			$GLOBALS['th_site']['sent'],
			function ( $request ) {
				return '/attacks' === substr( $request['url'], -8 );
			}
		);
		return array_map(
			function ( $request ) {
				return json_decode( $request['body'], true );
			},
			array_values( $sent )
		);
	}

	public function test_nothing_is_sent_without_consent() {
		self::blocked( self::hour( 1 ) );
		foreach ( array( null, 'off', '', 'yes', '1', true ) as $choice ) {
			if ( null !== $choice ) {
				Settings::update( array( 'attack_statistics' => $choice ) );
			}
			Sync::run();
			$this->assertFalse( AttackReports::is_on() );
		}
		$this->assertSame( array(), self::deliveries() );
	}

	public function test_only_what_was_blocked_after_the_consent_is_sent() {
		self::blocked( self::hour( 1 ) );
		Settings::update( array( 'attack_statistics' => 'on' ) );
		Sync::run();
		$this->assertSame( array(), self::deliveries(), 'the hour is not over' );

		// Agreed in the middle of an hour.
		self::change( array( 'since' => self::hour( 1 ) + 1800 ) );
		self::blocked( self::hour( 1 ) + 1799 );
		self::blocked( self::hour( 1 ) + 1800, '45.10.20.31' );
		self::blocked( self::hour( 0 ), '45.10.20.32' );
		Sync::run();
		$this->assertSame(
			array(
				array(
					'v'     => 1,
					'site'  => array( 'url' => 'https://shop.example' ),
					'hour'  => self::hour( 1 ),
					'items' => array( array( 'ip' => '45.10.20.31', 'category' => 'sqli', 'requests' => 1 ) ),
				),
			),
			self::deliveries()
		);
	}

	public function test_only_addresses_types_and_numbers_leave_the_site() {
		self::agreed( 2 );
		update_option( \TowerHound\Support\Ip::OWN_OPTION, array( '45.50.0.1' ) );
		Settings::update( array( 'allowlist_ips' => array( '45.60.0.0/24' ) ) );
		$at = self::hour( 1 );
		self::blocked( $at, self::ATTACKER, 'sqli', 'sqli.union_select', 0, 3 );
		self::blocked( $at, self::ATTACKER, 'sqli', 'sqli.sleep', 0, 2 );
		self::blocked( $at, '::ffff:45.10.20.30', 'sqli' );
		self::blocked( $at, self::ATTACKER, 'login', 'login.lockout' );
		self::blocked( $at, '2a01:4f8:c0c:1234:aaaa::1', 'exploit', 'exploit.cve-2026-12345' );
		self::blocked( $at, '2a01:4f8:c0c:1234:bbbb::2', 'exploit', 'exploit.cve-2026-12345.upload' );
		self::blocked( $at, '45.10.20.31', 'exploit', 'exploit.cve-2026-123x' );
		// Never counted.
		foreach ( array( 'address', 'list', 'rate', 'limit', 'something_new' ) as $category ) {
			self::blocked( $at, self::ATTACKER, $category, $category . '.x' );
		}
		self::blocked( $at, self::ATTACKER, 'sqli', 'sqli.union_select', 1 );
		self::blocked( $at, self::ATTACKER, 'sqli', 'sqli.union_select', 2 );
		foreach ( array( '10.0.0.5', '127.0.0.1', '::1', '', '45.50.0.1', '45.60.0.9' ) as $ip ) {
			self::blocked( $at, $ip );
		}

		Sync::run();
		$items = self::deliveries()[0]['items'];
		$this->assertEqualsCanonicalizing(
			array(
				array( 'ip' => self::ATTACKER, 'category' => 'sqli', 'requests' => 6 ),
				array( 'ip' => '2a01:4f8:c0c:1234::/64', 'category' => 'exploit', 'requests' => 2, 'cve' => 'CVE-2026-12345' ),
				array( 'ip' => self::ATTACKER, 'category' => 'login', 'requests' => 1 ),
				array( 'ip' => '45.10.20.31', 'category' => 'exploit', 'requests' => 1 ),
			),
			$items
		);
		$this->assertSame( 6, $items[0]['requests'], 'the most requests first' );
		foreach ( $GLOBALS['th_site']['sent'] as $request ) {
			foreach ( array( 'secret-page', 'jane', 'Mozilla', '10.0.0.5' ) as $private ) {
				$this->assertStringNotContainsString( $private, (string) $request['body'] );
			}
		}
	}

	public function test_each_hour_is_sent_once_and_a_failed_one_again() {
		self::agreed( 40 );
		foreach ( array( 30, 24, 10, 1 ) as $ago ) {
			self::blocked( self::hour( $ago ) );
		}
		$this->refusal = array( 500, 'Error' );
		Sync::run();
		$this->refusal = null;
		Connection::save( array( 'wait_until' => 0 ) );
		Sync::run();
		Sync::run();
		$this->assertSame( array( self::hour( 24 ), self::hour( 24 ), self::hour( 10 ), self::hour( 1 ) ), array_column( self::deliveries(), 'hour' ), 'hours that are older than a day are left out' );
		$this->assertTrue( Connection::is_active() );
	}

	public function test_an_hour_that_is_not_accepted_does_not_hold_up_the_others() {
		self::agreed( 3 );
		self::blocked( self::hour( 2 ) );
		self::blocked( self::hour( 1 ) );
		$this->refusal = array( 422, '{"error":{"code":"validation_failed","message":"x"}}' );
		Sync::run();
		Sync::run();
		$this->assertSame( array( self::hour( 2 ), self::hour( 1 ) ), array_column( self::deliveries(), 'hour' ) );
	}

	public function test_many_hours_are_spread_over_several_syncs() {
		self::agreed( 24 );
		for ( $ago = 1; $ago <= 24; $ago++ ) {
			self::blocked( self::hour( $ago ) );
		}
		Sync::run();
		$this->assertCount( 6, self::deliveries() );
		for ( $i = 0; $i < 5; $i++ ) {
			Sync::run();
		}
		$this->assertSame( array_map( array( self::class, 'hour' ), range( 24, 1 ) ), array_column( self::deliveries(), 'hour' ) );
	}

	public function test_it_stops_when_the_service_does_not_collect_or_the_administrator_says_no() {
		self::agreed( 3 );
		self::blocked( self::hour( 2 ) );
		self::blocked( self::hour( 1 ) );
		$this->wanted = false;
		Sync::run();
		$this->assertSame( array(), self::deliveries() );

		$this->wanted  = true;
		$this->refusal = array( 200, '{"accepted":0,"rejected":0,"attack_statistics":false}' );
		Sync::run();
		$this->assertCount( 1, self::deliveries() );
		$this->assertFalse( AttackReports::state()['wanted'] );

		$this->refusal = null;
		Settings::update( array( 'attack_statistics' => 'off' ) );
		Sync::run();
		$this->assertCount( 1, self::deliveries() );
		$this->assertSame( 0, AttackReports::state()['since'] );

		// Switched on again: it begins anew, and does not make up for the time in between.
		Settings::update( array( 'attack_statistics' => 'on' ) );
		Sync::run();
		$this->assertCount( 1, self::deliveries() );
	}

	public function test_a_choice_during_a_delivery_counts() {
		self::agreed( 3 );
		self::blocked( self::hour( 2 ) );
		self::blocked( self::hour( 1 ) );
		$answer                    = $GLOBALS['th_site']['api'];
		$GLOBALS['th_site']['api'] = function ( $path, $body ) use ( $answer ) {
			if ( '/attacks' === $path ) {
				Settings::update( array( 'attack_statistics' => 'off' ) );
			}
			return $answer( $path, $body );
		};
		Sync::run();
		$this->assertCount( 1, self::deliveries() );
		$this->assertSame( array( 0, 0 ), array( AttackReports::state()['since'], AttackReports::state()['done'] ) );
	}

	public function test_a_copy_sends_nothing_and_the_end_of_the_connection_ends_the_consent() {
		self::agreed( 2 );
		self::blocked( self::hour( 1 ) );
		AttackReports::run( true );
		$this->assertCount( 1, self::deliveries() );
		self::change( array( 'done' => 0 ) );
		update_option( 'home', 'https://staging.example' );
		AttackReports::run( true );
		$this->assertCount( 1, self::deliveries() );

		update_option( 'home', 'https://shop.example' );
		Connection::end();
		$this->assertSame( '', Settings::get( 'attack_statistics' ) );
		$this->assertSame( AttackReports::DEFAULTS, AttackReports::state() );
		AttackReports::run( true );
		$this->assertCount( 1, self::deliveries() );
	}

	public function test_a_connected_site_is_asked_once_and_only_while_the_numbers_are_collected() {
		$this->assertFalse( AttackReports::is_open_question(), 'TowerHound has not said yet that it collects them' );
		Sync::run();
		$this->assertTrue( AttackReports::is_open_question() );
		$this->wanted = false;
		Sync::run();
		$this->assertFalse( AttackReports::is_open_question() );
		$this->wanted = true;
		Sync::run();
		foreach ( array( 'on', 'off' ) as $choice ) {
			Settings::update( array( 'attack_statistics' => $choice ) );
			$this->assertFalse( AttackReports::is_open_question() );
		}
	}
}
