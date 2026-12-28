<?php

namespace TowerHound\Tests;

use PHPUnit\Framework\TestCase;
use TowerHound\Admin\Actions;
use TowerHound\Connect\Commands;
use TowerHound\Connect\Connection;
use TowerHound\Connect\KeyPair;
use TowerHound\Connect\Registration;
use TowerHound\Connect\Report;
use TowerHound\Connect\Sync;
use TowerHound\Firewall\Blocks;
use TowerHound\Scanner\ScanRunner;

/**
 * What the site sends, when, and which commands it carries out.
 *
 * @runTestsInSeparateProcesses
 * @preserveGlobalState disabled
 */
final class ConnectionTest extends TestCase {

	const ID   = '01KD7Q3T5V7X9Z1B3D5F7H9K2M';
	const KEY  = 'th_lic_0123456789abcdefghijABCDEFGHIJ01';
	const SEED = 'ICEiIyQlJicoKSorLC0uLzAxMjM0NTY3ODk6Ozw9Pj8=';

	protected function setUp(): void {
		require_once dirname( __DIR__ ) . '/connect-stubs.php';
		$GLOBALS['th_options'] = array();
		$GLOBALS['th_events']  = array();
		$GLOBALS['wpdb']       = new \TowerHound_Command_Database();
		$GLOBALS['th_site']    = array(
			'sent' => array(),
			'api'  => array( $this, 'api' ),
		);
		update_option( 'home', 'https://shop.example' );
	}

	/** Answers like TowerHound. */
	public function api( $path, $body ) {
		$plan = array( 'plan' => 'paid', 'findings' => true, 'remote_actions' => true );
		switch ( $path ) {
			case '/register':
				return isset( $body['email'] )
					? self::json( 202, array( 'site_id' => self::ID, 'state' => 'pending_confirmation', 'expires_at' => time() + 604800 ) )
					: self::json( 201, array( 'site_id' => self::ID, 'state' => 'active', 'license' => array( 'plan' => 'paid', 'hint' => 'th_lic_0123' ), 'entitlements' => $plan ) );
			case '/deregister':
				return self::json( 200, array( 'state' => 'revoked' ) );
			case '/sync':
				return self::json( 200, array( 'address' => array( 'state' => 'confirmed', 'registered_url' => $body['site']['url'] ), 'entitlements' => $plan, 'commands' => array() ) );
			default:
				return self::json( 200, array( 'id' => 'x', 'status' => 'x' ) );
		}
	}

	private static function json( $status, array $data ) {
		return array( $status, json_encode( $data ) );
	}

	private static function error( $status, $code, array $more = array() ) {
		return self::json( $status, array( 'error' => array( 'code' => $code, 'message' => '' ) + $more ) );
	}

	private static function connect( array $changes = array() ) {
		Connection::save( $changes + array( 'state' => Connection::ACTIVE, 'site_id' => self::ID, 'seed' => self::SEED, 'url' => 'https://shop.example' ) );
	}

	private static function sent( $path = '/' ) {
		return array_values(
			array_filter(
				$GLOBALS['th_site']['sent'],
				function ( $request ) use ( $path ) {
					return false !== strpos( $request['url'], $path );
				}
			)
		);
	}

	private static function answer_with( $answer ) {
		$GLOBALS['th_site']['api'] = function () use ( $answer ) {
			return $answer;
		};
	}

	/** A command signed with the test key. */
	private static function command( $action, array $args = array(), array $changes = array() ) {
		$payload = json_encode(
			$changes + array(
				'v'          => 1,
				'id'         => '01KD7R5W7Y9A1C3E5G7J9M1P3R',
				'site_id'    => self::ID,
				'action'     => $action,
				'args'       => (object) $args,
				'issued_at'  => time(),
				'expires_at' => time() + 21600,
			)
		);
		return array(
			'id'      => '01KD7R5W7Y9A1C3E5G7J9M1P3R',
			'key_id'  => 'test',
			'payload' => base64_encode( $payload ),
			'sig'     => KeyPair::from_seed( self::SEED )->sign( Commands::PREFIX . $payload ),
		);
	}

	private static function handle( array $envelope ) {
		Commands::handle( $envelope, array( 'test' => KeyPair::from_seed( self::SEED )->public_key() ) );
		$results = self::sent( '/result' );
		return $results ? json_decode( end( $results )['body'], true ) : null;
	}

	/* ---- Before and during the registration ---- */

	public function test_nothing_is_sent_before_the_form_was_sent() {
		Sync::cron();
		Sync::run();
		Sync::soon();
		Sync::maintain();
		Registration::check();
		Registration::change_key( self::KEY );
		Registration::disconnect( 'uninstall' );
		Commands::handle( self::command( 'scan.start' ) );
		$this->assertSame( array(), self::sent() );
		$this->assertSame( array(), $GLOBALS['th_events'] );
	}

	public function test_nothing_is_sent_for_an_address_or_key_that_cannot_be_right() {
		foreach ( array( '', 'x', 'a@b', '"a b"@shop.example', "a@shop.example\nb", 'a@[127.0.0.1]' ) as $email ) {
			$this->assertSame( 'connect_email_invalid', Registration::with_email( $email ), $email );
		}
		foreach ( array( '', 'th_lic_short', self::KEY . 'x' ) as $key ) {
			$this->assertSame( 'connect_key_format', Registration::with_key( $key ) );
		}
		$this->assertSame( array(), self::sent() );
	}

	public function test_registration_by_email() {
		$this->assertSame( 'connect_sent', Registration::with_email( 'me@shop.example' ) );
		$body = json_decode( self::sent()[0]['body'], true );
		$this->assertSame( array( 'public_key', 'v', 'email', 'terms', 'locale', 'site' ), array_keys( $body ) );
		$this->assertSame( array( 'kind', 'url', 'platform_version', 'php_version', 'plugin_version' ), array_keys( $body['site'] ) );
		$this->assertStringNotContainsString( 'shop.example', self::sent()[0]['user-agent'] );
		$this->assertSame( Connection::PENDING, Connection::get()['state'] );
		$this->assertFalse( Connection::can_scan() );
		$this->assertNull( ScanRunner::start( 'manual' ) );

		// Again with another address: the same key pair, so that TowerHound recognizes the site.
		Registration::with_email( 'you@shop.example' );
		$this->assertSame( $body['public_key'], json_decode( self::sent()[1]['body'], true )['public_key'] );
	}

	public function test_only_values_that_can_be_right_are_stored() {
		foreach ( array( '<b>x</b>', 'a b', "limit\n", 'Limit', str_repeat( 'a', 65 ), '', 5, array( 'x' ), null ) as $code ) {
			self::connect( array( 'problem' => '' ) );
			$this->answer_with( self::error( 422, $code ) );
			Sync::run();
			$this->assertSame( 'unreachable', Connection::fresh()['problem'], json_encode( $code ) );
			Connection::end();
		}
		self::connect();
		$this->answer_with( self::error( 422, 'validation_failed' ) );
		Sync::run();
		$this->assertSame( 'validation_failed', Connection::fresh()['problem'] );
		Connection::end();

		foreach ( array( '<b>', array( 1 ), -5, PHP_INT_MAX, 1.5, null ) as $end ) {
			$this->answer_with( self::json( 202, array( 'site_id' => self::ID, 'state' => 'pending_confirmation', 'expires_at' => $end ) ) );
			$this->assertSame( 'connect_sent', Registration::with_email( 'me@shop.example' ) );
			$this->assertEqualsWithDelta( time() + WEEK_IN_SECONDS, Connection::fresh()['expires_at'], 5 );
			Connection::end();
		}
	}

	public function test_the_license_key_is_not_stored() {
		Connection::save( array( 'state' => Connection::PENDING ) );
		$this->answer_with( self::json( 202, array( 'site_id' => self::ID, 'state' => 'pending_confirmation' ) ) );
		Registration::with_key( self::KEY );
		$this->assertCount( 1, self::sent() );
		$this->assertStringNotContainsString( self::KEY, json_encode( $GLOBALS['th_options'] ) );
	}

	public function test_a_lost_answer_leaves_the_key_pair_for_the_next_attempt() {
		$this->answer_with( null );
		$this->assertSame( 'connect_unreachable', Registration::with_email( 'me@shop.example' ) );
		$this->assertSame( Connection::NONE, Connection::get()['state'] );
		$GLOBALS['th_site']['api'] = array( $this, 'api' );
		Registration::with_email( 'me@shop.example' );
		$this->assertSame( json_decode( self::sent()[0]['body'] )->public_key, json_decode( self::sent()[1]['body'] )->public_key );
	}

	public function test_a_used_key_pair_is_replaced_once() {
		$this->answer_with( self::error( 409, 'key_pair_in_use' ) );
		$this->assertSame( 'connect_failed', Registration::with_email( 'me@shop.example' ) );
		$this->assertCount( 2, self::sent() );
		$this->assertNotSame( json_decode( self::sent()[0]['body'] )->public_key, json_decode( self::sent()[1]['body'] )->public_key );
	}

	public function test_every_answer_has_a_message() {
		$messages = Actions::messages();
		foreach ( array( 'license_invalid', 'license_not_confirmed', 'license_other_organization', 'address_not_registered', 'organization_suspended', 'site_limit_reached', 'rate_limited', 'clock_skew', 'internal_error', 'something_new' ) as $code ) {
			self::connect();
			$this->answer_with( self::error( 409, $code ) );
			$notice = Registration::change_key( self::KEY );
			$this->assertSame( 'error', $messages[ $notice ][0], $code );
			$this->assertTrue( Connection::is_active() );
		}
		$this->assertStringContainsString( 'copy', $messages['connect_key_address'][1] );
		$this->answer_with( self::error( 402, 'site_limit_reached' ) );
		$this->assertSame( 'connect_key_full', Registration::change_key( self::KEY ) );
		$this->assertSame( 'https://shop.example', json_decode( self::sent()[0]['body'], true )['site']['url'] );
	}

	/** Runs an action of the admin page as an administrator with a valid nonce. */
	private static function action( $name, array $fields = array() ) {
		$GLOBALS['th_test'] = array( 'hook' => '', 'ajax' => true, 'can' => true, 'nonce' => true );
		$GLOBALS['th_site'] += array( 'session' => 'login', 'password' => 'right' );
		$_POST              = $fields;
		if ( ! empty( $_POST['password'] ) ) {
			$_POST['password'] = addslashes( $_POST['password'] );
		}
		$method = new \ReflectionMethod( Actions::class, $name );
		$method->setAccessible( true );
		$outcome = $method->invoke( null );
		$_POST   = array();
		return $outcome[1];
	}

	public function test_a_stolen_login_cannot_change_the_owner_of_the_site() {
		$email = array( 'email' => 'me@shop.example', 'terms' => '1' );
		$this->assertSame( 'password_wrong', self::action( 'connect_email', $email ) );
		$this->assertSame( 'password_wrong', self::action( 'connect_key', array( 'key' => self::KEY, 'password' => 'guess' ) ) );
		self::connect();
		$this->assertSame( 'password_wrong', self::action( 'disconnect' ) );
		$this->assertTrue( Connection::is_active() );
		$this->assertSame( array(), self::sent() );

		$this->assertSame( 'disconnected', self::action( 'disconnect', array( 'password' => 'right' ) ) );
		$GLOBALS['wpdb']->store = array(); // The confirmation is over.
		$this->assertSame( 'connect_sent', self::action( 'connect_email', $email + array( 'password' => 'right' ) ) );
	}

	public function test_options_and_transients_do_not_replace_the_password_or_the_connection() {
		self::connect();
		// An administrator can write all of these on wp-admin/options.php.
		$GLOBALS['th_site']['session'] = 'login';
		foreach ( array( 'confirm_', 'towerhound_confirm_' ) as $prefix ) {
			$key = $prefix . md5( '1|login' );
			update_option( $key, '1' );
			set_transient( $key, '1', 900 );
		}
		$this->assertSame( 'password_wrong', self::action( 'disconnect' ) );
		foreach ( array( 'connection', 'towerhound_connection' ) as $name ) {
			update_option( $name, array( 'state' => Connection::ACTIVE, 'site_id' => '01KD7Q3T5V7X9Z1B3D5F7H9K2N', 'seed' => self::SEED ) );
		}
		$this->assertSame( self::ID, Connection::fresh()['site_id'] );
		Connection::end();
		$this->assertSame( Connection::NONE, Connection::get()['state'] );
	}

	public function test_a_pending_registration_can_be_repeated_and_cancelled_but_not_redirected() {
		Registration::with_email( 'me@shop.example' );
		$count = count( self::sent() );
		$this->assertSame( 'password_wrong', self::action( 'connect_email', array( 'email' => 'thief@evil.example', 'terms' => '1' ) ) );
		$this->assertSame( 'password_wrong', self::action( 'connect_key', array( 'key' => self::KEY ) ) );
		$this->assertCount( $count, self::sent() );
		$this->assertSame( 'connect_sent', self::action( 'connect_email', array( 'email' => 'me@shop.example', 'terms' => '1' ) ) );
		$this->assertSame( 'connect_cancelled', self::action( 'disconnect' ) );
		$this->assertSame( Connection::NONE, Connection::get()['state'] );
	}

	public function test_cancelling_while_the_registration_is_answered() {
		foreach ( array( 'with_email' => 'me@shop.example', 'with_key' => self::KEY ) as $way => $value ) {
			$GLOBALS['th_site']['sent'] = array();
			$GLOBALS['th_site']['api']  = function ( $path, $body ) {
				if ( '/register' === $path ) {
					Registration::disconnect(); // In another request.
				}
				return $this->api( $path, $body );
			};
			$this->assertSame( 'connect_cancelled', Registration::$way( $value ) );
			$this->assertArrayNotHasKey( Connection::NAME, $GLOBALS['wpdb']->store );
			$this->assertStringEndsWith( '/deregister', self::sent()[1]['url'] ); // TowerHound does not keep a site without a key pair.
			$this->assertSame( self::ID, self::sent()[1]['headers']['X-TH-Site'] );
		}
	}

	public function test_cancelling_just_before_the_registration_is_stored() {
		foreach ( array( 'with_email' => 'me@shop.example', 'with_key' => self::KEY ) as $way => $value ) {
			self::between(
				function ( $times ) {
					if ( 1 === $times ) { // The first change stores the key pair, the second one the answer.
						Registration::disconnect();
					}
				},
				2
			);
			$GLOBALS['wpdb']->store     = array();
			$GLOBALS['th_site']['sent'] = array();
			$this->assertSame( 'connect_cancelled', Registration::$way( $value ) );
			$this->assertArrayNotHasKey( Connection::NAME, $GLOBALS['wpdb']->store );
			$this->assertCount( 2, self::sent() );
			$this->assertStringEndsWith( '/deregister', self::sent()[1]['url'] );
			$this->assertSame( self::ID, self::sent()[1]['headers']['X-TH-Site'] );
			$this->assertArrayNotHasKey( Sync::HOOK, $GLOBALS['th_events'] );
		}
	}

	public function test_the_key_pair_is_not_logged_when_the_database_fails() {
		$GLOBALS['wpdb'] = new class() extends \TowerHound_Command_Database {
			public $fails = false;
			public $log   = array();
			public function query( $sql ) {
				if ( ! $this->fails || ! strpos( $sql, 'th_store' ) ) {
					return parent::query( $sql );
				}
				if ( ! $this->is_quiet ) {
					$this->log[] = $sql; // Like WordPress: with everything in it.
				}
				return false;
			}
		};
		self::connect();
		$GLOBALS['wpdb']->fails = true;
		$this->assertFalse( Connection::save( array( 'plan' => 'paid' ), self::ID ) );
		$GLOBALS['wpdb']->store = array();
		$this->assertSame( 'connect_failed', Registration::with_key( self::KEY ) );
		$this->assertSame( array(), self::sent(), 'nothing is registered with a key pair that is not stored' );
		$this->assertStringNotContainsString( 'seed', implode( $GLOBALS['wpdb']->log ) );
		$this->assertFalse( $GLOBALS['wpdb']->is_quiet, 'other errors are logged as before' );
	}

	/* ---- While connected ---- */

	public function test_a_pause_that_towerhound_asks_for_is_kept() {
		self::connect();
		$this->answer_with( self::error( 429, 'rate_limited' ) );
		$GLOBALS['th_site']['retry_after'] = '3600';
		Sync::run();
		$this->assertCount( 1, self::sent() );
		$this->assertEqualsWithDelta( time() + 3600, $GLOBALS['th_events'][ Sync::HOOK ], 2 );
		Sync::run(); // What a wake-up does.
		Sync::soon();
		$this->assertCount( 1, self::sent() );
		$this->assertEqualsWithDelta( time() + 3600, $GLOBALS['th_events'][ Sync::HOOK ], 2 );
		Sync::schedule( 900 );
		wp_clear_scheduled_hook( Sync::HOOK );
		Sync::soon();
		$this->assertEqualsWithDelta( time() + 3600, $GLOBALS['th_events'][ Sync::HOOK ], 2 );

		Connection::save( array( 'wait_until' => time() - 1 ) );
		$GLOBALS['th_site']['api'] = array( $this, 'api' );
		$this->assertTrue( Sync::run() );
		$this->assertSame( 0, Connection::wait() );
	}

	public function test_the_server_cannot_be_blocked_from_the_command_line_either() {
		self::connect();
		update_option( Blocks::OPTION, array() );
		$_SERVER['SERVER_ADDR'] = '8.8.4.4';
		Sync::run();
		$_SERVER['SERVER_ADDR'] = '2a01:4f8::1';
		Sync::run();
		unset( $_SERVER['SERVER_ADDR'] );
		foreach ( array( '8.8.4.4', '8.8.0.0/16', '2a01:4f8::/32' ) as $range ) {
			$GLOBALS['wpdb']->commands = array();
			$this->assertSame( 'block_server', self::handle( self::command( 'ip.block', array( 'ip' => $range, 'seconds' => 0 ) ) )['error']['code'], $range );
		}
		$this->assertSame( array(), Blocks::active() );
	}

	public function test_an_unreachable_service_does_not_stop_a_connected_site() {
		self::connect();
		foreach ( array( null, array( 500, 'x' ), array( 200, '<html>' ), self::error( 503, 'maintenance' ), self::error( 401, 'bad_signature' ), self::error( 401, 'unknown_site' ), self::error( 403, 'organization_suspended' ) ) as $answer ) {
			$this->answer_with( $answer );
			Connection::save( array( 'wait_until' => 0 ) );
			$this->assertFalse( Sync::run() );
			$this->assertGreaterThan( 0, Connection::wait() );
			$this->assertTrue( Connection::can_scan() );
		}
	}

	public function test_a_removed_site_loses_its_key_pair() {
		foreach ( array( 'site_revoked' => 'removed', 'site_copied' => 'copied' ) as $code => $reason ) {
			self::connect();
			$this->answer_with( self::error( 401, $code ) );
			Sync::run();
			$this->assertSame( $reason, Connection::get()['lost'] );
			$this->assertSame( '', Connection::get()['seed'] );
			$this->assertFalse( Connection::can_scan() );
		}
	}

	public function test_an_unknown_site_is_believed_after_a_day() {
		self::connect( array( 'problem' => 'unknown_site', 'problem_at' => time() - 86401 ) );
		$this->answer_with( self::error( 401, 'unknown_site' ) );
		Sync::run();
		$this->assertSame( 'removed', Connection::get()['lost'] );
	}

	public function test_a_wrong_clock_is_corrected_once() {
		self::connect();
		$this->answer_with( self::error( 401, 'clock_skew', array( 'server_time' => time() + 5000 ) ) );
		Sync::run();
		$this->assertCount( 2, self::sent() );
		$this->assertEqualsWithDelta( time() + 5000, (int) self::sent()[1]['headers']['X-TH-Timestamp'], 2 );
	}

	public function test_a_free_site_sends_no_findings() {
		self::connect( array( 'findings' => false ) );
		$GLOBALS['th_site']['api'] = function ( $path, $body ) {
			return self::json( 200, array( 'address' => array( 'state' => 'confirmed', 'registered_url' => 'https://shop.example' ), 'entitlements' => array( 'plan' => 'free', 'findings' => false ), 'commands' => array() ) );
		};
		$this->assertTrue( Sync::run() );
		$this->assertCount( 1, self::sent( '/sync' ) );
		$this->assertSame( array( 'v', 'site', 'remote_actions', 'live_traffic', 'counts' ), array_keys( json_decode( self::sent( '/sync' )[0]['body'], true ) ) );
		$this->assertCount( 1, self::sent( '/rules' ), 'signatures are for everybody' );
	}

	/** A report must fit into one request, whatever the site has installed. */
	public function test_the_parts_of_a_report_fit_into_a_request() {
		$this->assertLessThan( 524288 - 16384, Report::PAGE_BYTES + Report::PAGE_ITEMS + Report::VULNERABLE_BYTES + Report::VULNERABLE_ITEMS );
	}

	public function test_a_request_that_took_long_does_not_bring_back_an_ended_connection() {
		self::connect();
		$GLOBALS['th_site']['api'] = function ( $path, $body ) {
			Connection::end(); // Meanwhile, in another request.
			return $this->api( $path, $body );
		};
		Sync::run();
		$this->assertSame( Connection::NONE, Connection::get()['state'] );
		$this->assertSame( '', Connection::get()['seed'] );
	}

	public function test_disconnecting_removes_the_key_pair_even_when_nobody_answers() {
		self::connect();
		$this->answer_with( null );
		$this->assertSame( 'disconnected_here', Registration::disconnect( 'uninstall' ) );
		$this->assertSame( 'uninstall', json_decode( self::sent()[0]['body'], true )['reason'] );
		$this->assertArrayNotHasKey( Connection::NAME, $GLOBALS['wpdb']->store );
	}

	/* ---- Commands ---- */

	public function test_a_command_is_carried_out_once_and_its_result_sent_again() {
		self::connect();
		update_option( Blocks::OPTION, array() );
		$command = self::command( 'ip.block', array( 'ip' => '8.8.8.8', 'seconds' => 3600 ) );
		$this->assertSame( 'succeeded', self::handle( $command )['status'] );
		$this->assertArrayHasKey( '8.8.8.8', Blocks::active() );

		Blocks::remove( '8.8.8.8' );
		$this->assertSame( 'succeeded', self::handle( $command )['status'] );
		$this->assertCount( 2, self::sent( '/result' ) );
		$this->assertSame( self::sent()[0]['body'], self::sent()[1]['body'] );
		$this->assertSame( array(), Blocks::active() );
	}

	public function test_a_result_that_did_not_get_through_is_sent_with_the_next_report() {
		self::connect();
		$this->answer_with( null );
		self::handle( self::command( 'scan.stop' ) );
		$GLOBALS['th_site']['sent'] = array();
		$GLOBALS['th_site']['api']  = array( $this, 'api' );
		$this->assertFalse( Sync::run() );
		$this->assertSame( array(), self::sent() ); // Not at once: TowerHound did not answer.
		Connection::save( array( 'wait_until' => 0 ) );
		Sync::run();
		$this->assertStringEndsWith( '/result', self::sent()[0]['url'] );
		$this->assertCount( 1, self::sent( '/result' ) );
	}

	public function test_an_interrupted_command_is_not_started_again() {
		self::connect();
		$command = self::command( 'ip.block', array( 'ip' => '8.8.8.8', 'seconds' => 3600 ) );
		$row     = array( 'id' => $command['id'], 'created_at' => time() - 5, 'expires_at' => time() + 99, 'result' => '', 'sent' => '0' );

		$GLOBALS['wpdb']->commands[ $command['id'] ] = $row;
		$this->assertNull( self::handle( $command ) ); // Another request is working on it.
		$GLOBALS['wpdb']->commands[ $command['id'] ] = array( 'created_at' => time() - 601 ) + $row;
		$this->assertSame( 'interrupted', self::handle( $command )['error']['code'] );
		$this->assertArrayNotHasKey( Blocks::OPTION, $GLOBALS['th_options'] );
	}

	public function test_a_copy_neither_carries_out_commands_nor_reports_results() {
		self::connect();
		$this->answer_with( null );
		self::handle( self::command( 'scan.stop' ) ); // The result waits to be sent.
		$GLOBALS['th_site']['sent'] = array();
		$GLOBALS['th_site']['api']  = array( $this, 'api' );

		update_option( 'home', 'https://staging.shop.example' );
		$this->assertTrue( Connection::is_elsewhere() );
		$this->assertNull( self::handle( self::command( 'ip.block', array( 'ip' => '8.8.8.8', 'seconds' => 3600 ) ) ) );
		Commands::send_results( self::ID );
		$this->assertSame( array(), self::sent() );
		$this->assertArrayNotHasKey( Blocks::OPTION, $GLOBALS['th_options'] );
	}

	/** Runs something in "another request" between reading and writing the state, as often as given. */
	private static function between( callable $other, $times ) {
		$GLOBALS['wpdb'] = new class() extends \TowerHound_Command_Database {
			public $other;
			public $times = 0;
			public function query( $sql ) {
				if ( $this->times > 0 && preg_match( '/^(UPDATE|INSERT IGNORE INTO) wp_th_store /', $sql ) ) {
					$times       = $this->times;
					$this->times = 0;
					call_user_func( $this->other, $times );
					$this->times = $times - 1;
				}
				return parent::query( $sql );
			}
		};
		self::connect();
		$GLOBALS['wpdb']->other = $other;
		$GLOBALS['wpdb']->times = $times;
	}

	public function test_a_connection_that_ends_during_a_change_does_not_come_back() {
		$end = function () {
			Connection::end();
		};
		self::between( $end, 1 );
		$this->assertFalse( Connection::save( array( 'problem' => 'late' ), self::ID ) );
		$this->assertSame( Connection::NONE, Connection::get()['state'] );
		$this->assertArrayNotHasKey( Connection::NAME, $GLOBALS['wpdb']->store );

		self::between( $end, 1 );
		Sync::run();
		$this->assertArrayNotHasKey( Connection::NAME, $GLOBALS['wpdb']->store );
	}

	public function test_changes_at_the_same_moment_are_both_kept() {
		self::between(
			function ( $times ) {
				Connection::save( array( 'plan' => 'paid' . $times ) );
			},
			2
		);
		$this->assertTrue( Connection::save( array( 'hint' => 'th_lic_' ), self::ID ) );
		$this->assertSame( array( 'paid1', 'th_lic_', self::ID ), array( Connection::get()['plan'], Connection::get()['hint'], Connection::get()['site_id'] ) );
		$this->assertTrue( Connection::save( array( 'hint' => 'th_lic_' ) ), 'nothing to change' );
	}

	public function test_a_change_gives_up_when_the_state_never_stands_still() {
		self::between(
			function ( $times ) {
				Connection::save( array( 'contact_at' => $times ) );
			},
			99
		);
		$this->assertFalse( Connection::save( array( 'hint' => 'x' ), self::ID ) );
		$this->assertSame( '', Connection::get()['hint'] );
	}

	public function test_a_site_that_moves_during_a_command_does_not_report_it() {
		update_option( Blocks::OPTION, array() );
		$GLOBALS['wpdb'] = new class() extends \TowerHound_Command_Database {
			public function update( $table, $data, $where ) {
				$GLOBALS['th_options']['home']['value'] = 'https://staging.shop.example';
				return parent::update( $table, $data, $where );
			}
		};
		self::connect();
		$this->assertNull( self::handle( self::command( 'ip.block', array( 'ip' => '8.8.8.8', 'seconds' => 3600 ) ) ) );
		$this->assertArrayHasKey( '8.8.8.8', Blocks::active() );
	}

	public function test_monitor_only_refuses_what_changes_the_site() {
		define( 'TOWERHOUND_MONITOR_ONLY', true );
		self::connect();
		$result = self::handle( self::command( 'ip.block', array( 'ip' => '8.8.8.8', 'seconds' => 3600 ) ) );
		$this->assertSame( array( 'rejected', 'monitor_only' ), array( $result['status'], $result['error']['code'] ) );
		$GLOBALS['wpdb']->commands = array();
		$this->assertSame( 'succeeded', self::handle( self::command( 'scan.stop' ) )['status'] );
		$this->assertArrayNotHasKey( Blocks::OPTION, $GLOBALS['th_options'] );
		Sync::run();
		$reports = self::sent( '/sync' );
		$this->assertSame( 'monitor_only', json_decode( $reports[0]['body'], true )['remote_actions'] );
	}

	public function test_a_file_is_only_touched_if_the_site_reported_it_with_this_content() {
		self::connect();
		$args = array( 'finding_id' => '01KD7R4V6X8Z0B2D4F6H8K0N2Q', 'path' => 'wp-content/uploads/x.php', 'rule_id' => 'x', 'sha256' => str_repeat( 'a', 64 ) );
		$this->assertSame( 'unknown_finding', self::handle( self::command( 'finding.quarantine', $args ) )['error']['code'] );

		$GLOBALS['wpdb']->commands = array();
		$GLOBALS['wpdb']->finding  = array( 'id' => 5, 'path' => 'wp-content/uploads/y.php', 'path_hash' => '', 'rule_id' => 'x', 'status' => 'open', 'sha256' => str_repeat( 'a', 64 ) );
		$this->assertSame( 'unknown_finding', self::handle( self::command( 'finding.quarantine', $args ) )['error']['code'] );

		$GLOBALS['wpdb']->commands        = array();
		$GLOBALS['wpdb']->finding['path'] = $args['path'];
		wp_mkdir_p( WP_CONTENT_DIR . '/uploads' );
		file_put_contents( WP_CONTENT_DIR . '/uploads/x.php', 'other' );
		$result = self::handle( self::command( 'finding.quarantine', $args ) );
		$this->assertSame( array( 'rejected', 'file_changed' ), array( $result['status'], $result['error']['code'] ) );
		$this->assertSame( 'open', $result['result']['finding']['status'] );
		$this->assertSame( 'other', file_get_contents( WP_CONTENT_DIR . '/uploads/x.php' ) );
		unlink( WP_CONTENT_DIR . '/uploads/x.php' );
	}
}
