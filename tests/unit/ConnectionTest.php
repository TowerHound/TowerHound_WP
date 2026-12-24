<?php

namespace TowerHound\Tests;

use PHPUnit\Framework\TestCase;
use TowerHound\Admin\Actions;
use TowerHound\Connect\Commands;
use TowerHound\Connect\Connection;
use TowerHound\Connect\KeyPair;
use TowerHound\Connect\Registration;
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
		foreach ( array( 'license_invalid', 'license_not_confirmed', 'license_other_organization', 'address_not_registered', 'organization_suspended', 'rate_limited', 'clock_skew', 'internal_error', 'something_new' ) as $code ) {
			self::connect();
			$this->answer_with( self::error( 409, $code ) );
			$notice = Registration::change_key( self::KEY );
			$this->assertSame( 'error', $messages[ $notice ][0], $code );
			$this->assertTrue( Connection::is_active() );
		}
		$this->assertStringContainsString( 'copy', $messages['connect_key_address'][1] );
		$this->assertSame( 'https://shop.example', json_decode( self::sent()[0]['body'], true )['site']['url'] );
	}

	/* ---- While connected ---- */

	public function test_an_unreachable_service_does_not_stop_a_connected_site() {
		self::connect();
		foreach ( array( null, array( 500, 'x' ), array( 200, '<html>' ), self::error( 503, 'maintenance' ), self::error( 401, 'bad_signature' ), self::error( 401, 'unknown_site' ), self::error( 403, 'organization_suspended' ) ) as $answer ) {
			$this->answer_with( $answer );
			$this->assertFalse( Sync::run() );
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
		$this->assertCount( 1, self::sent() );
		$this->assertSame( array( 'v', 'site', 'remote_actions', 'counts' ), array_keys( json_decode( self::sent()[0]['body'], true ) ) );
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
		$this->assertArrayNotHasKey( Connection::OPTION, $GLOBALS['th_options'] );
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

	public function test_a_site_that_moves_during_a_command_does_not_report_it() {
		self::connect();
		update_option( Blocks::OPTION, array() );
		$GLOBALS['wpdb'] = new class() extends \TowerHound_Command_Database {
			public function update( $table, $data, $where ) {
				$GLOBALS['th_options']['home']['value'] = 'https://staging.shop.example';
				return parent::update( $table, $data, $where );
			}
		};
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
