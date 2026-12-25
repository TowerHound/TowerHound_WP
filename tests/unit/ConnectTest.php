<?php

namespace TowerHound\Tests;

use PHPUnit\Framework\TestCase;
use TowerHound\Connect\Address;
use TowerHound\Connect\Client;
use TowerHound\Connect\Commands;
use TowerHound\Connect\KeyPair;
use TowerHound\Connect\Trust;
use TowerHound\Firewall\Blocks;
use TowerHound\Support\Ip;

/**
 * Signatures, addresses and the checks of a command, against the test vectors of the protocol.
 */
final class ConnectTest extends TestCase {

	const SITE = '01KD7Q3T5V7X9Z1B3D5F7H9K2M';
	const NOW  = 1798100000;

	private static function vectors() {
		return json_decode( file_get_contents( dirname( __DIR__ ) . '/fixtures/site-protocol.json' ), true );
	}

	/* ---- Requests ---- */

	public function requests() {
		$requests = array();
		foreach ( self::vectors()['requests'] as $request ) {
			$requests[ $request['name'] ] = array( $request );
		}
		return $requests;
	}

	/**
	 * @dataProvider requests
	 */
	public function test_requests_are_signed_as_the_protocol_says( array $r ) {
		$keys = KeyPair::from_seed( base64_encode( hex2bin( self::vectors()['seed_hex'] ) ) );
		$this->assertSame( self::vectors()['public_key'], $keys->public_key() );
		$client  = new Client( $keys, $r['site_id'] );
		$headers = $client->headers( $r['method'], $r['target'], $r['body'], $r['timestamp'], $r['nonce'] );
		$this->assertSame( $r['signature'], $headers['X-TH-Signature'] );
		$this->assertSame( hash( 'sha256', $r['body'] ), $headers['X-TH-Content-SHA256'] );
		$this->assertSame( '' !== $r['site_id'], isset( $headers['X-TH-Site'] ) );
		$this->assertStringEndsWith( wp_parse_url( Trust::API, PHP_URL_PATH ), substr( $r['target'], 0, 8 ) );
	}

	public function test_a_damaged_seed_is_no_key_pair() {
		$this->assertNull( KeyPair::from_seed( '' ) );
		$this->assertNull( KeyPair::from_seed( base64_encode( 'short' ) ) );
		$this->assertNotSame( KeyPair::new_seed(), KeyPair::new_seed() );
	}

	public function test_the_built_in_values_are_not_the_test_ones() {
		$this->assertSame( array( 'cmd-2026-a' ), array_keys( Trust::COMMAND_KEYS ) );
		$this->assertNotContains( self::vectors()['command']['public_key'], Trust::COMMAND_KEYS );
		foreach ( Trust::COMMAND_KEYS as $key ) {
			$this->assertSame( 32, strlen( base64_decode( $key, true ) ) );
		}
		foreach ( array( Trust::API, Trust::PANEL, Trust::TERMS, Trust::PRIVACY ) as $url ) {
			$this->assertMatchesRegularExpression( '~^https://(?:[a-z]+\.)?towerhound\.com/~', $url );
		}
	}

	/* ---- Commands ---- */

	private function keys() {
		return array( 'cmd-test-1' => self::vectors()['command']['public_key'] );
	}

	/** Signs a changed command with the right key. */
	private function envelope( array $changes = array(), $prefix = Commands::PREFIX ) {
		$payload = json_encode( $changes + json_decode( self::vectors()['command']['payload_json'], true ) );
		return $this->sign( $payload, $prefix );
	}

	private function sign( $payload, $prefix = Commands::PREFIX ) {
		$keys = KeyPair::from_seed( base64_encode( hex2bin( self::vectors()['command']['seed_hex'] ) ) );
		return array(
			'id'      => '01KD7R5W7Y9A1C3E5G7J9M1P3R',
			'key_id'  => 'cmd-test-1',
			'payload' => base64_encode( $payload ),
			'sig'     => $keys->sign( $prefix . $payload ),
		);
	}

	private function code( array $envelope, $now = self::NOW, $site = self::SITE ) {
		list( $command, $code ) = Commands::verify( $envelope, $site, $this->keys(), $now );
		$this->assertSame( '' !== $code, array() === $command );
		return $code;
	}

	public function test_the_command_of_the_protocol_is_accepted() {
		list( $command, $code ) = Commands::verify( self::vectors()['command']['envelope'], self::SITE, $this->keys(), self::NOW );
		$this->assertSame( '', $code );
		$this->assertSame( 'finding.quarantine', $command['action'] );
		$this->assertTrue( Commands::has_valid_args( $command['action'], $command['args'] ) );
	}

	public function test_a_command_that_nobody_we_know_signed_is_refused() {
		$good = $this->envelope();
		$this->assertSame( '', $this->code( $good ) );
		$this->assertSame( 'unknown_key', $this->code( array( 'key_id' => 'cmd-2026-a' ) + $good ) );
		$this->assertSame( 'unknown_key', $this->code( array( 'id' => $good['id'] ) ) );
		$this->assertSame( 'bad_signature', $this->code( array( 'sig' => base64_encode( str_repeat( "\0", 64 ) ) ) + $good ) );
		$this->assertSame( 'bad_signature', $this->code( array( 'sig' => '' ) + $good ) );
		$this->assertSame( 'bad_signature', $this->code( array( 'sig' => array() ) + $good ) );
		$this->assertSame( 'bad_signature', $this->code( array( 'payload' => base64_encode( '{}' ) ) + $good ) );
		$this->assertSame( 'bad_signature', $this->code( array( 'payload' => '***' ) + $good ) );
		$this->assertSame( 'bad_signature', $this->code( $this->envelope( array(), "towerhound-command-v1\n" ) ) ); // Meant for a server.
	}

	public function test_a_command_that_cannot_be_read_is_refused() {
		foreach ( array( 'no json', '[]', '{"v":1}' ) as $payload ) {
			$this->assertSame( 'invalid_envelope', $this->code( $this->sign( $payload ) ) );
		}
		foreach ( array( array( 'v' => 2 ), array( 'v' => '1' ), array( 'id' => '01KD7R5W7Y9A1C3E5G7J9M1P3S' ), array( 'args' => 'x' ), array( 'issued_at' => '1' ), array( 'expires_at' => null ), array( 'action' => 5 ) ) as $changes ) {
			$this->assertSame( 'invalid_envelope', $this->code( $this->envelope( $changes ) ) );
		}
	}

	public function test_a_command_for_another_site_is_refused() {
		$this->assertSame( 'wrong_site', $this->code( $this->envelope(), self::NOW, '01KD7Q3T5V7X9Z1B3D5F7H9K2N' ) );
		$this->assertSame( 'wrong_site', $this->code( $this->envelope( array( 'site_id' => '' ) ), self::NOW, '' ) );
	}

	public function test_a_command_is_only_valid_for_a_while() {
		$command = self::vectors()['command'];
		$start   = 1798099200;
		$end     = 1798120800;
		$this->assertSame( 'not_yet_valid', $this->code( $command['envelope'], $start - 301 ) );
		$this->assertSame( '', $this->code( $command['envelope'], $start - 300 ) );
		$this->assertSame( '', $this->code( $command['envelope'], $end ) );
		$this->assertSame( 'expired', $this->code( $command['envelope'], $end + 1 ) );
		$this->assertSame( 'expired', $this->code( $this->envelope( array( 'expires_at' => $end + 1 ) ) ) ); // Valid for too long.
	}

	public function arguments() {
		$finding = array(
			'finding_id' => '01KD7R4V6X8Z0B2D4F6H8K0N2Q',
			'path'       => 'wp-content/uploads/x.php',
			'rule_id'    => 'php.eval-base64',
			'sha256'     => str_repeat( 'a', 64 ),
		);
		return array(
			array( 'scan.start', array(), true ),
			array( 'scan.start', array( 'path' => '/' ), false ),
			array( 'finding.quarantine', $finding, true ),
			array( 'finding.quarantine', array( 'sha256' => null ) + $finding, false ),
			array( 'finding.restore', array( 'sha256' => null ) + $finding, false ),
			array( 'finding.replace', array( 'sha256' => null ) + $finding, true ),
			array( 'finding.ignore', array( 'sha256' => 'ABC' ) + $finding, false ),
			array( 'finding.ignore', array( 'path' => array( 'x' ) ) + $finding, false ),
			array( 'finding.ignore', array( 'source' => 'https://evil.example' ) + $finding, false ),
			array( 'finding.ignore', array( 'path' => 'x' ), false ),
			array( 'ip.block', array( 'ip' => '8.8.8.8', 'seconds' => 3600 ), true ),
			array( 'ip.block', array( 'ip' => '8.8.0.0/16', 'seconds' => 0 ), true ),
			array( 'ip.block', array( 'ip' => '8.8.8.8', 'seconds' => 60 ), false ),
			array( 'ip.block', array( 'ip' => '8.8.8.8', 'seconds' => '3600' ), false ),
			array( 'ip.block', array( 'ip' => '8.0.0.0/8', 'seconds' => 0 ), false ),
			array( 'ip.block', array( 'ip' => '8.8.8.8/24', 'seconds' => 0 ), false ), // Not in its normal form.
			array( 'ip.block', array( 'ip' => '2a01::/32', 'seconds' => 0 ), true ),
			array( 'ip.block', array( 'ip' => '2a00::/16', 'seconds' => 0 ), false ),
			array( 'ip.block', array( 'ip' => '10.1.2.3', 'seconds' => 0 ), false ),
			array( 'ip.block', array( 'ip' => '::1', 'seconds' => 0 ), false ),
			array( 'ip.block', array( 'ip' => '104.16.0.1', 'seconds' => 0 ), false ), // Cloudflare.
			array( 'ip.block', array( 'ip' => '173.245.0.0/16', 'seconds' => 0 ), false ), // Contains a range of Cloudflare.
			array( 'ip.unblock', array( 'ip' => '10.0.0.0/8' ), true ),
			array( 'ip.unblock', array( 'ip' => 'x' ), false ),
			array( 'ip.allow', array( 'ip' => '8.8.8.8' ), true ),
			array( 'ip.allow', array( 'ip' => '8.8.8.0/24' ), false ),
			array( 'ip.allow', array( 'ip' => '192.168.1.1' ), false ),
			array( 'ip.allow', array( 'ip' => '104.16.0.1' ), false ),
			array( 'login.unlock', array( 'ip' => '10.1.2.3' ), true ),
			array( 'login.unlock', array( 'ip' => '8.8.8.0/24' ), false ),
			array( 'login.unlock', array( 'ip' => null ), false ),
		);
	}

	/**
	 * @dataProvider arguments
	 */
	public function test_arguments_are_exactly_what_the_action_takes( $action, array $args, $valid ) {
		$this->assertSame( $valid, Commands::has_valid_args( $action, $args ) );
	}

	public function test_only_scans_and_checks_do_not_change_the_site() {
		$harmless = array();
		foreach ( Commands::ACTIONS as $action => $about ) {
			if ( ! $about[1] ) {
				$harmless[] = $action;
			}
		}
		$this->assertSame( array( 'scan.start', 'scan.stop', 'finding.recheck' ), $harmless );
		$this->assertCount( 12, Commands::ACTIONS );
		$this->assertSame( array( 3600, 86400, 604800, 0 ), array_values( Blocks::DURATIONS ) );
	}

	public function test_error_codes_have_the_form_that_the_protocol_wants() {
		foreach ( Commands::REASONS as $code => $text ) {
			$this->assertMatchesRegularExpression( '/^[a-z_]{1,32}$/D', $code );
			$this->assertNotSame( '', $text );
		}
	}

	/* ---- Addresses ---- */

	public function test_addresses_are_written_in_one_form() {
		$this->assertSame( 'https://shop.example', Address::clean( ' HTTPS://Shop.Example:443/ ' ) );
		$this->assertSame( 'http://shop.example:8080/blog', Address::clean( 'http://shop.example:8080/blog/' ) );
		$this->assertSame( 'https://shop.example/a%C3%A7', Address::clean( 'https://user:pass@shop.example/aç?x=1#y' ) );
		foreach ( array( '', 'shop.example', 'ftp://shop.example', 'https://', 'https://sh op.example', 'javascript:alert(1)', 'https://' . str_repeat( 'a', 500 ) . '.example' ) as $bad ) {
			$this->assertSame( '', Address::clean( $bad ), $bad );
		}
	}

	public function test_what_counts_as_the_same_site() {
		$this->assertTrue( Address::same( 'http://www.shop.example/', 'https://shop.example' ) );
		$this->assertTrue( Address::same( 'https://shop.example/blog', 'http://shop.example/blog/' ) );
		foreach ( array( 'https://staging.shop.example', 'https://shop.example:8443', 'https://shop.example/blog', 'https://shop.example.evil.example', '' ) as $other ) {
			$this->assertFalse( Address::same( 'https://shop.example', $other ), $other );
		}
		$this->assertFalse( Address::same( '', '' ) );
	}

	public function test_public_addresses() {
		foreach ( array( '8.8.8.8', '2a01:4f8::1' ) as $ip ) {
			$this->assertTrue( Ip::is_public( $ip ) );
		}
		foreach ( array( '10.0.0.1', '127.0.0.1', '169.254.1.1', '100.64.0.1', '::1', 'fd00::1', 'fe80::1', '2001:db8::1', '::ffff:8.8.8.8', '64:ff9b::1', 'x', '' ) as $ip ) {
			$this->assertFalse( Ip::is_public( $ip ), $ip );
		}
		$this->assertTrue( Ip::overlaps( '10.0.0.0/8', array( '10.1.0.0/16' ) ) );
		$this->assertTrue( Ip::overlaps( '10.1.2.3', array( '10.1.0.0/16' ) ) );
		$this->assertFalse( Ip::overlaps( '10.2.0.0/16', array( '10.1.0.0/16' ) ) );
	}
}
