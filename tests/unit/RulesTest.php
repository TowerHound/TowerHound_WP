<?php

namespace TowerHound\Tests;

use PHPUnit\Framework\TestCase;
use TowerHound\Connect\Connection;
use TowerHound\Connect\KeyPair;
use TowerHound\Connect\RuleUpdates;
use TowerHound\Connect\Trust;
use TowerHound\Firewall\RuleSet;
use TowerHound\Rules\Package;
use TowerHound\Rules\RuleStore;
use TowerHound\Scanner\SignatureEngine;
use TowerHound\Support\Store;

/**
 * Which signature packages the site takes over, and that nothing else replaces the one it has.
 *
 * @runTestsInSeparateProcesses
 * @preserveGlobalState disabled
 */
final class RulesTest extends TestCase {

	const NEW_VERSION = 2030010101;

	protected function setUp(): void {
		require_once dirname( __DIR__ ) . '/connect-stubs.php';
		$GLOBALS['th_options'] = array();
		$GLOBALS['th_events']  = array();
		$GLOBALS['wpdb']       = new \TowerHound_Command_Database();
		$GLOBALS['th_site']    = array( 'sent' => array() );
		update_option( 'home', 'https://shop.example' );
	}

	protected function tearDown(): void {
		RuleStore::destroy();
	}

	private static function vector() {
		return json_decode( file_get_contents( dirname( __DIR__ ) . '/fixtures/site-protocol.json' ), true )['rules'];
	}

	private static function keys() {
		$vector = self::vector();
		return array( $vector['answer']['key_id'] => $vector['public_key'] );
	}

	/** A package that the test key signed. */
	private static function package( array $changes = array(), $prefix = Package::PREFIX ) {
		$vector = self::vector();
		$packed = gzencode( json_encode( $changes + array( 'version' => self::NEW_VERSION ) + json_decode( $vector['package_json'], true ) ) );
		return array(
			'key_id'  => $vector['answer']['key_id'],
			'sig'     => KeyPair::from_seed( base64_encode( hex2bin( $vector['seed_hex'] ) ) )->sign( $prefix . $packed ),
			'package' => base64_encode( $packed ),
		);
	}

	private static function dir() {
		return WP_CONTENT_DIR . '/uploads/towerhound/' . get_option( RuleStore::OPTION );
	}

	/** What a request that starts now would use. */
	private static function version_in_use() {
		RuleStore::forget();
		$package = RuleStore::current( self::keys() );
		return $package ? $package['version'] : 0;
	}

	/* ---- Package ---- */

	public function test_the_package_of_the_protocol_finds_its_files() {
		$vector = self::vector();
		$this->assertSame( Package::PREFIX, $vector['signature_prefix'] );
		list( $package, $code ) = Package::open( $vector['answer'], self::keys(), 1 );
		$this->assertSame( '', $code );
		$engine = new SignatureEngine( Package::rules( $package ) );
		$this->assertSame( array( 2, 2 ), array( $engine->count_code(), $engine->count_files() ) );
		foreach ( $vector['files'] as $file ) {
			$found = array_column( $engine->scan( $file['content'], 'php' ), 'id' );
			$known = $engine->known_file( hash( 'sha256', $file['content'] ) );
			$this->assertSame( array( $file['rule_id'] ), '' === $known ? $found : array( $known ) );
		}
	}

	public function test_packages_that_are_refused() {
		$good  = self::package();
		$other = array( $good['key_id'] => Trust::COMMAND_KEYS['cmd-2026-a'] );
		$cases = array(
			'incomplete'    => array( null, array(), 'text', array( 'sig' => '' ) + array_diff_key( $good, array( 'sig' => 1 ) ) + array( 'package' => null ), array( 'package' => array() ) + $good, array( 'package' => $good['package'] . "\n" ) + $good ),
			'unknown_key'   => array( array( 'key_id' => 'rules-2030-z' ) + $good, array( 'key_id' => 'cmd-2026-a' ) + $good ),
			'too_large'     => array( array( 'package' => str_repeat( 'A', 5592412 ) ) + $good ),
			'bad_signature' => array(
				array( 'sig' => '' ) + $good,
				array( 'sig' => base64_encode( str_repeat( "\0", 64 ) ) ) + $good,
				array( 'sig' => self::vector()['answer']['sig'] ) + $good,
				array( 'package' => self::vector()['answer']['package'] ) + $good,
				array( 'package' => substr( $good['package'], 0, -8 ) ) + $good,
				array( 'package' => '%' . $good['package'] ) + $good,
				self::package( array(), "towerhound-command-v1\n" ),
			),
			'unreadable'    => array(
				self::package( array( 'v' => 2 ) ),
				self::package( array( 'version' => '2030010101' ) ),
				self::package( array( 'channel' => 'beta' ) ),
				self::package( array( 'filler' => str_repeat( 'x', Package::MAX_JSON ) ) ),
			),
			'old_version'   => array( self::package( array( 'version' => self::NEW_VERSION - 1 ) ) ),
		);
		$cases['incomplete'][3] = array( 'key_id' => $good['key_id'], 'sig' => $good['sig'] );
		foreach ( $cases as $code => $envelopes ) {
			foreach ( $envelopes as $i => $envelope ) {
				$result = Package::open( $envelope, self::keys(), self::NEW_VERSION );
				$this->assertSame( $code, $result[1], $code . ' ' . $i );
				$this->assertCount( 0, $result[0] );
			}
		}
		$this->assertSame( 'bad_signature', Package::open( $good, $other, 1 )[1] );
		$this->assertSame( '', Package::open( $good, self::keys(), self::NEW_VERSION )[1] );
	}

	public function test_signatures_that_cannot_be_used_are_left_out() {
		$rule  = array( 'id' => 'a.b', 'targets' => array( 'any' ), 'anchors' => array( base64_encode( 'x' ) ), 'pattern' => base64_encode( '/x/i' ) );
		$rules = Package::rules(
			array(
				'version'  => 5,
				'patterns' => array( $rule, array( 'pattern' => base64_encode( '/x/e' ) ) + $rule, array( 'pattern' => '/x/' ) + $rule, array( 'id' => '<b>' ) + $rule, array( 'anchors' => 'x' ) + $rule, 'text' ),
				'bytes'    => array( 'a' => array( base64_encode( '12345678' ), base64_encode( '1234567' ), 5 ), 'b' => 'text', '<i>' => array( base64_encode( '12345678' ) ) ),
				'hashes'   => array( 'a' => base64_encode( '1234567812345678' ), 'b' => base64_encode( '123456789' ), 'c' => '', str_repeat( 'd', 48 ) => base64_encode( '12345678' ) ),
				'more'     => array( 'of', 'tomorrow' ),
			)
		);
		$this->assertSame( '5', $rules['version'] );
		$this->assertSame( array( 'a.b' ), array_column( $rules['signatures'], 'id' ) );
		$this->assertSame( array( 'a.' . substr( hash( 'sha256', '12345678' ), 0, 16 ) => '12345678' ), $rules['bytes'] );
		$this->assertSame( array( 'a' => '1234567812345678' ), $rules['hashes'] );
		$this->assertSame( array( '0', array(), array(), array() ), array_values( Package::rules( array( 'patterns' => 'x', 'bytes' => 1, 'hashes' => null ) ) ) );
	}

	public function test_the_built_in_keys_are_not_the_test_ones() {
		foreach ( Trust::RULE_KEYS as $id => $key ) {
			$this->assertStringStartsWith( 'rules-', $id );
			$this->assertSame( 32, strlen( base64_decode( $key, true ) ) );
			$this->assertNotContains( $key, Trust::COMMAND_KEYS );
		}
		$this->assertNotContains( self::vector()['public_key'], Trust::RULE_KEYS );
		$this->assertGreaterThan( 2026000000, Trust::RULES_LOWEST );
	}

	/* ---- Storage ---- */

	public function test_a_refused_package_leaves_the_one_before() {
		$this->assertSame( 0, self::version_in_use() );
		$this->assertFalse( RuleStore::is_lost() );
		$this->assertSame( '', RuleStore::install( self::package(), self::keys() ) );
		$this->assertSame( self::NEW_VERSION, self::version_in_use() );
		foreach ( array(
			'bad_signature' => array( 'sig' => '' ) + self::package( array( 'version' => self::NEW_VERSION + 1 ) ),
			'old_version'   => self::package( array( 'version' => self::NEW_VERSION - 1 ) ),
			'unknown_key'   => array( 'key_id' => 'rules-x' ) + self::package( array( 'version' => self::NEW_VERSION + 1 ) ),
		) as $code => $envelope ) {
			$this->assertSame( $code, RuleStore::install( $envelope, self::keys() ) );
			$this->assertSame( self::NEW_VERSION, self::version_in_use() );
		}
		$this->assertSame( '', RuleStore::install( self::package( array( 'channel' => 'delayed' ) ), self::keys() ), 'The same version in the other channel' );
		$this->assertSame( '', RuleStore::install( self::package( array( 'version' => self::NEW_VERSION + 1 ) ), self::keys() ) );
		$this->assertSame( self::NEW_VERSION + 1, self::version_in_use() );
	}

	public function test_a_changed_or_deleted_file_is_not_used() {
		RuleStore::install( self::package(), self::keys() );
		$file = self::dir() . '/' . RuleStore::FILE;
		$text = file_get_contents( $file );
		$this->assertSame( array_values( self::package() ), explode( "\n", $text ) );
		foreach ( array( '', "\n\n", $text . "\n", substr( $text, 0, 200 ), str_replace( "\nH4s", "\nH4t", $text ), json_encode( self::package() ), implode( "\n", self::package( array( 'version' => self::NEW_VERSION - 1 ) ) ) ) as $other ) {
			file_put_contents( $file, $other );
			$this->assertSame( 0, self::version_in_use() );
			$this->assertTrue( RuleStore::is_lost() );
		}
		unlink( $file );
		$this->assertSame( 0, self::version_in_use() );
		$this->assertTrue( RuleStore::is_lost() );
		$this->assertSame( 'old_version', RuleStore::install( self::package( array( 'version' => self::NEW_VERSION - 1 ) ), self::keys() ), 'Deleting the file does not make way for an older one' );
		$this->assertSame( '', RuleStore::install( self::package(), self::keys() ) );
		$this->assertFalse( RuleStore::is_lost() );
	}

	public function test_a_file_from_somebody_else_is_not_parsed() {
		RuleStore::install( self::package(), self::keys() );
		file_put_contents( self::dir() . '/' . RuleStore::FILE, '[' . str_repeat( '[],', 2700000 ) . '[]]' );
		$before = memory_get_peak_usage();
		$this->assertSame( 0, self::version_in_use() );
		$this->assertTrue( RuleStore::is_lost() );
		$this->assertLessThan( 40000000, memory_get_peak_usage() - $before );
		$this->assertSame( '', RuleStore::install( self::package(), self::keys() ) );
		$this->assertSame( self::NEW_VERSION, self::version_in_use() );
	}

	public function test_what_lies_in_the_directory() {
		RuleStore::install( self::package( array( 'license' => "Some license\n" ) ), self::keys() );
		$this->assertSame( "Some license\n", file_get_contents( self::dir() . '/license.txt' ) );
		$this->assertSame( array( '.htaccess', 'index.php', 'license.txt', 'signatures.txt' ), array_values( array_diff( scandir( self::dir() ), array( '.', '..' ) ) ) );
		$this->assertStringNotContainsString( 'eval', file_get_contents( self::dir() . '/signatures.txt' ) );
		RuleStore::install( self::package( array( 'version' => self::NEW_VERSION + 1 ) ), self::keys() );
		$this->assertFileDoesNotExist( self::dir() . '/license.txt' );
		$dir = self::dir();
		RuleStore::destroy();
		$this->assertDirectoryDoesNotExist( $dir );
		$this->assertFalse( get_option( RuleStore::OPTION ) );
	}

	public function test_the_license_text_has_to_be_plain_text() {
		$this->assertSame( '', RuleStore::install( self::package(), self::keys() ) );
		foreach ( array( "Some <?php license", "Some\0license", "Some \x1B[2J" ) as $license ) {
			$this->assertSame( 'unreadable', RuleStore::install( self::package( array( 'version' => self::NEW_VERSION + 1, 'license' => $license ) ), self::keys() ) );
			$this->assertSame( self::NEW_VERSION, self::version_in_use() );
		}
		$text = "Database license \u{a9} 2026\r\n\tTerms\f\n";
		$this->assertSame( '', RuleStore::install( self::package( array( 'version' => self::NEW_VERSION + 1, 'license' => $text ) ), self::keys() ) );
		$this->assertSame( $text, file_get_contents( self::dir() . '/license.txt' ) );
	}

	public function test_a_package_that_cannot_be_written_is_not_taken_over() {
		RuleStore::install( self::package(), self::keys() );
		$file = self::dir() . '/' . RuleStore::FILE;
		unlink( $file );
		mkdir( $file );
		$this->assertSame( 'not_stored', RuleStore::install( self::package( array( 'version' => self::NEW_VERSION + 1 ) ), self::keys() ) );
		$this->assertSame( self::NEW_VERSION, RuleStore::highest() );
		$this->assertSame( array( '.htaccess', 'index.php', 'signatures.txt' ), array_values( array_diff( scandir( self::dir() ), array( '.', '..' ) ) ) );
		rmdir( $file );
	}

	/* ---- Requests ---- */

	private static function answer( $status, array $data ) {
		$GLOBALS['th_site']['sent'] = array();
		$GLOBALS['th_site']['api']  = function () use ( $status, $data ) {
			return array( $status, json_encode( $data ) );
		};
	}

	private static function connect() {
		Connection::save(
			array(
				'state'   => Connection::ACTIVE,
				'site_id' => '01KD7Q3T5V7X9Z1B3D5F7H9K2M',
				'seed'    => 'ICEiIyQlJicoKSorLC0uLzAxMjM0NTY3ODk6Ozw9Pj8=',
				'url'     => 'https://shop.example',
			)
		);
	}

	/** Version of the package whose firewall rules a request that starts now would use, 0 for the built-in ones. */
	private static function firewall_in_use() {
		RuleSet::forget();
		return RuleSet::active()['version'];
	}

	private static function run_later( $seconds, $hint = null ) {
		$state = RuleUpdates::state();
		foreach ( array( 'asked_at', 'retry_at' ) as $field ) {
			$state[ $field ] = max( 0, $state[ $field ] - $seconds );
		}
		Store::set( RuleUpdates::NAME, json_encode( $state ) );
		RuleStore::forget();
		RuleStore::current( self::keys() );
		return RuleUpdates::run( $hint, 5, self::keys() );
	}

	public function test_nothing_is_asked_without_a_connection_or_a_key() {
		self::answer( 200, array( 'state' => 'update' ) + self::package() );
		$this->assertFalse( RuleUpdates::run( null, 5, self::keys() ) );
		self::connect();
		$this->assertFalse( RuleUpdates::run( null, 5, array() ) );
		$this->assertSame( array(), $GLOBALS['th_site']['sent'] );
	}

	public function test_a_new_package_is_fetched_once() {
		self::connect();
		self::answer( 200, array( 'state' => 'update' ) + self::package() );
		$this->assertTrue( RuleUpdates::run( null, 5, self::keys() ) );
		$this->assertStringEndsWith( '/rules', $GLOBALS['th_site']['sent'][0]['url'] );
		$this->assertSame( self::NEW_VERSION, self::version_in_use() );

		self::answer( 200, array( 'state' => 'current' ) );
		$this->assertFalse( self::run_later( HOUR_IN_SECONDS ) );
		$this->assertFalse( self::run_later( 0, array( 'version' => self::NEW_VERSION, 'channel' => 'live' ) ) );
		$this->assertCount( 0, $GLOBALS['th_site']['sent'] );
		$this->assertFalse( self::run_later( DAY_IN_SECONDS ) );
		$this->assertCount( 1, $GLOBALS['th_site']['sent'] );
		$this->assertStringEndsWith( '/rules?version=' . self::NEW_VERSION . '&channel=live', $GLOBALS['th_site']['sent'][0]['url'] );

		self::answer( 200, array( 'state' => 'update' ) + self::package( array( 'version' => self::NEW_VERSION + 1 ) ) );
		$this->assertTrue( self::run_later( HOUR_IN_SECONDS, array( 'version' => self::NEW_VERSION + 1, 'channel' => 'live' ) ) );
		$this->assertSame( self::NEW_VERSION + 1, self::version_in_use() );
	}

	public function test_the_largest_package_fits_into_an_answer() {
		mt_srand( 1 );
		$packed = '';
		while ( strlen( $packed ) < Package::MAX_PACKED ) {
			$packed .= pack( 'N', mt_rand( 0, 0x7fffffff ) << 1 );
		}
		$answer = json_encode( array( 'state' => 'update', 'package' => base64_encode( $packed ) ) + self::package() );
		$this->assertStringContainsString( '\\/', $answer );
		$this->assertLessThan( RuleUpdates::MAX_ANSWER, strlen( $answer ) + 1000 );
	}

	public function test_a_lost_package_is_fetched_again() {
		self::connect();
		self::answer( 200, array( 'state' => 'update' ) + self::package() );
		RuleUpdates::run( null, 5, self::keys() );
		unlink( self::dir() . '/' . RuleStore::FILE );
		$this->assertTrue( self::run_later( HOUR_IN_SECONDS ) );
		$this->assertStringEndsWith( '/rules', end( $GLOBALS['th_site']['sent'] )['url'] );
	}

	public function test_a_refused_package_is_not_asked_for_again_right_away() {
		self::connect();
		$hint = array( 'version' => self::NEW_VERSION, 'channel' => 'live' );
		self::answer( 200, array( 'sig' => '', 'state' => 'update' ) + self::package() );
		$this->assertFalse( RuleUpdates::run( $hint, 5, self::keys() ) );
		$this->assertSame( 'bad_signature', RuleUpdates::state()['problem'] );
		$this->assertFalse( self::run_later( HOUR_IN_SECONDS, $hint ) );
		$this->assertCount( 1, $GLOBALS['th_site']['sent'] );
		self::answer( 200, array( 'state' => 'update' ) + self::package() );
		$this->assertTrue( self::run_later( 6 * HOUR_IN_SECONDS, $hint ) );
		$this->assertSame( '', RuleUpdates::state()['problem'] );
	}

	public function test_a_service_that_cannot_be_reached_is_left_alone_for_a_while() {
		self::connect();
		self::answer( 503, array() );
		$this->assertFalse( RuleUpdates::run( null, 5, self::keys() ) );
		$this->assertSame( 'unreachable', RuleUpdates::state()['problem'] );
		$sent = count( $GLOBALS['th_site']['sent'] );
		$this->assertFalse( self::run_later( 1800 ) );
		$this->assertCount( $sent, $GLOBALS['th_site']['sent'] );
		self::answer( 200, array( 'state' => 'none' ) );
		$this->assertFalse( self::run_later( 1800 ) );
		$this->assertCount( 1, $GLOBALS['th_site']['sent'] );
		$this->assertSame( '', RuleUpdates::state()['problem'] );
	}

	public function test_the_firewall_keeps_its_rules_when_an_update_fails() {
		$this->assertSame( 0, self::firewall_in_use() );
		self::connect();
		self::answer( 200, array( 'state' => 'update' ) + self::package() );
		RuleUpdates::run( null, 5, self::keys() );
		$this->assertSame( self::NEW_VERSION, self::firewall_in_use() );
		$rules = RuleSet::active()['rules'];
		$this->assertNotEmpty( $rules );

		$new = self::package( array( 'version' => self::NEW_VERSION + 1, 'firewall' => array() ) );
		foreach ( array(
			array( 200, array( 'state' => 'update', 'sig' => '' ) + $new ),
			array( 200, array( 'state' => 'update', 'sig' => self::package()['sig'] ) + $new ),
			array( 200, array( 'state' => 'update', 'key_id' => 'rules-2030-z' ) + $new ),
			array( 200, array( 'state' => 'update', 'package' => substr( $new['package'], 0, -8 ) ) + $new ),
			array( 200, array( 'state' => 'update' ) + self::package( array( 'version' => self::NEW_VERSION - 1, 'firewall' => array() ) ) ),
			array( 503, array() ),
			array( 200, array( 'state' => 'current' ) ),
		) as $i => $answer ) {
			self::answer( $answer[0], $answer[1] );
			$this->assertFalse( self::run_later( 2 * DAY_IN_SECONDS ) );
			$this->assertNotEmpty( $GLOBALS['th_site']['sent'], 'Answer ' . $i );
			$this->assertSame( self::NEW_VERSION, self::firewall_in_use(), 'Answer ' . $i );
			$this->assertSame( $rules, RuleSet::active()['rules'] );
		}
		// The site is no longer connected: nothing new, and what it has stays.
		Connection::save( array( 'state' => '' ) );
		$this->assertFalse( self::run_later( 2 * DAY_IN_SECONDS ) );
		$this->assertSame( self::NEW_VERSION, self::firewall_in_use() );
		// The plugin does not trust the key any more.
		RuleStore::forget();
		RuleUpdates::run( null, 5, array( 'rules-2030-z' => Trust::COMMAND_KEYS['cmd-2026-a'] ) );
		$this->assertSame( 0, self::firewall_in_use() );
	}

	public function test_when_to_ask() {
		$now  = 1800000000;
		$done = array( 'asked_at' => $now - 3600, 'retry_at' => $now - 3000, 'problem' => '' );
		$due  = function ( $hint, array $state = array() ) use ( $done, $now ) {
			return RuleUpdates::is_due( $state + $done, 5, 'live', $hint, $now );
		};
		$this->assertFalse( $due( null ) );
		$this->assertTrue( $due( null, array( 'asked_at' => $now - 82800 ) ) );
		$this->assertTrue( $due( null, array( 'asked_at' => $now + 999 ) ), 'The clock was put back' );
		$this->assertTrue( $due( array( 'version' => 6, 'channel' => 'live' ) ) );
		$this->assertTrue( $due( array( 'version' => 5, 'channel' => 'delayed' ) ) );
		$this->assertFalse( $due( array( 'version' => 4, 'channel' => 'delayed' ) ), 'Older packages are refused anyway' );
		foreach ( array( 'text', array(), array( 'version' => '6', 'channel' => 'live' ), array( 'version' => 6, 'channel' => 'beta' ), array( 'version' => 6 ) ) as $hint ) {
			$this->assertFalse( $due( $hint ) );
		}
		$this->assertFalse( $due( array( 'version' => 6, 'channel' => 'live' ), array( 'retry_at' => $now + 1 ) ) );
		$this->assertTrue( $due( array( 'version' => 6, 'channel' => 'live' ), array( 'retry_at' => $now + 9999999 ) ) );
	}
}
