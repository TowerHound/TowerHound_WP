<?php

namespace TowerHound\Tests;

use PHPUnit\Framework\TestCase;
use TowerHound\Connect\Trust;
use TowerHound\Firewall\Exceptions;
use TowerHound\Firewall\Firewall;
use TowerHound\Firewall\Rules;
use TowerHound\Firewall\RuleSet;
use TowerHound\Firewall\Trial;
use TowerHound\Support\Settings;

/**
 * Firewall rules from a package: which ones are used, and what happens to a request that matches one.
 */
final class RuleSetTest extends TestCase {

	const VERSION = 2030010101;

	private $globals;

	protected function setUp(): void {
		require_once dirname( __DIR__ ) . '/admin-stubs.php';
		require_once dirname( __DIR__ ) . '/option-stubs.php';
		$this->globals         = array( $_GET, $_POST, $_SERVER );
		$GLOBALS['wpdb']       = new \TowerHound_Counting_Database();
		$GLOBALS['th_options'] = array();
		$GLOBALS['th_test']    = array( 'can' => false );
		Settings::flush_cache();
		add_option( Settings::OPTION, Settings::defaults(), '', 'no' );
		RuleSet::install();
		RuleSet::forget();
	}

	protected function tearDown(): void {
		list( $_GET, $_POST, $_SERVER ) = $this->globals;
		Settings::flush_cache();
		RuleSet::forget();
		unset( $GLOBALS['wpdb'] );
	}

	/** A rule as it is in a package. */
	private static function rule( $id, array $changes = array(), $pattern = '/evil:\d/', array $targets = array( 'query', 'body' ), $name = null ) {
		return $changes + array(
			'id'         => $id,
			'title'      => 'Title of ' . $id,
			'category'   => 'exploit',
			'action'     => 'block',
			'conditions' => array( array( 'targets' => $targets, 'name' => $name, 'pattern' => base64_encode( $pattern ) ) ),
		);
	}

	private static function package( array $rules, $version = self::VERSION, $channel = 'live' ) {
		return array( 'version' => $version, 'channel' => $channel, 'firewall' => $rules );
	}

	/** The built-in rules as a package would have them. */
	private static function built_in() {
		$rules = Rules::built_in();
		foreach ( $rules as &$rule ) {
			$rule['title']                    = 'Title of ' . $rule['id'];
			$rule['conditions'][0]['pattern'] = base64_encode( $rule['conditions'][0]['pattern'] );
		}
		return $rules;
	}

	/** Rule IDs that a request starting now would use. */
	private static function ids() {
		RuleSet::forget();
		return array_column( RuleSet::active()['rules'], 'id' );
	}

	private static function stored() {
		return $GLOBALS['th_options'][ RuleSet::OPTION ]['value'];
	}

	/** Runs the firewall for a request. Returns whether it was refused and the log entries. */
	private static function request( $uri, array $post = array() ) {
		$query = explode( '?', $uri, 2 );
		parse_str( isset( $query[1] ) ? $query[1] : '', $_GET );
		$_POST   = $post;
		$_SERVER = array( 'REMOTE_ADDR' => '198.51.100.20', 'REQUEST_METHOD' => 'POST', 'REQUEST_URI' => $uri, 'HTTP_USER_AGENT' => 'Mozilla/5.0' );
		RuleSet::forget();
		Settings::flush_cache();
		$GLOBALS['wpdb']->queries = array();
		$is_refused               = false;
		try {
			Firewall::inspect();
		} catch ( \TowerHound_Request_Ended $end ) {
			$is_refused = true;
		}
		$log = array();
		foreach ( preg_grep( '/^INSERT wp_th_firewall_log /', $GLOBALS['wpdb']->queries ) as $query ) {
			$log[] = json_decode( substr( $query, 26 ), true );
		}
		return array( $is_refused, $log );
	}

	/* ---- Which rules are used ---- */

	public function test_without_a_package_the_built_in_rules_are_used() {
		$this->assertSame( array_column( Rules::built_in(), 'id' ), self::ids() );
		$this->assertSame( 0, RuleSet::active()['version'] );
		$this->assertSame( array(), RuleSet::weakened() );
		$this->assertTrue( self::request( '/?q=1+UNION+SELECT+1' )[0] );
		unset( $GLOBALS['th_options'][ RuleSet::OPTION ] );
		$this->assertCount( 24, self::ids() );
	}

	public function test_the_rules_of_a_package_replace_the_built_in_ones() {
		RuleSet::take( self::package( array( self::rule( 'x.one' ) ) ) );
		$this->assertSame( array( 'x.one' ), self::ids() );
		$this->assertSame( self::VERSION, RuleSet::active()['version'] );
		$this->assertSame( 'Title of x.one', RuleSet::title( 'x.one' ) );
		$this->assertSame( '', RuleSet::title( 'x.two' ) );
		$this->assertTrue( self::request( '/?q=evil:1' )[0] );
		$this->assertFalse( self::request( '/?q=1+UNION+SELECT+1' )[0] );
		$this->assertStringNotContainsString( 'evil', self::stored() );
	}

	public function test_a_copy_that_cannot_be_used_leaves_the_built_in_rules() {
		$good = self::package( array( self::rule( 'x.one' ) ) );
		RuleSet::take( $good );
		$text = self::stored();
		foreach ( array( '', null, array(), 'x', substr( $text, 0, -1 ), str_replace( 'x.one', 'x.two', $text ), md5( '[]' ) . "\n[]", md5( '7' ) . "\n7" ) as $damaged ) {
			update_option( RuleSet::OPTION, $damaged, true );
			$this->assertCount( 24, self::ids() );
			$this->assertSame( 0, RuleSet::active()['version'] );
		}
		// It is repaired the next time.
		RuleSet::take( $good );
		$this->assertSame( $text, self::stored() );
	}

	public function test_a_copy_older_than_the_plugin_is_not_used() {
		RuleSet::take( self::package( array( self::rule( 'x.one' ) ), Trust::RULES_LOWEST - 1 ) );
		$this->assertCount( 24, self::ids() );
		RuleSet::take( self::package( array( self::rule( 'x.one' ) ), Trust::RULES_LOWEST ) );
		$this->assertCount( 1, self::ids() );
	}

	public function test_without_a_trusted_package_the_copy_goes() {
		RuleSet::take( self::package( array( self::rule( 'x.one' ) ) ) );
		RuleSet::take( null );
		$this->assertCount( 24, self::ids() );
		$GLOBALS['wpdb']->queries = array();
		RuleSet::take( null );
		$this->assertSame( array(), $GLOBALS['wpdb']->queries );
	}

	public function test_the_copy_is_only_made_when_something_changed() {
		$package = self::package( array( self::rule( 'x.one' ) ) );
		RuleSet::take( $package );
		$GLOBALS['wpdb']->queries = array();
		RuleSet::take( $package );
		$this->assertSame( array(), $GLOBALS['wpdb']->queries );
		// The same package after an update of the plugin.
		$text = str_replace( ' ' . TOWERHOUND_VERSION . ' ', ' 0.0.1 ', substr( self::stored(), 33 ), $count );
		$this->assertSame( 1, $count );
		update_option( RuleSet::OPTION, md5( $text ) . "\n" . $text, true );
		$this->assertCount( 24, self::ids(), 'The key of the package may not be trusted any more' );
		$GLOBALS['wpdb']->queries = array();
		RuleSet::take( $package );
		$this->assertSame( array( 'UPDATE option ' . RuleSet::OPTION ), $GLOBALS['wpdb']->queries );
		// The other channel has the same version.
		RuleSet::take( self::package( array( self::rule( 'x.two' ) ), self::VERSION, 'delayed' ) );
		$this->assertSame( array( 'x.two' ), self::ids() );
	}

	public function test_a_package_cannot_turn_the_firewall_off() {
		$packages = array(
			array( 'version' => self::VERSION, 'channel' => 'live' ),
			self::package( array() ),
			array( 'firewall' => 'none' ) + self::package( array() ),
			self::package( array( self::rule( 'x.one', array( 'action' => 'maybe' ) ), 'text', null ) ),
			self::package( array( self::rule( 'x.huge', array(), '/' . str_repeat( 'a', RuleSet::MAX_BYTES ) . '/' ) ) ),
		);
		foreach ( $packages as $i => $package ) {
			RuleSet::take( self::package( array( self::rule( 'x.before' ) ), self::VERSION - 1 ) );
			RuleSet::take( $package );
			$this->assertCount( 24, self::ids(), 'Package ' . $i );
			$this->assertSame( array(), RuleSet::weakened() );
		}
	}

	public function unusable() {
		$condition = function ( array $changes ) {
			return array( 'conditions' => array( $changes + array( 'targets' => array( 'body' ), 'name' => null, 'pattern' => base64_encode( '/evil/' ) ) ) );
		};
		return array(
			'unknown action'       => array( array( 'action' => 'maybe' ) ),
			'reserved category'    => array( array( 'category' => 'login' ) ),
			'long category'        => array( array( 'category' => str_repeat( 'a', 21 ) ) ),
			'no condition'         => array( array( 'conditions' => array() ) ),
			'six conditions'       => array( array( 'conditions' => array_fill( 0, 6, $condition( array() )['conditions'][0] ) ) ),
			'unknown target'       => array( $condition( array( 'targets' => array( 'body', 'cookie' ) ) ) ),
			'no target'            => array( $condition( array( 'targets' => array() ) ) ),
			'name for the path'    => array( $condition( array( 'targets' => array( 'path' ), 'name' => 'a' ) ) ),
			'name of another type' => array( $condition( array( 'name' => 7 ) ) ),
			'not base64'           => array( $condition( array( 'pattern' => '/evil/' ) ) ),
			'other delimiter'      => array( $condition( array( 'pattern' => base64_encode( '#evil#' ) ) ) ),
			'UTF-8 mode'           => array( $condition( array( 'pattern' => base64_encode( '/evil/u' ) ) ) ),
			'UTF-8 mode inside'    => array( $condition( array( 'pattern' => base64_encode( '/(*UTF8)evil/' ) ) ) ),
			'does not compile'     => array( $condition( array( 'pattern' => base64_encode( '/(evil/' ) ) ) ),
			'slow'                 => array( $condition( array( 'pattern' => base64_encode( '/\s+\s+[xy]/' ) ) ) ),
			'slow behind a word'   => array( $condition( array( 'pattern' => base64_encode( '/\bcb\[(?:[^\]]+\]\[)?[^\]]*\]=eval/i' ) ) ) ),
			'very slow'            => array( $condition( array( 'pattern' => base64_encode( '/(a+)+$/' ) ) ) ),
		);
	}

	/** @dataProvider unusable */
	public function test_a_rule_that_cannot_be_used_is_left_out( array $changes ) {
		RuleSet::take( self::package( array( self::rule( 'x.bad', $changes ), self::rule( 'x.good' ) ) ) );
		$this->assertSame( array( 'x.good' ), self::ids() );
		$this->assertSame( 'unusable', RuleSet::weakened()['x.bad'] );
		$this->assertSame( 'Title of x.bad', RuleSet::title( 'x.bad' ) );
	}

	public function test_a_very_slow_pattern_does_not_hold_up_the_trial() {
		$began = microtime( true );
		$this->assertFalse( Trial::passes( '/"role":(?:\s|[^}])*?"administrator"/i', hrtime( true ) + 1e10 ) );
		$this->assertLessThan( 10, microtime( true ) - $began );
	}

	public function test_the_built_in_patterns_are_quick() {
		foreach ( Rules::built_in() as $rule ) {
			$this->assertTrue( Trial::passes( $rule['conditions'][0]['pattern'], hrtime( true ) + 1e9 ), $rule['id'] );
		}
	}

	public function test_what_protects_less_than_before() {
		$rules = self::built_in();
		RuleSet::take( self::package( $rules ) );
		$this->assertSame( array(), RuleSet::weakened() );
		$this->assertSame( array_column( Rules::built_in(), 'id' ), self::ids() );

		$rules[1]['action']                   = 'log';
		$rules[2]['conditions'][0]['pattern'] = base64_encode( '/(/' );
		$off                                  = array_shift( $rules )['id'];
		$rules[]                              = self::rule( 'x.new', array( 'action' => 'log' ) );
		RuleSet::take( self::package( $rules, self::VERSION + 1 ) );
		RuleSet::forget();
		$weakened = RuleSet::weakened();
		ksort( $weakened );
		$expected = array( $off => 'off', $rules[0]['id'] => 'log' );
		ksort( $expected );
		$this->assertSame( $expected, $weakened );

		// The third one cannot be read here, so the plugin uses its own conditions.
		$used = array_column( RuleSet::active()['rules'], null, 'id' )[ $rules[1]['id'] ];
		$this->assertSame( Rules::built_in()[2]['conditions'], $used['conditions'] );
		$this->assertSame( 'block', $used['action'] );
		$rules[1]['action'] = 'log';
		RuleSet::take( self::package( $rules, self::VERSION + 2 ) );
		$this->assertSame( 'log', RuleSet::weakened()[ $rules[1]['id'] ] );
	}

	/* ---- Requests ---- */

	public function test_a_rule_that_only_records_does_not_refuse() {
		RuleSet::take( self::package( array( self::rule( 'x.log', array( 'action' => 'log' ) ), self::rule( 'x.block', array(), '/worse/' ) ) ) );
		list( $is_refused, $log ) = self::request( '/?q=evil:1' );
		$this->assertFalse( $is_refused );
		$this->assertSame( array( array( 'x.log', 2, 'evil:1' ) ), array( array( $log[0]['rule_id'], $log[0]['log_only'], $log[0]['excerpt'] ) ) );
		// It does not keep the others from refusing.
		list( $is_refused, $log ) = self::request( '/?q=evil:1+worse' );
		$this->assertTrue( $is_refused );
		$this->assertSame( array( 'x.log' => 2, 'x.block' => 0 ), array_column( $log, 'log_only', 'rule_id' ) );
		// In log only mode it can still be told from the ones that would have refused.
		$GLOBALS['th_options'][ Settings::OPTION ]['value']['firewall_log_only'] = true;
		list( $is_refused, $log ) = self::request( '/?q=evil:1+worse' );
		$this->assertFalse( $is_refused );
		$this->assertSame( array( 'x.log' => 2, 'x.block' => 1 ), array_column( $log, 'log_only', 'rule_id' ) );
	}

	public function test_an_exception_applies_to_a_rule_of_a_package() {
		RuleSet::take( self::package( array( self::rule( 'x.one' ) ) ) );
		list( $is_refused, $log ) = self::request( '/form/', array( 'text' => 'evil:1' ) );
		$this->assertTrue( $is_refused );
		$this->assertSame( 'exception_added', Exceptions::add( Exceptions::from_entry( $log[0] ) ) );
		$this->assertFalse( self::request( '/form/', array( 'text' => 'evil:1' ) )[0] );
		$this->assertTrue( self::request( '/form/', array( 'other' => 'evil:1' ) )[0] );
		$this->assertTrue( self::request( '/other/', array( 'text' => 'evil:1' ) )[0] );
	}

	public function test_secrets_are_compared_but_not_recorded() {
		RuleSet::take( self::package( array( self::rule( 'x.one' ), self::rule( 'x.path', array(), '/passwd/', array( 'path' ) ) ) ) );
		$this->assertFalse( self::request( '/?password=evil:1' )[0] );
		$cases = array(
			array( '/?user%5Bpassword%5D=evil:1&b=2', array() ),
			array( '/?user[apiToken][0]=evil:1', array() ),
			array( '/?action[password]=evil:1', array() ),
			array( '/', array( 'user' => array( 'password' => 'evil:1' ) ) ),
			array( '/', array( 'action' => array( 'token' => array( 'x' => 'evil:1' ) ) ) ),
			array( '/passwd?password=evil:1', array() ),
		);
		foreach ( $cases as $case ) {
			list( $is_refused, $log ) = self::request( $case[0], $case[1] );
			$this->assertTrue( $is_refused, $case[0] );
			$this->assertStringNotContainsString( 'evil:1', json_encode( $log ) );
		}
	}
}
