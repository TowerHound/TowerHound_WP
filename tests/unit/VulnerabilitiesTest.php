<?php

namespace TowerHound\Tests;

use PHPUnit\Framework\TestCase;
use TowerHound\Admin\Actions;
use TowerHound\Connect\Connection;
use TowerHound\Connect\KnownUpdates;
use TowerHound\Connect\Report;
use TowerHound\Connect\Sync;
use TowerHound\Support\Store;
use TowerHound\Vulnerabilities\Installed;
use TowerHound\Vulnerabilities\KnownList;
use TowerHound\Vulnerabilities\Versions;
use TowerHound\Vulnerabilities\Warnings;

/**
 * The list of known vulnerabilities: how it is stored, compared and renewed.
 *
 * @runTestsInSeparateProcesses
 * @preserveGlobalState disabled
 */
final class VulnerabilitiesTest extends TestCase {

	const VERSION = 2026122701;
	const ID_A    = '000229b1-9ea9-4303-a79b-9ff24d1a8532';
	const ID_B    = '0082e46d-fdbe-4ab7-bba3-0681a25d4495';

	protected function setUp(): void {
		require_once dirname( __DIR__ ) . '/connect-stubs.php';
		$GLOBALS['th_options'] = array();
		$GLOBALS['th_events']  = array();
		$GLOBALS['wpdb']       = new \TowerHound_Command_Database();
		$GLOBALS['th_site']    = array( 'sent' => array() );
		$GLOBALS['th_plugins'] = array();
		update_option( 'home', 'https://shop.example' );
	}

	protected function tearDown(): void {
		KnownList::destroy();
	}

	private static function text( array $head = array(), $lines = null ) {
		$head = $head + array(
			'v'           => 1,
			'version'     => self::VERSION,
			'issued_at'   => 1798348800,
			'record_url'  => 'https://source.example/id/',
			'copyright'   => 'Copyright Somebody',
			'license'     => 'You may.',
			'license_url' => 'https://source.example/terms',
		);
		if ( null === $lines ) {
			$lines = "core\twordpress\t" . json_encode( array( array( self::ID_A, 'WordPress <= 6.4.2', array( array( '6.4', 1, '6.4.2', 1 ) ), array( '6.4.3', '6.5' ) ) ) ) . "\n"
				. "plugin\tshop\t" . json_encode( array( array( self::ID_A, 'Shop < 2.0', array( array( '*', 1, '2.0', 0 ) ), array( '2.0' ) ), array( self::ID_B, 'Shop, no fix', array( array( '*', 1, '1.5', 1 ) ), array() ), array( 'x', 'No ID', array( array( '*', 1, '*', 1 ) ), array() ) ) ) . "\n";
		}
		return json_encode( $head ) . "\n" . $lines;
	}

	private static function packed( $text ) {
		return base64_encode( gzencode( $text ) );
	}

	private static function item( $version, $type = 'plugin', $slug = 'shop', $active = true ) {
		return array(
			'type'    => $type,
			'slug'    => $slug,
			'name'    => ucfirst( $slug ),
			'version' => $version,
			'active'  => $active,
		);
	}

	/* ---- Versions ---- */

	/**
	 * @dataProvider ranges
	 */
	public function test_ranges( $expected, $version, $range ) {
		$this->assertSame( $expected, Versions::affected( $version, array( $range ) ) );
	}

	public function ranges() {
		return array(
			array( '< 2.0', '1.9.9', array( '*', 1, '2.0', 0 ) ),
			array( '', '2.0', array( '*', 1, '2.0', 0 ) ),
			array( '<= 2.0', '2.0', array( '*', 1, '2.0', 1 ) ),
			array( '>= 1.0, <= 1.4', '1.0', array( '1.0', 1, '1.4', 1 ) ),
			array( '', '1.0', array( '1.0', 0, '1.4', 1 ) ),
			array( '> 1.0', '9', array( '1.0', 0, '*', 1 ) ),
			array( '*', '0.1-dev', array( '*', 1, '*', 1 ) ),
			array( '1.3', '1.3', array( '1.3', 1, '1.3', 1 ) ),
			array( '<= 1.10', '1.9', array( '*', 1, '1.10', 1 ) ),
			array( '', '1.0', array( '*', 1 ) ),
			array( '', '1.0', 'text' ),
			array( '', '1.0', array( array(), 1, '2.0', 1 ) ),
		);
	}

	public function test_a_list_of_ranges_that_is_none() {
		$this->assertSame( '', Versions::affected( '1.0', null ) );
		$this->assertSame( '1.0', Versions::affected( '1.0', array( null, array( '3', 1, '4', 1 ), array( '1.0', 1, '1.0', 1 ) ) ) );
	}

	public function test_the_nearest_fix_counts_for_one_and_the_highest_for_all() {
		$this->assertSame( '6.4.3', Versions::fix_for( '6.4.1', array( '6.5', '6.3.3', '6.4.3', '6.10' ) ) );
		$this->assertSame( '', Versions::fix_for( '6.4.1', array( '6.4.1', '6.3.3', null ) ) );
		$this->assertSame( '', Versions::fix_for( '6.4.1', null ) );
		$this->assertSame( '1.10', Versions::fix_for_all( array( '1.9', '1.10', '1.2' ) ) );
		$this->assertSame( '', Versions::fix_for_all( array( '1.9', '' ) ) );
		$this->assertSame( '', Versions::fix_for_all( array() ) );
	}

	/* ---- KnownList and Warnings ---- */

	public function test_installed_versions_are_compared_with_the_list() {
		$this->assertNull( KnownList::head() );
		$this->assertSame( array(), KnownList::find( array( "plugin\tshop" => 1 ) ) );
		$this->assertSame( '', KnownList::install( self::packed( self::text() ) ) );
		$this->assertSame( self::VERSION, KnownList::head()['version'] );

		$installed = array(
			"core\twordpress" => self::item( '6.4.1', 'core', 'wordpress' ),
			"plugin\tshop"    => self::item( '1.5' ),
			"plugin\tother"   => self::item( '1.0', 'plugin', 'other' ),
			"theme\tshop"     => self::item( '1.0', 'theme' ),
		);
		$found     = Warnings::compare( $installed, KnownList::find( $installed ) );
		$this->assertSame( array( "core\twordpress", "plugin\tshop" ), array_keys( $found ) );
		$this->assertSame( '6.4.3', $found["core\twordpress"]['fix'] );
		$this->assertSame( array( self::ID_A, self::ID_B ), array_column( $found["plugin\tshop"]['records'], 'id' ) );
		$this->assertSame( array( '< 2.0', '<= 1.5' ), array_column( $found["plugin\tshop"]['records'], 'affected' ) );
		$this->assertSame( '', $found["plugin\tshop"]['fix'], 'One of the two has no fix' );

		$installed["plugin\tshop"]['version'] = '1.6';
		$this->assertSame( '2.0', Warnings::compare( $installed, KnownList::find( $installed ) )["plugin\tshop"]['fix'] );
		$installed["plugin\tshop"]['version'] = '2.0';
		$this->assertArrayNotHasKey( "plugin\tshop", Warnings::compare( $installed, KnownList::find( $installed ) ) );
	}

	public function test_a_damaged_list_does_not_replace_the_good_one() {
		KnownList::install( self::packed( self::text() ) );
		$good = gzencode( self::text( array( 'version' => 9 ) ) );
		foreach ( array(
			null,
			array(),
			'',
			'*',
			base64_encode( 'text' ),
			base64_encode( substr( $good, 0, -20 ) ),
			base64_encode( substr( $good, 0, -4 ) . "\0\0\0\0" ),
			self::packed( '' ),
			self::packed( "[]\n" ),
			self::packed( rtrim( self::text(), "\n" ) ),
			self::packed( self::text( array( 'v' => 2 ) ) ),
			self::packed( self::text( array( 'version' => '9' ) ) ),
			self::packed( self::text( array( 'license' => '' ) ) ),
			self::packed( self::text( array( 'copyright' => null ) ) ),
			self::packed( self::text( array( 'record_url' => 'javascript:alert(1)//' ) ) ),
			self::packed( self::text( array(), str_repeat( str_repeat( 'x', 1023 ) . "\n", KnownList::MAX_TEXT / 1024 ) ) ),
		) as $i => $list ) {
			$this->assertSame( 'unreadable', KnownList::install( $list ), 'Case ' . $i );
			$this->assertSame( self::VERSION, KnownList::head()['version'] );
		}
		$dir = WP_CONTENT_DIR . '/uploads/towerhound/' . get_option( KnownList::OPTION );
		$this->assertSame( array( '.htaccess', 'index.php', KnownList::FILE ), array_values( array_diff( scandir( $dir ), array( '.', '..' ) ) ) );
		KnownList::destroy();
		$this->assertDirectoryDoesNotExist( $dir );
	}

	public function test_the_scanner_only_skips_the_file_that_was_sent() {
		KnownList::install( self::packed( self::text() ) );
		$this->assertCount( 1, KnownList::paths() );
		file_put_contents( WP_CONTENT_DIR . '/uploads/towerhound/' . get_option( KnownList::OPTION ) . '/' . KnownList::FILE, '<?php' );
		$this->assertSame( array(), KnownList::paths() );
	}

	public function test_an_ignored_warning_comes_back_when_something_changes() {
		$item     = array( 'version' => '1.0', 'records' => array( array( 'id' => self::ID_A ) ) );
		$decision = array( 'version' => '1.0', 'ids' => array( self::ID_A, self::ID_B ) );
		$this->assertTrue( Warnings::is_ignored( $item, $decision ) );
		$this->assertFalse( Warnings::is_ignored( array( 'version' => '1.1' ) + $item, $decision ) );
		$this->assertFalse( Warnings::is_ignored( $item, array( 'version' => '1.0', 'ids' => array( self::ID_B ) ) ) );
		foreach ( array( null, 'text', array(), array( 'version' => '1.0', 'ids' => 'x' ) ) as $broken ) {
			$this->assertFalse( Warnings::is_ignored( $item, $broken ) );
		}

		$records = array( array( 'id' => self::ID_A ) );
		$items   = array(
			"plugin\tzoo"  => self::item( '1.0', 'plugin', 'zoo' ) + array( 'records' => $records ),
			"plugin\tshop" => self::item( '1.0', 'plugin', 'shop', false ) + array( 'records' => $records ),
		);
		update_option( Warnings::OPTION, array( 'state' => 'x', 'checked_at' => 1, 'items' => $items ) );
		$this->assertSame( array( 'Zoo', 'Shop' ), array_column( Warnings::all(), 'name' ), 'Active ones first' );
		$this->assertSame( 'vulnerability_missing', Warnings::set_ignored( "plugin\tnone", true ) );
		$this->assertSame( 'vulnerability_ignored', Warnings::set_ignored( "plugin\tzoo", true ) );
		$this->assertSame( array( 'Shop' ), array_column( Warnings::all(), 'name' ) );
		$this->assertSame( array( 'Zoo' ), array_column( Warnings::all( true ), 'name' ) );
		$this->assertSame( 'vulnerability_restored', Warnings::set_ignored( "plugin\tzoo", false ) );
		$this->assertCount( 2, Warnings::all() );
	}

	public function test_the_slug_of_a_plugin() {
		$this->assertSame( 'shop', Installed::plugin_slug( 'shop/main.php' ) );
		$this->assertSame( 'hello', Installed::plugin_slug( 'hello.php' ) );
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

	private static function run_later( $seconds, $hint = null ) {
		$state = KnownUpdates::state();
		foreach ( array( 'asked_at', 'retry_at' ) as $field ) {
			$state[ $field ] = max( 0, $state[ $field ] - $seconds );
		}
		Store::set( KnownUpdates::NAME, json_encode( $state ) );
		return KnownUpdates::run( $hint );
	}

	private static function install_shop( $version ) {
		require_once dirname( __DIR__ ) . '/installed-stubs.php';
		$GLOBALS['th_plugins'] = array( 'Shop/main.php' => array( 'Name' => 'Shop', 'Version' => $version ), 'none/none.php' => array( 'Name' => 'None', 'Version' => '' ) );
	}

	public function test_a_connected_site_fetches_the_list_and_says_nothing_about_itself() {
		self::install_shop( '1.5' );
		self::answer( 200, array( 'state' => 'update', 'list' => self::packed( self::text() ) ) );
		$this->assertFalse( KnownUpdates::run() );
		$this->assertSame( array(), $GLOBALS['th_site']['sent'], 'Not connected' );

		self::connect();
		$this->assertTrue( KnownUpdates::run() );
		$this->assertCount( 1, Warnings::all() );
		$request = $GLOBALS['th_site']['sent'][0];
		$this->assertStringEndsWith( '/vulnerabilities', $request['url'] );
		$this->assertNull( $request['body'] );
		$this->assertStringNotContainsStringIgnoringCase( 'main.php', json_encode( $request ) );

		self::answer( 200, array( 'state' => 'current' ) );
		$this->assertFalse( self::run_later( HOUR_IN_SECONDS, array( 'version' => self::VERSION ) ) );
		$this->assertCount( 0, $GLOBALS['th_site']['sent'] );
		$this->assertFalse( self::run_later( DAY_IN_SECONDS ) );
		$this->assertStringEndsWith( '/vulnerabilities?version=' . self::VERSION, $GLOBALS['th_site']['sent'][0]['url'] );

		self::answer( 200, array( 'state' => 'update', 'list' => self::packed( self::text( array( 'version' => self::VERSION + 1 ), "plugin\tother\t[]\n" ) ) ) );
		$this->assertTrue( self::run_later( HOUR_IN_SECONDS, array( 'version' => self::VERSION + 1 ) ) );
		$this->assertSame( array(), Warnings::all() );
	}

	public function test_a_list_that_cannot_be_used_is_not_asked_for_again_right_away() {
		self::connect();
		self::answer( 200, array( 'state' => 'update', 'list' => 'x' ) );
		$this->assertFalse( KnownUpdates::run() );
		$this->assertSame( 'unreadable', KnownUpdates::state()['problem'] );
		$this->assertFalse( self::run_later( HOUR_IN_SECONDS, array( 'version' => self::VERSION ) ) );
		$this->assertCount( 1, $GLOBALS['th_site']['sent'] );
		self::answer( 503, array() );
		$this->assertFalse( self::run_later( DAY_IN_SECONDS ) );
		$this->assertSame( 'unreachable', KnownUpdates::state()['problem'] );
		self::answer( 200, array( 'state' => 'none' ) );
		$this->assertFalse( self::run_later( DAY_IN_SECONDS ) );
		$this->assertSame( '', KnownUpdates::state()['problem'] );
	}

	public function test_the_largest_list_fits_into_an_answer() {
		$this->assertLessThan( KnownUpdates::MAX_ANSWER, 4 * KnownList::MAX_PACKED / 3 * ( 1 + 1 / 64 ) + 1000 );
	}

	public function test_the_result_is_renewed_after_an_update() {
		self::install_shop( '1.5' );
		KnownList::install( self::packed( self::text() ) );
		Warnings::catch_up();
		$this->assertSame( 0, Warnings::checked_at(), 'Nothing is compared on other pages before the first time' );
		Warnings::refresh();
		$this->assertSame( 'Shop', array_values( Warnings::all() )[0]['name'] );

		$GLOBALS['th_plugins']['Shop/main.php']['Version'] = '2.0';
		Warnings::catch_up();
		$this->assertCount( 1, Warnings::all(), 'Nobody said that something changed' );
		Warnings::expire();
		$this->assertCount( 1, Warnings::all() );
		Warnings::catch_up();
		$this->assertSame( array(), Warnings::all() );

		KnownList::destroy();
		Warnings::refresh();
		$this->assertSame( 0, Warnings::checked_at() );
	}

	/* ---- Reports ---- */

	/** Answers like TowerHound and returns what the site reported. */
	private static function report() {
		$GLOBALS['th_site']['sent'] = array();
		$GLOBALS['th_site']['api']  = function ( $path, $body ) {
			return array( 200, json_encode( array( 'address' => array( 'state' => 'confirmed', 'registered_url' => 'https://shop.example' ), 'entitlements' => array( 'plan' => 'free', 'findings' => false ), 'commands' => array() ) ) );
		};
		self::assertTrue( Sync::run() );
		return json_decode( $GLOBALS['th_site']['sent'][0]['body'], true );
	}

	public function test_only_vulnerable_versions_are_reported() {
		self::install_shop( '1.5' );
		$GLOBALS['th_plugins']['private-thing/main.php'] = array( 'Name' => 'Private Thing', 'Version' => '3.1' );
		self::connect();
		$this->assertArrayNotHasKey( 'vulnerable', self::report(), 'Without a list the site does not know' );

		KnownList::install( self::packed( self::text() ) );
		$report = self::report();
		$this->assertSame(
			array(
				'total' => 1,
				'items' => array(
					array(
						'type'          => 'plugin',
						'slug'          => 'Shop',
						'name'          => 'Shop',
						'version'       => '1.5',
						'active'        => true,
						'fix'           => null,
						'records_total' => 2,
						'records'       => array(
							array( 'id' => self::ID_A, 'title' => 'Shop < 2.0', 'fix' => '2.0' ),
							array( 'id' => self::ID_B, 'title' => 'Shop, no fix', 'fix' => null ),
						),
					),
				),
			),
			$report['vulnerable']
		);
		$this->assertStringNotContainsStringIgnoringCase( 'private', json_encode( $GLOBALS['th_site']['sent'] ) );
	}

	public function test_an_update_or_an_ignored_warning_is_reported_soon() {
		self::install_shop( '1.5' );
		KnownList::install( self::packed( self::text() ) );
		self::connect();
		$this->assertSame( 1, self::report()['vulnerable']['total'] );

		Warnings::set_ignored( "plugin\tshop", true );
		$this->assertSame( array( 'total' => 0, 'items' => array() ), self::report()['vulnerable'] );
		Warnings::set_ignored( "plugin\tshop", false );
		$this->assertSame( 1, self::report()['vulnerable']['total'] );
		$this->assertContains( 'ignore_vulnerability', Actions::REPORTED );

		// Updated over SFTP: nobody says so.
		$GLOBALS['th_plugins']['Shop/main.php']['Version'] = '2.0';
		$this->assertSame( 0, self::report()['vulnerable']['total'] );

		$GLOBALS['th_events'] = array();
		Warnings::expire();
		$this->assertEqualsWithDelta( time() + 10, $GLOBALS['th_events'][ Sync::HOOK ], 2 );
	}

	public function test_a_site_at_another_address_says_nothing() {
		self::install_shop( '1.5' );
		KnownList::install( self::packed( self::text() ) );
		self::connect();
		update_option( 'home', 'https://staging.shop.example' );
		$this->assertArrayNotHasKey( 'vulnerable', self::report() );
	}

	public function test_a_long_report_is_cut_but_counted() {
		$record = array( 'id' => self::ID_A, 'title' => str_repeat( 't', 300 ), 'affected' => '*', 'fix' => '' );
		$items  = array();
		for ( $i = 0; $i < 150; $i++ ) {
			$items[ "plugin\tshop" . $i ] = self::item( '1.0', 'plugin', 'shop' . $i ) + array( 'fix' => '', 'records' => array_fill( 0, 30, $record ) );
		}
		KnownList::install( self::packed( self::text() ) );
		self::install_shop( '9' );
		Warnings::refresh();
		$stored          = get_option( Warnings::OPTION );
		$stored['items'] = $items; // As if all of these were installed.
		update_option( Warnings::OPTION, $stored );
		$report = Report::vulnerable();
		$this->assertSame( 150, $report['total'] );
		$this->assertLessThanOrEqual( Report::VULNERABLE_BYTES, strlen( json_encode( $report['items'] ) ) );
		$this->assertGreaterThan( 5, count( $report['items'] ) );
		$this->assertSame( array( 30, Report::VULNERABLE_RECORDS ), array( $report['items'][0]['records_total'], count( $report['items'][0]['records'] ) ) );
	}
}
