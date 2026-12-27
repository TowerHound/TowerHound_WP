<?php

namespace TowerHound\Tests;

use PHPUnit\Framework\TestCase;
use TowerHound\Connect\KeyPair;
use TowerHound\Update\Release;
use TowerHound\Update\Updater;

/**
 * New versions of the plugin: who may release one, what WordPress is told, and which package it gets.
 *
 * @runTestsInSeparateProcesses
 * @preserveGlobalState disabled
 */
final class UpdateTest extends TestCase {

	const PLUGIN  = 'towerhound/towerhound.php';
	const PACKAGE = 'a zip file';

	protected function setUp(): void {
		require_once dirname( __DIR__ ) . '/update-stubs.php';
		$GLOBALS['wpdb']    = new \TowerHound_Table_Database();
		$GLOBALS['th_site'] = array(
			'asked'     => array(),
			'downloads' => array(),
		);
		is_dir( TOWERHOUND_DIR ) || mkdir( TOWERHOUND_DIR, 0777, true );
		$this->install( '1.2.0' );
	}

	protected function tearDown(): void {
		unlink( TOWERHOUND_FILE );
	}

	private function install( $version ) {
		file_put_contents( TOWERHOUND_FILE, "<?php\n/**\n * Plugin Name: TowerHound\n * Version: $version\n */\n" );
	}

	private static function manifest( array $changes = array() ) {
		return $changes + array(
			'v'            => 1,
			'product'      => 'towerhound-wordpress',
			'version'      => '1.10.0',
			'released_at'  => 1798300000,
			'size'         => strlen( self::PACKAGE ),
			'sha256'       => hash( 'sha256', self::PACKAGE ),
			'requires'     => '4.7',
			'requires_php' => '7.3',
			'tested'       => '7.2',
			'changes'      => array( 'New: <b>things</b>' ),
		);
	}

	private static function sign( array $manifest, $prefix = Release::PREFIX, $key_id = 'rel-2026-a' ) {
		$text = json_encode( $manifest );
		return array(
			'version'      => '99.0.0', // Not signed, so it must not matter.
			'key_id'       => $key_id,
			'manifest'     => base64_encode( $text ),
			'manifest_sig' => KeyPair::from_seed( TOWERHOUND_TEST_SEED )->sign( $prefix . $text ),
		);
	}

	private function publish( array $envelope, $package = self::PACKAGE, $version = '1.10.0' ) {
		$GLOBALS['th_site']['downloads'] = array(
			Release::FEED            => json_encode( $envelope ),
			Release::url( $version ) => $package,
		);
	}

	/** Lets the time between two requests pass. */
	private function wait() {
		$store          = &$GLOBALS['wpdb']->store['update_state'];
		$state          = json_decode( $store['value'], true );
		$state['asked_at'] -= Updater::WAIT;
		$store['value'] = json_encode( $state );
	}

	private function offer() {
		return Updater::offer( (object) array( 'last_checked' => 1 ) );
	}

	private function download( $package = null, $extra = array( 'plugin' => self::PLUGIN ) ) {
		return Updater::download( false, null === $package ? Release::url( '1.10.0' ) : $package, null, $extra );
	}

	/* ---- Who may release a version ---- */

	public function test_the_real_keys_are_built_in() {
		$source = file_get_contents( dirname( __DIR__, 2 ) . '/src/Update/Release.php' );
		preg_match_all( "/'(rel-[^']+)' => '([^']+)'/", $source, $m );
		$this->assertSame( array( 'rel-2026-a', 'rel-2026-b' ), $m[1] );
		foreach ( $m[2] as $key ) {
			$this->assertSame( 32, strlen( base64_decode( $key, true ) ) );
			$this->assertNotSame( KeyPair::from_seed( TOWERHOUND_TEST_SEED )->public_key(), $key );
		}
	}

	public function test_a_signed_release_is_read() {
		$release = Release::open( self::sign( self::manifest() ) );
		$this->assertSame( '1.10.0', $release['version'] );
		$this->assertSame( 'https://get.towerhound.com/wordpress/1.10.0/towerhound-1.10.0.zip', $release['url'] );
	}

	public function test_anything_else_is_refused() {
		$good  = self::sign( self::manifest() );
		$other = self::sign( self::manifest( array( 'version' => '1.11.0' ) ) );
		$bad   = array(
			'nothing'            => null,
			'no signature'       => array_diff_key( $good, array( 'manifest_sig' => 1 ) ),
			'damaged signature'  => array( 'manifest_sig' => 'AAAA' ) + $good,
			'signature of other' => array( 'manifest_sig' => $other['manifest_sig'] ) + $good,
			'unknown key'        => array( 'key_id' => 'rel-2027-a' ) + $good,
			'other key'          => array( 'key_id' => 'rel-2026-b' ) + $good,
			'list as key'        => array( 'key_id' => array( 'rel-2026-a' ) ) + $good,
			'release of agent'   => self::sign( self::manifest(), "towerhound-release-v1\n" ),
			'no prefix'          => self::sign( self::manifest(), '' ),
			'other product'      => self::sign( self::manifest( array( 'product' => 'towerhound-agent' ) ) ),
			'other format'       => self::sign( self::manifest( array( 'v' => 2 ) ) ),
			'path as version'    => self::sign( self::manifest( array( 'version' => '1.10.0/../../x' ) ) ),
			'line in version'    => self::sign( self::manifest( array( 'version' => "1.10.0\n" ) ) ),
			'no checksum'        => self::sign( self::manifest( array( 'sha256' => '' ) ) ),
			'size as text'       => self::sign( self::manifest( array( 'size' => '10' ) ) ),
			'html in tested'     => self::sign( self::manifest( array( 'tested' => '<b>' ) ) ),
		);
		$this->assertNotNull( Release::open( $good ) );
		foreach ( $bad as $name => $envelope ) {
			$this->assertNull( Release::open( $envelope ), $name );
		}
	}

	/* ---- What WordPress is told ---- */

	public function test_a_newer_release_is_offered() {
		$this->publish( self::sign( self::manifest() ) );
		$updates = $this->offer();
		$entry   = $updates->response[ self::PLUGIN ];
		$this->assertSame( array( '1.10.0', 'towerhound', Release::url( '1.10.0' ) ), array( $entry->new_version, $entry->slug, $entry->package ) );
		$this->assertSame( array(), $updates->no_update );
		$this->assertSame( 1, $updates->last_checked );
	}

	public function test_the_same_or_an_older_release_is_not_an_update() {
		$this->publish( self::sign( self::manifest() ) );
		foreach ( array( '1.10.0', '1.11.0' ) as $installed ) {
			$this->install( $installed );
			$updates = $this->offer();
			$this->assertSame( array(), $updates->response );
			$this->assertArrayHasKey( self::PLUGIN, $updates->no_update ); // WordPress shows the switch for automatic updates only then.
		}
	}

	public function test_the_wordpress_org_directory_cannot_replace_this_build() {
		$list = (object) array(
			'response'  => array(
				self::PLUGIN => (object) array( 'package' => 'https://downloads.wordpress.org/plugin/towerhound.9.zip' ),
				'other.php'  => (object) array( 'package' => 'x' ),
			),
			'no_update' => array( self::PLUGIN => (object) array() ),
		);
		$updates = Updater::offer( $list );
		$this->assertSame( array( 'other.php' ), array_keys( $updates->response ) );
		$this->assertSame( array(), $updates->no_update );
		$this->assertCount( 2, $list->response ); // The list of the caller stays as it is.
		$this->assertInstanceOf( 'WP_Error', $this->download( 'https://downloads.wordpress.org/plugin/towerhound.9.zip' ) );
	}

	public function test_a_release_for_a_newer_wordpress_is_not_offered() {
		$this->publish( self::sign( self::manifest( array( 'requires' => '9.0' ) ) ) );
		$this->assertSame( array(), $this->offer()->response );
		$this->assertSame( 'towerhound_requirements', $this->download()->code );
	}

	public function test_the_server_is_asked_every_few_minutes_and_hears_nothing_about_the_site() {
		$this->publish( self::sign( self::manifest() ) );
		$this->offer();
		$this->offer();
		$this->assertSame( array( Release::FEED ), $GLOBALS['th_site']['asked'] );
		$this->wait();
		$this->offer();
		$this->assertCount( 2, $GLOBALS['th_site']['asked'] );
	}

	public function test_a_bad_answer_does_not_replace_the_known_release() {
		$this->publish( self::sign( self::manifest() ) );
		$this->offer();
		foreach ( array( array(), array( 'manifest_sig' => 'AAAA' ) + self::sign( self::manifest( array( 'version' => '1.11.0' ) ) ) ) as $answer ) {
			$this->wait();
			$this->publish( $answer );
			$this->assertSame( '1.10.0', $this->offer()->response[ self::PLUGIN ]->new_version );
		}
	}

	public function test_a_release_in_the_database_is_checked_again() {
		$this->publish( self::sign( self::manifest() ) );
		$this->offer();
		$forged = array( 'manifest' => base64_encode( json_encode( self::manifest( array( 'sha256' => str_repeat( '0', 64 ) ) ) ) ) ) + self::sign( self::manifest() );
		$GLOBALS['wpdb']->store['update_state']['value'] = json_encode( array( 'asked_at' => time(), 'envelope' => $forged ) );
		$this->assertSame( array(), $this->offer()->response );
		$this->assertSame( 'towerhound_unknown_package', $this->download()->code );
	}

	public function test_the_details_are_escaped() {
		$this->publish( self::sign( self::manifest() ) );
		$this->offer();
		$details = Updater::details( false, 'plugin_information', (object) array( 'slug' => 'towerhound' ) );
		$this->assertSame( '<h4>1.10.0</h4><ul><li>New: &lt;b&gt;things&lt;/b&gt;</li></ul>', $details->sections['changelog'] );
		$this->assertSame( Release::url( '1.10.0' ), $details->download_link );
		$this->assertFalse( Updater::details( false, 'plugin_information', (object) array( 'slug' => 'akismet' ) ) );
		$this->assertFalse( Updater::details( false, 'query_plugins', (object) array( 'slug' => 'towerhound' ) ) );
	}

	/* ---- Which package it gets ---- */

	public function test_the_signed_package_is_handed_over() {
		$this->publish( self::sign( self::manifest() ) );
		$this->offer();
		foreach ( array( array( 'plugin' => self::PLUGIN ), array() ) as $extra ) { // Before WordPress 5.5 there is no $extra.
			$file = $this->download( null, $extra );
			$this->assertSame( self::PACKAGE, file_get_contents( $file ) );
			unlink( $file );
		}
	}

	public function test_another_package_is_refused_and_deleted() {
		$before = glob( sys_get_temp_dir() . '/*' );
		foreach ( array( 'b zip file', self::PACKAGE . ' and more', '' ) as $package ) {
			$this->publish( self::sign( self::manifest() ), $package );
			$this->offer();
			$this->assertSame( 'towerhound_bad_package', $this->download()->code );
			$this->assertSame( strlen( self::PACKAGE ) + 1, $GLOBALS['th_site']['limit'] );
		}
		$GLOBALS['th_site']['downloads'] = array();
		$this->assertSame( 'towerhound_bad_package', $this->download()->code );
		$this->assertSame( $before, glob( sys_get_temp_dir() . '/*' ) );
	}

	public function test_an_update_from_another_address_is_refused() {
		$this->publish( self::sign( self::manifest() ) );
		$this->offer();
		foreach ( array( 'https://example.com/towerhound.zip', Release::url( '1.9.0' ) ) as $address ) {
			$this->assertSame( 'towerhound_unknown_package', $this->download( $address )->code );
		}
	}

	public function test_other_plugins_are_left_alone() {
		$this->assertFalse( $this->download( 'https://example.com/other.zip', array( 'plugin' => 'other/other.php' ) ) );
		$this->assertSame( '/tmp/x', Updater::download( '/tmp/x', 'https://example.com/other.zip', null, array() ) );
	}
}
