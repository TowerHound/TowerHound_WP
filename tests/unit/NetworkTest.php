<?php

namespace TowerHound\Tests;

use PHPUnit\Framework\TestCase;
use TowerHound\Early\Guard;
use TowerHound\Firewall\RateLimit;
use TowerHound\Scanner\FileTypes;
use TowerHound\Support\Cloudflare;
use TowerHound\Support\Ip;
use TowerHound\Support\Lock;
use TowerHound\Support\Network;
use TowerHound\Support\Options;
use TowerHound\Support\Schedule;
use TowerHound\Support\Schema;
use TowerHound\Vulnerabilities\Installed;

/**
 * A network of sites: the plugin keeps one set of everything, whatever site a request is for. What WordPress itself does with
 * it is checked in tests/multisite.
 *
 * @runTestsInSeparateProcesses
 * @preserveGlobalState disabled
 */
final class NetworkTest extends TestCase {

	protected function setUp(): void {
		require_once dirname( __DIR__ ) . '/network-stubs.php';
		$site              = array(
			'options' => array(),
			'events'  => array(),
		);
		$GLOBALS['th_net'] = array(
			'current'       => 5,
			'stack'         => array(),
			'network'       => array(),
			'sites'         => array(
				4 => $site,
				5 => $site,
				6 => $site,
			),
			'cache'         => array(),
			'global_groups' => array(),
		);
		$GLOBALS['wpdb']   = new \TowerHound_Network_Database();
	}

	protected function tearDown(): void {
		$this->assertSame( array( 5, array() ), array( $GLOBALS['th_net']['current'], $GLOBALS['th_net']['stack'] ), 'The site was switched back.' );
	}

	public function test_only_network_administrators_have_the_right() {
		$this->assertSame( 'manage_network_options', Network::capability() );
	}

	public function test_the_main_site_is_the_one_that_the_network_names() {
		$this->assertSame( 4, Network::main_site() );
		$this->assertFalse( Network::is_main_site() );
		$this->assertTrue( Network::on_main_site( array( Network::class, 'is_main_site' ) ) );
	}

	public function test_an_error_does_not_leave_the_request_on_the_main_site() {
		$this->expectException( \RuntimeException::class );
		Network::on_main_site(
			function () {
				throw new \RuntimeException( 'x' );
			}
		);
	}

	public function test_tables_and_locks_are_those_of_the_main_site() {
		$this->assertSame( 'wp_4_th_scans', Schema::table( 'scans' ) );
		$lock = new Lock( 'x', 60 );
		$this->assertTrue( $lock->take() );
		$lock->renew();
		$lock->release();
		$this->assertCount( 3, $GLOBALS['wpdb']->queries );
		foreach ( $GLOBALS['wpdb']->queries as $sql ) {
			$this->assertNotFalse( strpos( $sql, ' wp_4_options ' ), $sql );
		}
	}

	public function test_addresses_are_those_of_the_network_or_the_main_site() {
		$this->assertSame( 'https://site4.example/wp-admin/network/admin.php?page=towerhound', Network::admin_url( 'admin.php?page=towerhound' ) );
		$this->assertSame( 'https://site4.example/wp-admin/admin-post.php', Network::handler_url( 'admin-post.php' ) );
		$this->assertSame( 'https://site4.example/wp-cron.php', Network::site_url( 'wp-cron.php' ) );
	}

	public function test_options_belong_to_the_network() {
		Options::update( 'towerhound_settings', array( 'a' => 1 ), true );
		Options::add( 'towerhound_settings', array( 'a' => 2 ), true );
		Options::set_cached( 'towerhound_x', 'kept', 60 );
		$this->assertSame( array( 'a' => 1 ), Options::get( 'towerhound_settings' ) );
		$this->assertSame( 'kept', Options::get_cached( 'towerhound_x' ) );
		$this->assertSame( 'none', Options::get( 'towerhound_nothing', 'none' ) );
		$this->assertSame( array( 'towerhound_settings', '_site_transient_towerhound_x' ), array_keys( $GLOBALS['th_net']['network'] ) );
		foreach ( $GLOBALS['th_net']['sites'] as $site ) {
			$this->assertSame( array(), $site['options'] );
		}
		Options::delete( 'towerhound_settings' );
		Options::clean_up();
		$this->assertSame( array(), $GLOBALS['th_net']['network'] );
	}

	public function test_a_site_that_became_a_network_keeps_its_options() {
		$GLOBALS['th_net']['sites'][4]['options'] = array(
			'towerhound_settings' => 'from the site',
			'towerhound_rules'    => 'old',
			'blogname'            => 'Main',
		);
		$GLOBALS['th_net']['sites'][6]['options'] = array( 'towerhound_settings' => 'of another site' );
		$GLOBALS['th_net']['network']             = array( 'towerhound_rules' => 'new' );
		Options::adopt();
		$this->assertSame( 'from the site', Options::get( 'towerhound_settings' ) );
		$this->assertSame( 'new', Options::get( 'towerhound_rules' ), 'What the network has already stays.' );
		$this->assertSame( array( 'blogname' => 'Main' ), $GLOBALS['th_net']['sites'][4]['options'] );
	}

	public function test_events_belong_to_the_main_site() {
		Schedule::repeat( 100, 'daily', 'towerhound_daily' );
		Schedule::once( 200, 'towerhound_sync' );
		$this->assertSame( array( 100, 200 ), array( Schedule::next( 'towerhound_daily' ), Schedule::next( 'towerhound_sync' ) ) );
		$this->assertSame( array(), $GLOBALS['th_net']['sites'][5]['events'] );
		Schedule::clear( 'towerhound_daily' );
		$this->assertSame( array( 'towerhound_sync' => 200 ), $GLOBALS['th_net']['sites'][4]['events'] );
	}

	public function test_what_any_site_uses_is_in_use() {
		$GLOBALS['th_net']['sites'][4]['options'] = array( 'active_plugins' => array(), 'stylesheet' => 'plain', 'template' => 'plain' );
		$GLOBALS['th_net']['sites'][5]['options'] = array( 'active_plugins' => array( 'shop/shop.php' ), 'stylesheet' => 'plain', 'template' => 'plain' );
		$GLOBALS['th_net']['sites'][6]['options'] = array( 'active_plugins' => array( 'forum/forum.php' ), 'stylesheet' => 'garden-child', 'template' => 'garden' );
		$active                                   = array_column( array_filter( Installed::all(), function ( $item ) { return $item['active']; } ), 'slug' );
		sort( $active );
		$this->assertSame( array( 'WordPress', 'forum', 'garden', 'garden-child', 'plain', 'shop' ), $active );
		$before = count( $GLOBALS['wpdb']->queries );
		Installed::all();
		$this->assertCount( $before, $GLOBALS['wpdb']->queries, 'The sites are not asked every time.' );
	}

	public function test_hosts_behind_cloudflare_are_known_one_by_one() {
		foreach ( array( 'a.example' => true, 'b.example' => false, 'c.example' => true ) as $host => $on ) {
			Options::update( Cloudflare::OPTION . '_' . md5( $host ), array( 'host' => $host, 'on' => $on, 'at' => 1 ), true );
		}
		$this->assertSame( array( 'a.example', 'c.example' ), Cloudflare::hosts() );
		Cloudflare::forget();
		$this->assertSame( array(), $GLOBALS['th_net']['network'] );
	}

	/**
	 * @dataProvider hosts
	 */
	public function test_without_wordpress_the_host_of_the_request_decides( $host, $visitor ) {
		Ip::use_network( array( 'cloudflare' => array( 'a.example' ), 'proxies' => array() ) );
		$server = array( 'REMOTE_ADDR' => '104.16.0.1', 'HTTP_CF_CONNECTING_IP' => '198.51.100.20', 'HTTP_HOST' => $host );
		$_SERVER = $server;
		$this->assertSame( $visitor, Ip::client( 'remote_addr', $server ) );
	}

	public function hosts() {
		return array(
			array( 'a.example', '198.51.100.20' ),
			array( 'A.Example:443', '198.51.100.20' ),
			array( 'b.example', '104.16.0.1' ),
			array( 'a.example.org', '104.16.0.1' ),
			array( '', '104.16.0.1' ),
		);
	}

	public function test_early_mode_leaves_the_network_admin_to_wordpress() {
		$root = sys_get_temp_dir() . '/th-network-' . getmypid();
		mkdir( $root . '/wp-admin/network', 0755, true );
		mkdir( $root . '/wp-admin/user' );
		$needed = array();
		foreach ( array( 'wp-admin/network/admin.php', 'wp-admin/network/plugins.php', 'wp-admin/user/index.php', 'wp-admin/network/x.php', 'wp-admin/network/admin-ajax.php' ) as $file ) {
			touch( $root . '/' . $file );
			$needed[ $file ] = Guard::is_needed( realpath( $root ), array( 'SCRIPT_FILENAME' => realpath( $root ) . '/' . $file ) );
			unlink( $root . '/' . $file );
		}
		foreach ( array( '/wp-admin/network', '/wp-admin/user', '/wp-admin', '' ) as $dir ) {
			rmdir( $root . $dir );
		}
		$this->assertSame( array( false, false, false, true, true ), array_values( $needed ) );
	}

	public function test_the_object_cache_counts_the_requests_to_all_sites_together() {
		foreach ( array( 4, 5, 6 ) as $site ) {
			switch_to_blog( $site );
			RateLimit::is_exceeded( '198.51.100.20', 30, 600 );
			restore_current_blog();
		}
		$counts = $GLOBALS['th_net']['cache'];
		$this->assertSame( array(), preg_grep( '/^\d+:/', array_keys( $counts ) ), 'No site has a count of its own.' );
		$this->assertSame( 3, array_sum( $counts ) );
	}

	public function test_uploads_of_old_networks_are_uploads() {
		$uploads = 'wp-content/uploads/';
		$this->assertTrue( FileTypes::in_uploads( 'wp-content/uploads/sites/2/2026/12/x.php', $uploads ) );
		$this->assertTrue( FileTypes::in_uploads( 'wp-content/blogs.dir/2/files/2009/12/x.php', $uploads ) );
		$this->assertFalse( FileTypes::in_uploads( 'wp-content/plugins/blogs.dir/x.php', $uploads ) );
	}
}
