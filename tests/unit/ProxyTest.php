<?php

namespace TowerHound\Tests;

use PHPUnit\Framework\TestCase;
use TowerHound\Firewall\Blocks;
use TowerHound\Firewall\Firewall;
use TowerHound\Login\LoginGuard;
use TowerHound\Support\Ip;
use TowerHound\Support\Settings;

/**
 * A proxy header counts only in a request that a known proxy sent.
 */
final class ProxyTest extends TestCase {

	const VISITOR = '198.51.100.20';
	const OTHER   = '198.51.100.21';
	const PROXY   = '203.0.113.5';
	const EDGE    = '104.16.0.1';

	private $globals;

	protected function setUp(): void {
		require_once dirname( __DIR__ ) . '/admin-stubs.php';
		require_once dirname( __DIR__ ) . '/option-stubs.php';
		require_once dirname( __DIR__ ) . '/scan-stubs.php';
		require_once dirname( __DIR__ ) . '/login-stubs.php';
		$this->globals         = array( $_GET, $_POST, $_SERVER );
		$_GET                  = array();
		$_POST                 = array();
		$GLOBALS['wpdb']       = new \TowerHound_Scan_Database();
		$GLOBALS['th_options'] = array();
		$GLOBALS['th_events']  = array();
		$GLOBALS['th_dns']     = array( 'answer' => array( '192.0.2.80' ) );
		$GLOBALS['th_test']    = array(
			'hooks' => array(),
			'can'   => false,
		);
		Settings::flush_cache();
		update_option( 'siteurl', 'https://www.example.org', true );
		Blocks::install();
	}

	protected function tearDown(): void {
		list( $_GET, $_POST, $_SERVER ) = $this->globals;
		Settings::flush_cache();
		unset( $GLOBALS['wpdb'] );
	}

	/** A request with the same address in every header. */
	private static function request( $remote, $named ) {
		return array(
			'REMOTE_ADDR'           => $remote,
			'HTTP_X_FORWARDED_FOR'  => $named,
			'HTTP_X_REAL_IP'        => $named,
			'HTTP_CF_CONNECTING_IP' => $named,
		);
	}

	private function fail_login( array $server ) {
		$_SERVER = $server;
		LoginGuard::login_failed( 'admin' );
	}

	private function is_locked( array $server ) {
		$_SERVER = $server;
		return LoginGuard::authenticate( null ) instanceof \WP_Error;
	}

	private function is_refused( array $server, $query = array() ) {
		$_SERVER = $server;
		$_GET    = $query;
		try {
			Firewall::check_address();
			Firewall::inspect();
			return false;
		} catch ( \TowerHound_Request_Ended $end ) {
			return true;
		}
	}

	public function selections() {
		return array( array( 'remote_addr' ), array( 'x_forwarded_for' ), array( 'x_real_ip' ), array( 'cf_connecting_ip' ) );
	}

	/**
	 * @dataProvider selections
	 */
	public function test_a_direct_visitor_does_not_get_around_the_lockout( $source ) {
		Settings::update( array( 'ip_source' => $source ) );
		for ( $i = 1; $i <= 5; $i++ ) {
			$this->fail_login( self::request( self::VISITOR, "192.0.2.$i" ) );
		}
		$this->assertTrue( $this->is_locked( self::request( self::VISITOR, '192.0.2.6' ) ) );
		$this->assertFalse( $this->is_locked( array( 'REMOTE_ADDR' => '192.0.2.1' ) ) );
	}

	/**
	 * @dataProvider selections
	 */
	public function test_a_direct_visitor_does_not_lock_somebody_out( $source ) {
		Settings::update( array( 'ip_source' => $source ) );
		for ( $i = 1; $i <= 5; $i++ ) {
			$this->fail_login( self::request( self::VISITOR, self::OTHER ) );
		}
		$this->assertFalse( $this->is_locked( array( 'REMOTE_ADDR' => self::OTHER ) ) );
		$this->assertTrue( $this->is_locked( array( 'REMOTE_ADDR' => self::VISITOR ) ) );
	}

	/**
	 * @dataProvider selections
	 */
	public function test_a_direct_visitor_does_not_get_around_a_block_or_onto_the_allowlist( $source ) {
		Settings::update(
			array(
				'ip_source'     => $source,
				'allowlist_ips' => '192.0.2.99',
			)
		);
		Blocks::add( self::VISITOR, 'hour' );
		$this->assertTrue( $this->is_refused( self::request( self::VISITOR, '192.0.2.8' ) ) );
		$this->assertTrue( $this->is_refused( self::request( self::VISITOR, '192.0.2.99' ) ) );
		$this->assertFalse( $this->is_refused( self::request( self::OTHER, self::VISITOR ) ) );
		$this->assertTrue( $this->is_refused( self::request( self::OTHER, '192.0.2.99' ), array( 'q' => '<script>' ) ) );
		for ( $i = 1; $i <= 5; $i++ ) {
			$this->fail_login( self::request( self::OTHER, '192.0.2.99' ) );
		}
		$this->assertTrue( $this->is_locked( self::request( self::OTHER, '192.0.2.99' ) ) );
	}

	/** Proxies in a private network. */
	public function private_proxies() {
		$rows = array();
		foreach ( array( '127.0.0.1', '10.0.0.2', '172.17.0.1', '192.168.1.1', '::1', 'fd00::2', '::ffff:172.17.0.1' ) as $proxy ) {
			foreach ( array( 'x_forwarded_for', 'x_real_ip', 'cf_connecting_ip' ) as $source ) {
				$rows[ "$source, $proxy" ] = array( $source, $proxy );
			}
		}
		return $rows;
	}

	/**
	 * @dataProvider private_proxies
	 */
	public function test_behind_a_private_proxy_a_lockout_hits_only_the_visitor( $source, $proxy ) {
		$this->check_visitors( $source, $proxy );
	}

	private function check_visitors( $source, $proxy ) {
		Settings::update( array( 'ip_source' => $source ) );
		$this->assertSame( self::VISITOR, Ip::client( $source, self::request( $proxy, self::VISITOR ) ) );
		for ( $i = 1; $i <= 5; $i++ ) {
			$this->fail_login( self::request( $proxy, self::VISITOR ) );
		}
		$this->assertTrue( $this->is_locked( self::request( $proxy, self::VISITOR ) ) );
		$this->assertFalse( $this->is_locked( self::request( $proxy, self::OTHER ) ) );
	}

	/**
	 * @runInSeparateProcess
	 * @preserveGlobalState disabled
	 */
	public function test_a_public_proxy_counts_when_the_configuration_names_it() {
		define( 'TOWERHOUND_PROXIES', '203.0.113.0/24' );
		$this->check_visitors( 'x_forwarded_for', self::PROXY );
		$this->assertSame( self::VISITOR, Ip::client( 'x_real_ip', self::request( self::PROXY, self::VISITOR ) ) );
		$this->assertSame( self::VISITOR, Ip::client( 'cf_connecting_ip', self::request( self::PROXY, self::VISITOR ) ) );
		$this->assertSame( self::OTHER, Ip::client( 'x_forwarded_for', self::request( self::OTHER, self::VISITOR ) ), 'not a proxy' );
		$this->assertSame( '', Ip::unknown_proxy( self::request( self::PROXY, self::VISITOR ) ) );

		$chain = array( 'HTTP_X_FORWARDED_FOR' => '192.0.2.66, ' . self::VISITOR . ', 203.0.113.9, 10.0.0.3' ) + self::request( self::PROXY, self::VISITOR );
		$this->assertSame( self::VISITOR, Ip::client( 'x_forwarded_for', $chain ) );
	}

	public function test_a_public_proxy_that_is_not_named_is_pointed_out() {
		$this->assertSame( self::PROXY, Ip::client( 'x_forwarded_for', self::request( self::PROXY, self::VISITOR ) ) );
		$this->assertSame( self::PROXY, Ip::unknown_proxy( self::request( self::PROXY, self::VISITOR ) ) );
		foreach ( array(
			'no header'               => array( 'REMOTE_ADDR' => self::VISITOR ),
			'undone by the server'    => array( 'HTTP_X_FORWARDED_FOR' => '192.0.2.66, ' . self::VISITOR . ', 10.0.0.1' ) + self::request( self::VISITOR, self::VISITOR ),
			'proxy in an office'      => array( 'REMOTE_ADDR' => self::VISITOR, 'HTTP_X_FORWARDED_FOR' => '10.0.0.7' ),
			'private proxy'           => self::request( '10.0.0.2', self::VISITOR ),
			'Cloudflare'              => self::request( self::EDGE, self::VISITOR ),
			'header without address'  => self::request( self::PROXY, 'unknown' ),
			'no address'              => array( 'HTTP_X_FORWARDED_FOR' => self::VISITOR ),
			'values that are no text' => array( 'REMOTE_ADDR' => self::VISITOR, 'HTTP_X_FORWARDED_FOR' => array( self::OTHER ) ),
		) as $case => $server ) {
			$this->assertSame( '', Ip::unknown_proxy( $server ), $case );
		}
	}

	/** Requests with a CF-Connecting-IP header that names VISITOR, and what they count for. */
	public function cloudflare_requests() {
		$visitor = self::VISITOR;
		$edge    = self::EDGE;
		$local   = '127.0.0.1';
		return array(
			'from Cloudflare'                       => array( $edge, array(), $visitor ),
			'from Cloudflare, IPv6'                 => array( '2a06:98c1:3120::1', array(), $visitor ),
			'from the visitor'                      => array( self::OTHER, array(), self::OTHER ),
			'local proxy, X-Forwarded-For'          => array( $local, array( 'HTTP_X_FORWARDED_FOR' => "192.0.2.66, $visitor, $edge" ), $visitor ),
			'local proxy, X-Real-IP only'           => array( $local, array( 'HTTP_X_FORWARDED_FOR' => "192.0.2.66, $visitor", 'HTTP_X_REAL_IP' => $edge ), $visitor ),
			'two local proxies'                     => array( $local, array( 'HTTP_X_FORWARDED_FOR' => "$visitor, $edge, 10.0.0.3", 'HTTP_X_REAL_IP' => '10.0.0.3' ), $visitor ),
			'proxy that undoes Cloudflare'          => array( $local, array( 'HTTP_X_FORWARDED_FOR' => "$visitor, $visitor", 'HTTP_X_REAL_IP' => $visitor ), $visitor ),
			'Cloudflare Tunnel'                     => array( $local, array( 'HTTP_X_FORWARDED_FOR' => "192.0.2.66, $visitor" ), $visitor ),
			'local proxy that names nobody'         => array( $local, array(), $visitor ),
			'past Cloudflare'                       => array( $local, array( 'HTTP_X_FORWARDED_FOR' => self::OTHER, 'HTTP_X_REAL_IP' => self::OTHER ), $local ),
			'past Cloudflare, made up edge'         => array( $local, array( 'HTTP_X_FORWARDED_FOR' => "$edge, " . self::OTHER ), $local ),
			'past Cloudflare, only X-Real-IP set'   => array( $local, array( 'HTTP_X_FORWARDED_FOR' => $edge, 'HTTP_X_REAL_IP' => self::OTHER ), $local ),
			'past Cloudflare, X-Real-IP is made up' => array( $local, array( 'HTTP_X_FORWARDED_FOR' => self::OTHER, 'HTTP_X_REAL_IP' => $edge ), $local ),
		);
	}

	/**
	 * @dataProvider cloudflare_requests
	 */
	public function test_the_selected_cloudflare_header_counts_only_from_cloudflare( $remote, $headers, $address ) {
		$server = array(
			'REMOTE_ADDR'           => $remote,
			'HTTP_CF_CONNECTING_IP' => self::VISITOR,
		) + $headers;
		$this->assertSame( $address, Ip::client( 'cf_connecting_ip', $server ) );
	}
}
