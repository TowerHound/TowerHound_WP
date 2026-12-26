<?php

namespace TowerHound\Tests;

use PHPUnit\Framework\TestCase;
use TowerHound\Support\Ip;

/**
 * Ranges and the check of the address source.
 */
final class IpTest extends TestCase {

	public function test_normalize_range() {
		foreach ( array(
			'192.0.2.7'            => '192.0.2.7',
			'192.0.2.7/32'         => '192.0.2.7',
			'192.0.2.77/24'        => '192.0.2.0/24',
			'192.0.2.77/27'        => '192.0.2.64/27',
			'0.0.0.0/0'            => '0.0.0.0/0',
			'2001:DB8:0:0::1'      => '2001:db8::1',
			'2001:db8:1:2::3/48'   => '2001:db8:1::/48',
			'2001:db8::1/128'      => '2001:db8::1',
			'192.0.2.0/33'         => '',
			'192.0.2.0/'           => '',
			'192.0.2.0/2 4'        => '',
			'192.0.2'              => '',
			'<script>'             => '',
			''                     => '',
		) as $typed => $range ) {
			$this->assertSame( $range, Ip::normalize_range( $typed ), $typed );
		}
	}

	public function test_is_inside() {
		$this->assertTrue( Ip::is_inside( '10.1.0.0/16', array( '10.0.0.0/8' ) ) );
		$this->assertTrue( Ip::is_inside( '10.1.0.1', array( '192.0.2.1', '10.1.0.1' ) ) );
		$this->assertFalse( Ip::is_inside( '10.0.0.0/8', array( '10.0.0.0/16', '10.0.0.1' ) ) );
		$this->assertFalse( Ip::is_inside( '2001:db8::/48', array( '10.0.0.0/8' ) ) );
	}

	public function sources() {
		$visitor    = '198.51.100.20';
		$cloudflare = '104.16.0.1';
		return array(
			'direct'                              => array( 'remote_addr', array( 'REMOTE_ADDR' => $visitor ), '' ),
			'local site'                          => array( 'remote_addr', array( 'REMOTE_ADDR' => '127.0.0.1' ), '' ),
			'Cloudflare, detected'                => array( 'remote_addr', array( 'REMOTE_ADDR' => $cloudflare, 'HTTP_CF_CONNECTING_IP' => $visitor, 'HTTP_X_FORWARDED_FOR' => $visitor ), '' ),
			'proxy that is undone by the server'  => array( 'remote_addr', array( 'REMOTE_ADDR' => $visitor, 'HTTP_X_FORWARDED_FOR' => "$visitor, 10.0.0.1" ), '' ),
			'proxy in an office'                  => array( 'remote_addr', array( 'REMOTE_ADDR' => $visitor, 'HTTP_X_FORWARDED_FOR' => '10.0.0.7' ), '' ),
			'Cloudflare, then a local proxy'      => array( 'remote_addr', array( 'REMOTE_ADDR' => '127.0.0.1', 'HTTP_CF_CONNECTING_IP' => $visitor ), 'shared' ),
			'other proxy'                         => array( 'remote_addr', array( 'REMOTE_ADDR' => '192.0.2.1', 'HTTP_X_FORWARDED_FOR' => $visitor ), 'shared' ),
			'proxy header with the edge address'  => array( 'x_real_ip', array( 'REMOTE_ADDR' => '127.0.0.1', 'HTTP_X_REAL_IP' => $cloudflare, 'HTTP_CF_CONNECTING_IP' => $visitor ), '' ),
			'Cloudflare, other header selected'   => array( 'x_forwarded_for', array( 'REMOTE_ADDR' => $cloudflare, 'HTTP_X_FORWARDED_FOR' => "192.0.2.9, $visitor", 'HTTP_CF_CONNECTING_IP' => $visitor ), '' ),
			'Cloudflare, then a selected proxy'   => array( 'x_forwarded_for', array( 'REMOTE_ADDR' => '127.0.0.1', 'HTTP_X_FORWARDED_FOR' => "$visitor, $cloudflare", 'HTTP_CF_CONNECTING_IP' => $visitor ), '' ),
			'two public proxies'                  => array( 'x_forwarded_for', array( 'REMOTE_ADDR' => '10.0.0.1', 'HTTP_X_FORWARDED_FOR' => "$visitor, 192.0.2.1" ), 'shared' ),
			'header that is not sent'             => array( 'cf_connecting_ip', array( 'REMOTE_ADDR' => $visitor ), 'missing' ),
			'header without an address'           => array( 'x_forwarded_for', array( 'REMOTE_ADDR' => $visitor, 'HTTP_X_FORWARDED_FOR' => 'unknown' ), 'missing' ),
			'Cloudflare header, selected'         => array( 'cf_connecting_ip', array( 'REMOTE_ADDR' => '127.0.0.1', 'HTTP_CF_CONNECTING_IP' => $visitor ), '' ),
			'proxy header, selected'              => array( 'x_forwarded_for', array( 'REMOTE_ADDR' => '10.0.0.1', 'HTTP_X_FORWARDED_FOR' => $visitor ), '' ),
		);
	}

	/**
	 * @dataProvider sources
	 */
	public function test_source_problem( $source, $server, $problem ) {
		$this->site_is_behind_cloudflare( true );
		$this->assertSame( $problem, Ip::source_problem( $source, $server ) );
	}

	/**
	 * @dataProvider sources
	 */
	public function test_source_problem_when_cloudflare_is_not_recognized( $source, $server, $problem ) {
		$this->site_is_behind_cloudflare( false );
		$is_lost = isset( $server['HTTP_CF_CONNECTING_IP'] ) && 'cf_connecting_ip' !== $source;
		$this->assertSame( $is_lost ? 'shared' : $problem, Ip::source_problem( $source, $server ) );
	}

	private function site_is_behind_cloudflare( $is ) {
		require_once dirname( __DIR__ ) . '/option-stubs.php';
		$GLOBALS['wpdb']       = new \TowerHound_Counting_Database();
		$GLOBALS['th_options'] = array();
		update_option( 'siteurl', 'https://example.org', true );
		$GLOBALS['th_dns'] = array( 'answer' => array( $is ? '104.21.5.6' : '192.0.2.80' ) );
	}
}
