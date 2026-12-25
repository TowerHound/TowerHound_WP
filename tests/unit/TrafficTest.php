<?php

namespace TowerHound\Tests;

use PHPUnit\Framework\TestCase;
use TowerHound\Firewall\Traffic;

/**
 * What live traffic keeps of a request, and for how long.
 */
final class TrafficTest extends TestCase {

	protected function setUp(): void {
		require_once dirname( __DIR__ ) . '/admin-stubs.php';
		require_once dirname( __DIR__ ) . '/option-stubs.php';
		$GLOBALS['wpdb']       = new \TowerHound_Counting_Database();
		$GLOBALS['th_events']  = array();
		$GLOBALS['th_options'] = array();
		Traffic::install();
	}

	protected function tearDown(): void {
		unset( $GLOBALS['wpdb'] );
	}

	public function test_only_harmless_parts_of_a_request_are_kept() {
		$entry = Traffic::entry(
			'203.0.113.9',
			array(
				'REQUEST_METHOD'  => 'POST',
				'REQUEST_URI'     => '/shop/<b>/?key=SECRET1#SECRET2',
				'QUERY_STRING'    => 'key=SECRET1',
				'HTTP_COOKIE'     => 'wordpress_logged_in=SECRET3',
				'HTTP_REFERER'    => 'https://example.org/?t=SECRET4',
				'HTTP_USER_AGENT' => 'Mozilla/5.0 <i>',
			),
			200,
			false
		);
		$this->assertSame(
			array(
				'ip'         => '203.0.113.9',
				'method'     => 'POST',
				'path'       => '/shop/%3Cb%3E/',
				'status'     => 200,
				'blocked'    => 0,
				'user_agent' => 'Mozilla/5.0 [i]',
			),
			$entry
		);
		$this->assertStringNotContainsString( 'SECRET', json_encode( $entry ) );
	}

	public function paths() {
		return array(
			array( '', '/' ),
			array( '/', '/' ),
			array( '*', '/*' ),
			array( '?x=1', '/' ),
			array( 'http://example.org/a?b=1', '/a' ),
			array( 'https://example.org', '/' ),
			array( '//wp-login.php', '//wp-login.php' ),
			array( '/blog/how-to-secure-a-linux-server-2026', '/blog/how-to-secure-a-linux-server-2026' ),
			array( '/kad%C4%B1n-giyim-urunleri-ve-aksesuar', '/kad%C4%B1n-giyim-urunleri-ve-aksesuar' ),
			array( '/%D9%85%D8%B1%D8%AD%D8%A8%D8%A7a', '/%D9%85%D8%B1%D8%AD%D8%A8%D8%A7a' ),
			array( '/wp-content/themes/twentytwentyfive/style.css', '/wp-content/themes/twentytwentyfive/style.css' ),
			array( '/order/12345', '/order/12345' ),
			array( '/order/1234567', '/order/{id}' ),
			array( '/u/0b5d3c8e-9f1a-4c2b-8d7e-6a5b4c3d2e1f/x', '/u/{id}/x' ),
			array( '/reset/a3f9c0d1e2b4a6c8d0e2f4a6', '/reset/{token}' ),
			array( '/dl/Zm9vYmFyYmF6cXV4MTIzNDU2Nzg5MA.pdf', '/dl/{token}.pdf' ),
			array( '/reset/k3j2v9x0q8w7m4n1b6z5t2r8', '/reset/{token}' ),
			array( '/reset/MFZWIZLTOQ2GC3LQNRSXG5A7', '/reset/{token}' ),
			array( '/dl/k3j2v9x0q8w7m4n1b6z5t2r8.zip', '/dl/{token}.zip' ),
			array( '/tag/donaudampfschifffahrt2026', '/tag/donaudampfschifffahrt2026' ),
			array( '/p/iphone15promax128gb', '/p/iphone15promax128gb' ),
			array( '/p/iphone-15-pro-max-128gb-case', '/p/iphone-15-pro-max-128gb-case' ),
			array( '/unsubscribe/jane.doe@example.org', '/unsubscribe/{email}' ),
			array( '/unsubscribe/jane.doe%40example.org/now', '/unsubscribe/{email}/now' ),
		);
	}

	/**
	 * @dataProvider paths
	 */
	public function test_path( $target, $path ) {
		$this->assertSame( $path, Traffic::path( $target ) );
	}

	public function test_a_path_fits_its_column() {
		$this->assertSame( 255, strlen( Traffic::path( '/' . str_repeat( 'a-', 3000 ) ) ) );
	}

	public function test_a_recording_ends_within_two_minutes_without_a_screen() {
		$this->assertFalse( Traffic::is_recording() );
		Traffic::watch();
		$this->assertTrue( Traffic::is_recording() );
		$this->assertLessThanOrEqual( 120, get_option( Traffic::OPTION ) - time() );

		update_option( Traffic::OPTION, time(), true );
		$this->assertFalse( Traffic::is_recording() );
	}

	public function test_an_open_screen_seldom_writes_the_option() {
		Traffic::watch();
		$GLOBALS['wpdb']->queries = array();
		Traffic::watch();
		$this->assertSame( array(), $GLOBALS['wpdb']->queries );

		update_option( Traffic::OPTION, time() + Traffic::RENEW - 1, true );
		Traffic::watch();
		$this->assertGreaterThanOrEqual( time() + Traffic::WINDOW - 1, get_option( Traffic::OPTION ) );
	}

	/**
	 * Runs the scheduled deletion over some days: no request may get older than 48 hours.
	 */
	public function test_requests_are_deleted_within_48_hours() {
		$this->assertSame( 48 * 3600, Traffic::KEEP );
		Traffic::watch();
		$this->assertLessThan( time() + Traffic::KEEP, $GLOBALS['th_events'][ Traffic::HOOK ] );

		foreach ( array( 1, 46 * 3600, 47 * 3600 - 1 ) as $age ) {
			$GLOBALS['wpdb']->var     = time() - $age; // Oldest request that is left.
			$GLOBALS['wpdb']->queries = array();
			Traffic::expire();
			$this->assertStringContainsString( 'created_at <= ' . ( time() - 47 * 3600 ), $GLOBALS['wpdb']->queries[0] );
			$next = $GLOBALS['th_events'][ Traffic::HOOK ];
			$this->assertLessThanOrEqual( 48 * 3600, $next - time() + $age, 'age at the next run' );
			$this->assertGreaterThanOrEqual( 47 * 3600, $next - time() + $age, 'the next run deletes it' );
		}
	}
}
