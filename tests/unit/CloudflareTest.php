<?php

namespace TowerHound\Tests;

use PHPUnit\Framework\TestCase;
use TowerHound\Firewall\Blocks;
use TowerHound\Firewall\Firewall;
use TowerHound\Firewall\Log;
use TowerHound\Login\LoginGuard;
use TowerHound\Support\Cloudflare;
use TowerHound\Support\Ip;
use TowerHound\Support\Settings;

/**
 * When the address that Cloudflare names is believed, and what depends on it.
 */
final class CloudflareTest extends TestCase {

	const EDGE    = '104.16.0.1';
	const VISITOR = '198.51.100.20';
	const OTHER   = '198.51.100.21';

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
		$GLOBALS['th_test']    = array(
			'hooks' => array(),
			'can'   => false,
		);
		Settings::flush_cache();
		update_option( 'siteurl', 'https://www.example.org/wp', true );
		Cloudflare::install();
		Blocks::install();
	}

	protected function tearDown(): void {
		Cloudflare::refresh(); // Forgets what this request has planned.
		list( $_GET, $_POST, $_SERVER ) = $this->globals;
		Settings::flush_cache();
		unset( $GLOBALS['wpdb'] );
	}

	private function dns( $answer ) {
		$GLOBALS['th_dns'] = array(
			'asked'  => array(),
			'answer' => $answer,
		);
	}

	private function behind_cloudflare() {
		$this->dns( array( '104.21.5.6', '172.67.1.2' ) );
	}

	private function elsewhere() {
		$this->dns( array( '192.0.2.80' ) );
	}

	/** A request straight from Cloudflare. */
	private static function from_edge( $named ) {
		return array(
			'REMOTE_ADDR'           => self::EDGE,
			'HTTP_CF_CONNECTING_IP' => $named,
		);
	}

	/** Ways through Cloudflare and a proxy of the site. */
	public function chains() {
		$edge = self::EDGE;
		return array(
			'X-Real-IP'                     => array( 'x_real_ip', array( 'REMOTE_ADDR' => '127.0.0.1', 'HTTP_X_REAL_IP' => $edge ) ),
			'X-Forwarded-For'               => array( 'x_forwarded_for', array( 'REMOTE_ADDR' => '10.0.0.2', 'HTTP_X_FORWARDED_FOR' => "192.0.2.66, %s, $edge" ) ),
			'X-Forwarded-For, two proxies'  => array( 'x_forwarded_for', array( 'REMOTE_ADDR' => '10.0.0.2', 'HTTP_X_FORWARDED_FOR' => "192.0.2.66, %s, $edge, 10.0.0.3" ) ),
			'X-Forwarded-For, public proxy' => array( 'x_forwarded_for', array( 'REMOTE_ADDR' => '203.0.113.5', 'HTTP_X_FORWARDED_FOR' => "%s, $edge, 203.0.113.5" ) ),
		);
	}

	private static function through( array $chain, $visitor ) {
		return str_replace( '%s', $visitor, $chain ) + array( 'HTTP_CF_CONNECTING_IP' => $visitor );
	}

	/** Logs in with a wrong password and tells whether the address is locked out afterwards. */
	private function fail_logins( array $server, $times ) {
		$_SERVER = $server;
		for ( $i = 0; $i < $times; $i++ ) {
			LoginGuard::login_failed( 'admin' );
		}
	}

	private function is_locked( array $server ) {
		$_SERVER = $server;
		return LoginGuard::authenticate( null ) instanceof \WP_Error;
	}

	private function is_refused( array $server ) {
		$_SERVER = $server;
		try {
			Firewall::check_address();
			return false;
		} catch ( \TowerHound_Request_Ended $end ) {
			return true;
		}
	}

	public function test_a_made_up_header_does_not_get_around_the_lockout() {
		$this->elsewhere();
		for ( $i = 1; $i <= 5; $i++ ) {
			$this->fail_logins( self::from_edge( "192.0.2.$i" ), 1 );
		}
		$this->assertTrue( $this->is_locked( self::from_edge( '192.0.2.6' ) ) );
		$this->assertFalse( $this->is_locked( array( 'REMOTE_ADDR' => '192.0.2.1' ) ), 'nobody else is locked out' );
	}

	public function test_a_made_up_header_does_not_lock_somebody_out() {
		$this->elsewhere();
		$this->fail_logins( self::from_edge( self::VISITOR ), 5 );
		$this->assertFalse( $this->is_locked( array( 'REMOTE_ADDR' => self::VISITOR ) ) );
		$this->assertTrue( $this->is_locked( self::from_edge( self::VISITOR ) ) );
	}

	public function test_a_made_up_header_does_not_get_around_a_block_or_onto_the_allowlist() {
		$this->elsewhere();
		Blocks::add( self::EDGE, 'hour' );
		Settings::update( array( 'allowlist_ips' => self::VISITOR ) );
		$this->assertTrue( $this->is_refused( self::from_edge( self::VISITOR ) ) );

		$_SERVER = self::from_edge( self::VISITOR );
		$_GET    = array( 'q' => '<script>' );
		$this->expectException( \TowerHound_Request_Ended::class );
		Firewall::inspect();
	}

	public function test_a_made_up_header_is_ignored_whatever_is_selected() {
		$this->elsewhere();
		$server = self::from_edge( self::VISITOR ) + array(
			'HTTP_X_REAL_IP'       => self::VISITOR,
			'HTTP_X_FORWARDED_FOR' => self::VISITOR,
		);
		foreach ( array( 'remote_addr', 'x_real_ip', 'x_forwarded_for' ) as $source ) {
			$this->assertSame( self::EDGE, Ip::client( $source, $server ), $source );
		}
	}

	public function test_behind_cloudflare_the_visitor_is_found() {
		$this->behind_cloudflare();
		foreach ( array( self::EDGE, '2a06:98c1:3120::1' ) as $edge ) {
			$server = array( 'REMOTE_ADDR' => $edge ) + self::from_edge( self::VISITOR ) + array(
				'HTTP_X_REAL_IP'       => '192.0.2.66',
				'HTTP_X_FORWARDED_FOR' => '192.0.2.66, ' . self::VISITOR,
			);
			foreach ( array( 'remote_addr', 'cf_connecting_ip', 'x_real_ip', 'x_forwarded_for' ) as $source ) {
				$this->assertSame( self::VISITOR, Ip::client( $source, $server ), $source );
			}
		}
		$this->assertSame( array( 'www.example.org.' ), $GLOBALS['th_dns']['asked'], 'asked once' );

		$this->assertSame( self::EDGE, Ip::client( 'remote_addr', self::from_edge( 'not-an-ip' ) ) );
		$this->assertSame( self::OTHER, Ip::client( 'remote_addr', array( 'REMOTE_ADDR' => self::OTHER ) + self::from_edge( self::VISITOR ) ), 'did not come through Cloudflare' );
	}

	public function test_behind_cloudflare_blocks_and_lockouts_hit_the_visitor() {
		$this->behind_cloudflare();
		Blocks::add( self::VISITOR, 'hour' );
		$this->assertTrue( $this->is_refused( self::from_edge( self::VISITOR ) ) );
		$this->assertFalse( $this->is_refused( self::from_edge( self::OTHER ) ) );
		$this->fail_logins( self::from_edge( self::VISITOR ), 5 );
		$this->assertTrue( $this->is_locked( self::from_edge( self::VISITOR ) ) );
		$this->assertFalse( $this->is_locked( self::from_edge( self::OTHER ) ) );
	}

	/**
	 * @dataProvider chains
	 */
	public function test_behind_cloudflare_and_a_proxy_a_lockout_hits_only_the_visitor( $source, $chain ) {
		$this->behind_cloudflare();
		Settings::update( array( 'ip_source' => $source ) );
		$this->fail_logins( self::through( $chain, self::VISITOR ), 5 );
		$this->assertTrue( $this->is_locked( self::through( $chain, self::VISITOR ) ) );
		$this->assertFalse( $this->is_locked( self::through( $chain, self::OTHER ) ) );
		$this->assertSame( self::VISITOR, Ip::client( $source, self::through( $chain, self::VISITOR ) ) );
	}

	/**
	 * @dataProvider chains
	 */
	public function test_without_cloudflare_the_same_requests_count_for_its_address( $source, $chain ) {
		$this->elsewhere();
		$this->assertSame( self::EDGE, Ip::client( $source, self::through( $chain, self::VISITOR ) ) );
	}

	public function test_the_header_of_a_proxy_is_read_from_the_right() {
		$this->elsewhere();
		$read = function ( $header, $remote = '10.0.0.2' ) {
			return Ip::client(
				'x_forwarded_for',
				array(
					'REMOTE_ADDR'          => $remote,
					'HTTP_X_FORWARDED_FOR' => $header,
				)
			);
		};
		$this->assertSame( self::VISITOR, $read( self::VISITOR ) );
		$this->assertSame( self::VISITOR, $read( '192.0.2.66, ' . self::VISITOR ) );
		$this->assertSame( self::VISITOR, $read( '192.0.2.66,' . self::VISITOR . ', 10.0.0.3 , 203.0.113.5', '203.0.113.5' ) );
		$this->assertSame( '2001:db8::7', $read( '192.0.2.66, 2001:db8::7, fd00::1' ) );
		$this->assertSame( '10.0.0.7', $read( '10.0.0.7' ), 'a visitor in the same network' );
		$this->assertSame( '10.0.0.2', $read( self::VISITOR . ', unknown' ), 'nothing is known about what is left of it' );
	}

	public function test_a_proxy_can_add_the_port_to_an_address() {
		$this->elsewhere();
		$read = function ( $header, $source = 'x_forwarded_for' ) {
			return Ip::client(
				$source,
				array(
					'REMOTE_ADDR'          => '10.0.0.2',
					'HTTP_X_FORWARDED_FOR' => $header,
					'HTTP_X_REAL_IP'       => $header,
				)
			);
		};
		$this->assertSame( self::VISITOR, $read( self::VISITOR . ':4711' ) );
		$this->assertSame( self::VISITOR, $read( self::VISITOR . ':4711', 'x_real_ip' ) );
		$this->assertSame( self::VISITOR, $read( '192.0.2.66:1, ' . self::VISITOR . ':4711, 10.0.0.3:80' ), 'read from the right' );
		$this->assertSame( '2001:db8::7', $read( '192.0.2.66, [2001:db8::7]:4711, [fd00::1]:80' ) );
		$this->assertSame( '2001:db8::7', $read( '[2001:db8::7]' ) );
		$this->assertSame( '2001:db8::7:4711', $read( '2001:db8::7:4711' ), 'an address without a port' );
		foreach ( array( self::VISITOR . ':', self::VISITOR . ':port', self::VISITOR . ':4711:1', ':4711', '[' . self::VISITOR . ']:4711', '[2001:db8::7', '[2001:db8::7]4711', '[x:y]:1', 'example.org:80' ) as $wrong ) {
			$this->assertSame( '10.0.0.2', $read( $wrong ), $wrong );
		}
	}

	/**
	 * @runInSeparateProcess
	 * @preserveGlobalState disabled
	 */
	public function test_public_proxies_are_named_in_the_configuration() {
		define( 'TOWERHOUND_PROXIES', '203.0.113.0/24, 192.0.2.10 nonsense/x' );
		$this->elsewhere();
		$server = array(
			'REMOTE_ADDR'          => '10.0.0.2',
			'HTTP_X_FORWARDED_FOR' => '192.0.2.66, ' . self::VISITOR . ', 192.0.2.10, 203.0.113.7',
		);
		$this->assertSame( self::VISITOR, Ip::client( 'x_forwarded_for', $server ) );
	}

	public function test_all_addresses_of_the_site_have_to_belong_to_cloudflare() {
		$this->dns( array( '104.21.5.6', '192.0.2.80' ) );
		$this->assertFalse( Cloudflare::is_in_front() );
	}

	public function test_without_an_answer_what_was_known_holds_and_the_dns_is_asked_again_soon() {
		$this->behind_cloudflare();
		$this->assertTrue( Cloudflare::is_in_front() );
		$this->age( Cloudflare::EVERY - 5 );
		$this->assertTrue( Cloudflare::is_in_front() );
		$this->assertSame( array(), $GLOBALS['th_test']['hooks'] );

		$this->age( Cloudflare::EVERY );
		$this->dns( false );
		$this->assertTrue( Cloudflare::is_in_front() );
		$this->assertSame( array( 'shutdown' ), $GLOBALS['th_test']['hooks'] );
		$this->assertSame( array(), $GLOBALS['th_dns']['asked'], 'the visitor does not wait' );
		Cloudflare::refresh();
		$this->assertCount( 1, $GLOBALS['th_dns']['asked'] );
		$this->assertTrue( Cloudflare::is_in_front(), 'no answer' );
		$this->assertEqualsWithDelta( Cloudflare::AGAIN, Cloudflare::EVERY - ( time() - get_option( Cloudflare::OPTION )['at'] ), 2 );

		$this->elsewhere();
		Cloudflare::refresh();
		$this->assertFalse( Cloudflare::is_in_front(), 'the site has moved' );
	}

	private function age( $seconds ) {
		update_option( Cloudflare::OPTION, array( 'at' => time() - $seconds ) + get_option( Cloudflare::OPTION ), true );
	}

	public function test_without_any_answer_the_header_is_not_believed() {
		$this->dns( false );
		$this->assertSame( self::EDGE, Ip::client( 'remote_addr', self::from_edge( self::VISITOR ) ) );
		$this->assertSame( self::EDGE, Ip::client( 'remote_addr', self::from_edge( self::VISITOR ) ) );
		$this->assertCount( 1, $GLOBALS['th_dns']['asked'], 'the next visitor does not wait again' );
	}

	public function test_a_copy_of_the_site_is_looked_up_itself() {
		$this->behind_cloudflare();
		$this->assertTrue( Cloudflare::is_in_front() );
		update_option( 'siteurl', 'https://staging.example.org', true );
		$this->elsewhere();
		$this->assertFalse( Cloudflare::is_in_front() );
	}

	public function test_an_address_of_the_site_that_the_visitor_chose_is_not_looked_up() {
		$this->behind_cloudflare();
		$GLOBALS['th_siteurl'] = 'https://somebody-else.example'; // WP_SITEURL made from the Host header.
		try {
			$this->assertFalse( Cloudflare::is_in_front() );
			$this->assertSame( array(), $GLOBALS['th_dns']['asked'] );
			$this->assertSame( array(), get_option( Cloudflare::OPTION ) );
		} finally {
			unset( $GLOBALS['th_siteurl'] );
		}
	}

	public function test_other_visitors_cost_no_query_and_no_lookup() {
		$this->behind_cloudflare();
		$GLOBALS['wpdb']->queries = array();
		$this->assertSame( self::VISITOR, Ip::client( 'remote_addr', array( 'REMOTE_ADDR' => self::VISITOR ) ) );
		$this->assertSame( array(), $GLOBALS['th_dns']['asked'] );
		Cloudflare::is_in_front();
		$GLOBALS['wpdb']->queries = array();
		$this->assertSame( self::VISITOR, Ip::client( 'remote_addr', self::from_edge( self::VISITOR ) ) );
		$this->assertSame( array(), $GLOBALS['wpdb']->queries );
	}

	public function test_a_request_that_is_too_large_is_logged_and_let_through() {
		$this->elsewhere();
		$_SERVER = array( 'REMOTE_ADDR' => self::VISITOR );
		$_POST   = array( 'a' => str_repeat( 'two words ', 250000 ) );
		Firewall::inspect();
		Firewall::inspect();
		$rows = \TowerHound\Firewall\Log::requests( 10 );
		$this->assertSame( array( array( 'limit', 'body:a' ) ), array_map( function ( $row ) { return array( $row['category'], $row['location'] ); }, $rows ), 'one entry per minute' );
		$this->assertSame( array(), \TowerHound\Firewall\Log::by_category( 0 ), 'not counted as blocked' );
	}

	/** Sends a request that is too large to check and returns the addresses in the log, the latest first. */
	private function send_too_large( $uri, array $fields = array(), $visitor = self::VISITOR ) {
		$_SERVER = array( 'REMOTE_ADDR' => $visitor, 'REQUEST_URI' => $uri );
		$_POST   = $fields + array( 'z' => str_repeat( 'two words ', 210000 ) );
		Firewall::inspect();
		return array_column( Log::requests( 100 ), 'uri' );
	}

	public function test_a_harmless_large_request_does_not_keep_the_next_one_out_of_the_log() {
		$this->elsewhere();
		$this->send_too_large( '/contact/?x=1' );
		$this->assertCount( 1, $this->send_too_large( '/contact/?x=2' ), 'the same path and names' );
		$this->assertCount( 2, $this->send_too_large( '/wp-json/shop/v1/order?x=1' ) );
		// These all have the same path.
		$this->assertCount( 3, $this->send_too_large( '/wp-admin/admin-ajax.php', array( 'action' => 'one' ) ) );
		$this->assertCount( 4, $this->send_too_large( '/wp-admin/admin-ajax.php', array( 'action' => 'two' ) ) );
		$this->assertCount( 4, $this->send_too_large( '/wp-admin/admin-ajax.php', array( 'action' => 'one' ) ) );
	}

	public function test_a_long_request_does_not_keep_the_next_one_out_of_the_log() {
		$this->elsewhere();
		$this->send_too_large( '/' );
		$this->assertCount( 2, $this->send_too_large( '/?plugin-api=x' ), 'a parameter of any name can choose the code' );
		$this->assertCount( 2, $this->send_too_large( '/?plugin-api=y' ) );
		$this->assertCount( 3, $this->send_too_large( '/?plugin-api[a]=1&b' ) );
		$this->assertCount( 3, $this->send_too_large( '/?b=2&plugin-api[b]=1&b=3' ) );
		$long = '/?a=' . str_repeat( 'x', 2000 );
		$this->assertCount( 4, $this->send_too_large( $long ) );
		$this->assertCount( 5, $this->send_too_large( $long . '&plugin-api=x' ), 'behind what is kept of the address' );
		$this->assertCount( 5, $this->send_too_large( $long ) );
	}

	public function test_a_long_action_in_the_query_does_not_hide_the_one_in_the_form() {
		$this->elsewhere();
		$_GET = array( 'action' => str_repeat( 'x', 300 ) );
		$uri  = '/wp-admin/admin-ajax.php?action=' . $_GET['action'];
		$this->send_too_large( $uri, array( 'action' => 'one' ) );
		$this->assertCount( 2, $this->send_too_large( $uri, array( 'action' => 'two' ) ) );
		$this->assertCount( 2, $this->send_too_large( $uri, array( 'action' => 'one' ) ) );
		$this->assertStringEndsWith( '&body%5Baction%5D=two', Log::requests( 1 )[0]['target'] );
	}

	public function test_one_address_cannot_fill_the_log_with_large_requests() {
		$this->elsewhere();
		for ( $i = 0; $i < Log::MAX_TARGETS + 5; $i++ ) {
			$uris = $this->send_too_large( "/page-$i/" );
		}
		$this->assertCount( Log::MAX_TARGETS, $uris );
		$this->assertCount( Log::MAX_TARGETS + 1, $this->send_too_large( '/', array(), self::OTHER ), 'another address' );
	}
}
