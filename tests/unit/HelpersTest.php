<?php
/**
 * Helper tests.
 *
 * @package TowerHound
 */

use PHPUnit\Framework\TestCase;
use TowerHound\Scanner\FileTypes;
use TowerHound\Support\Ip;

/**
 * File classification and IP helpers.
 */
final class HelpersTest extends TestCase {

	public function test_file_classification() {
		$up = 'wp-content/uploads/';
		$this->assertSame( FileTypes::PHP, FileTypes::classify( 'wp-content/plugins/a/a.php', $up ) );
		$this->assertSame( FileTypes::PHP, FileTypes::classify( 'wp-content/uploads/x.PHTML', $up ) );
		$this->assertSame( FileTypes::PHP, FileTypes::classify( 'wp-content/uploads/shell.php.jpg', $up ) );
		$this->assertSame( FileTypes::JS, FileTypes::classify( 'wp-includes/js/a.js', $up ) );
		$this->assertSame( FileTypes::SERVER, FileTypes::classify( 'wp-content/uploads/.htaccess', $up ) );
		$this->assertSame( FileTypes::UPLOADED, FileTypes::classify( 'wp-content/uploads/2026/12/a.jpg', $up ) );
		$this->assertNull( FileTypes::classify( 'wp-content/themes/t/screenshot.png', $up ) );
	}

	public function test_empty_php_detection() {
		$this->assertTrue( FileTypes::is_empty_php( "<?php\n// Silence is golden.\n" ) );
		$this->assertTrue( FileTypes::is_empty_php( '<?php /* nothing */ ?>' ) );
		$this->assertFalse( FileTypes::is_empty_php( '<?php echo 1;' ) );
		$this->assertFalse( FileTypes::is_empty_php( 'GIF89a<?php echo 1; ?>' ) );
	}

	public function test_ip_ranges() {
		$this->assertTrue( Ip::in_ranges( '203.0.113.7', array( '203.0.113.0/24' ) ) );
		$this->assertFalse( Ip::in_ranges( '203.0.114.7', array( '203.0.113.0/24' ) ) );
		$this->assertTrue( Ip::in_ranges( '198.51.100.5', array( '198.51.100.5' ) ) );
		$this->assertTrue( Ip::in_ranges( '2001:db8::1', array( '2001:db8::/32' ) ) );
		$this->assertFalse( Ip::in_ranges( '2001:db9::1', array( '2001:db8::/32' ) ) );
		$this->assertFalse( Ip::in_ranges( '203.0.113.7', array( '2001:db8::/32' ) ) );
		$this->assertTrue( Ip::is_valid_range( '10.0.0.0/8' ) );
		$this->assertFalse( Ip::is_valid_range( '10.0.0.0/33' ) );
		$this->assertFalse( Ip::is_valid_range( 'example.com' ) );
	}

	public function test_client_ip_source() {
		$server = array(
			'REMOTE_ADDR'           => '198.51.100.1',
			'HTTP_CF_CONNECTING_IP' => '203.0.113.9',
			'HTTP_X_FORWARDED_FOR'  => '203.0.113.10, 198.51.100.1',
		);
		$this->assertSame( '198.51.100.1', Ip::client( 'remote_addr', $server ) );
		$this->assertSame( '203.0.113.9', Ip::client( 'cf_connecting_ip', $server ) );
		$this->assertSame( '203.0.113.10', Ip::client( 'x_forwarded_for', $server ) );
		$server['HTTP_CF_CONNECTING_IP'] = 'not-an-ip';
		$this->assertSame( '198.51.100.1', Ip::client( 'cf_connecting_ip', $server ) );
	}

	public function test_cloudflare_edge_is_resolved_with_the_default_source() {
		$server = array(
			'REMOTE_ADDR'           => '104.23.124.26',
			'HTTP_CF_CONNECTING_IP' => '203.0.113.9',
		);
		$this->assertSame( '203.0.113.9', Ip::client( 'remote_addr', $server ) );

		$server['REMOTE_ADDR'] = '2a06:98c1:3120::1';
		$this->assertSame( '203.0.113.9', Ip::client( 'remote_addr', $server ) );

		// Another selected header is not asked: a visitor can write into it, and Cloudflare passes that on.
		$server['HTTP_X_FORWARDED_FOR'] = '192.0.2.66, 203.0.113.9';
		$server['HTTP_X_REAL_IP']       = '192.0.2.66';
		$this->assertSame( '203.0.113.9', Ip::client( 'x_forwarded_for', $server ) );
		$this->assertSame( '203.0.113.9', Ip::client( 'x_real_ip', $server ) );

		// Not a Cloudflare address: the header could be forged and is ignored.
		$server['REMOTE_ADDR'] = '198.51.100.1';
		$this->assertSame( '198.51.100.1', Ip::client( 'remote_addr', $server ) );

		// Cloudflare address without a usable header: the edge address is all there is.
		$server = array(
			'REMOTE_ADDR'           => '172.68.192.170',
			'HTTP_CF_CONNECTING_IP' => 'not-an-ip',
		);
		$this->assertSame( '172.68.192.170', Ip::client( 'remote_addr', $server ) );
	}
}
