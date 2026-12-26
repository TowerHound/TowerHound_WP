<?php
/**
 * Core checksum download tests.
 *
 * @package TowerHound
 */

use PHPUnit\Framework\TestCase;
use TowerHound\Scanner\CoreChecksums;

/**
 * What is kept from a WordPress.org response.
 */
final class CoreChecksumsTest extends TestCase {

	const MD5 = '9377deb7533e996c35b5280a7969d1c4';

	protected function setUp(): void {
		require_once dirname( __DIR__ ) . '/repair-stubs.php';
		$GLOBALS['th_site'] = array(
			'asked'      => array(),
			'downloads'  => array(),
			'transients' => array(),
		);
	}

	/**
	 * Sets the next response.
	 *
	 * @param mixed $body Response body before encoding.
	 */
	private function respond( $body ) {
		$GLOBALS['th_site']['downloads'][ CoreChecksums::ENDPOINT . '?version=7.2&locale=en_US' ] = json_encode( $body );
	}

	public function test_official_paths_are_kept_unchanged() {
		$checksums = array_fill_keys(
			array(
				'index.php',
				'wp-config-sample.php',
				'wp-admin/css/colors/blue/colors-rtl.min.css',
				'wp-includes/ID3/getid3.lib.php',
				'wp-includes/js/dist/block-editor.min.js',
				'wp-content/plugins/akismet/_inc/img/akismet-refresh-logo@2x.png',
				'wp-content/themes/twentytwentyfour/assets/fonts/inter/Inter-VariableFont_slnt,wght.woff2',
			),
			self::MD5
		);
		$this->respond( array( 'checksums' => $checksums ) );
		$this->assertSame( array( $checksums ), CoreChecksums::sets() );
		$this->assertSame( array( $checksums ), array_values( $GLOBALS['th_site']['transients'] ) );
	}

	/**
	 * Paths that must never be stored.
	 *
	 * @return array[]
	 */
	public function invalid_paths() {
		return array(
			'parent directory'       => array( '../wp-config.php' ),
			'parent directory below' => array( 'wp-includes/../../etc/passwd' ),
			'current directory'      => array( 'wp-includes/./load.php' ),
			'absolute'               => array( '/etc/passwd' ),
			'drive letter'           => array( 'C:/Windows/win.ini' ),
			'backslashes'            => array( 'wp-includes\\load.php' ),
			'stream wrapper'         => array( 'phar://wp-content/uploads/a.phar' ),
			'empty segment'          => array( 'wp-includes//load.php' ),
			'directory'              => array( 'wp-includes/' ),
			'other directory'        => array( 'cgi-bin/load.php' ),
			'markup'                 => array( 'wp-includes/<script>alert(1)</script>.php' ),
			'quote'                  => array( 'wp-includes/a"onmouseover=.php' ),
			'null byte'              => array( "wp-includes/load.php\0.txt" ),
			'line break'             => array( "wp-includes/load.php\n" ),
			'leading space'          => array( ' index.php' ),
			'percent encoding'       => array( 'wp-includes/%2e%2e/load.php' ),
			'direction override'     => array( "wp-includes/\u{202E}php.daol" ),
			'number'                 => array( '12345' ),
			'empty'                  => array( '' ),
		);
	}

	/**
	 * An invalid path is dropped, and the valid entry next to it stays.
	 *
	 * @dataProvider invalid_paths
	 * @param string $path Path.
	 */
	public function test_invalid_path_is_not_stored( $path ) {
		$this->respond(
			array(
				'checksums' => array(
					$path       => self::MD5,
					'index.php' => self::MD5,
				),
			)
		);
		$this->assertSame( array( array( 'index.php' => self::MD5 ) ), CoreChecksums::sets() );
		$this->assertSame( array( array( 'index.php' => self::MD5 ) ), array_values( $GLOBALS['th_site']['transients'] ) );
	}

	public function test_invalid_checksums_and_other_fields_are_not_stored() {
		$this->respond(
			array(
				'message'   => '<b>hello</b>',
				'checksums' => array(
					'index.php'     => self::MD5,
					'wp-load.php'   => self::MD5 . "\n<script>",
					'wp-cron.php'   => strtoupper( self::MD5 ),
					'wp-login.php'  => 'abc',
					'wp-mail.php'   => array( self::MD5 ),
					'wp-signup.php' => null,
				),
			)
		);
		CoreChecksums::sets();
		$this->assertSame( array( array( 'index.php' => self::MD5 ) ), array_values( $GLOBALS['th_site']['transients'] ) );
	}

	public function test_response_without_valid_entries_is_not_cached() {
		foreach ( array( null, 'text', array(), array( 'checksums' => false ), array( 'checksums' => 'x' ), array( 'checksums' => array( '../a.php' => self::MD5 ) ) ) as $body ) {
			$this->respond( $body );
			$this->assertSame( array(), CoreChecksums::sets() );
			$this->assertSame( array(), $GLOBALS['th_site']['transients'] );
		}
	}

	public function test_cache_of_earlier_versions_is_not_used() {
		$GLOBALS['th_site']['transients'][ 'towerhound_core_sums_' . md5( '7.2|en_US' ) ] = array( '../old.php' => self::MD5 );
		$this->respond( array( 'checksums' => array( 'index.php' => self::MD5 ) ) );
		$this->assertSame( array( array( 'index.php' => self::MD5 ) ), CoreChecksums::sets() );
	}
}
