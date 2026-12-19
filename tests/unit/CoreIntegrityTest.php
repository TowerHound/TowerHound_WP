<?php
/**
 * Core integrity tests.
 *
 * @package TowerHound
 */

use PHPUnit\Framework\TestCase;
use TowerHound\Scanner\CoreIntegrity;

/**
 * Verification outcomes against checksum sets.
 */
final class CoreIntegrityTest extends TestCase {

	/**
	 * Temporary directory.
	 *
	 * @var string
	 */
	private $dir;

	/**
	 * Official content of the sample file.
	 *
	 * @var string
	 */
	private $official = "<?php\n/**\n * Sample core file.\n */\nfunction sample() {\n\treturn 1;\n}\n";

	protected function setUp(): void {
		$this->dir = sys_get_temp_dir() . '/th-core-' . uniqid();
		mkdir( $this->dir . '/wp-includes', 0777, true );
	}

	protected function tearDown(): void {
		foreach ( glob( $this->dir . '/wp-includes/*' ) as $file ) {
			chmod( $file, 0644 );
			unlink( $file );
		}
		rmdir( $this->dir . '/wp-includes' );
		rmdir( $this->dir );
	}

	/**
	 * Writes a file below the temporary directory and returns its absolute path.
	 *
	 * @param string $rel     Relative path.
	 * @param string $content Content.
	 * @return string
	 */
	private function put( $rel, $content ) {
		file_put_contents( $this->dir . '/' . $rel, $content );
		return $this->dir . '/' . $rel;
	}

	/**
	 * Checker that knows the sample file.
	 *
	 * @return CoreIntegrity
	 */
	private function integrity() {
		return new CoreIntegrity( array( array( 'wp-includes/sample.php' => md5( $this->official ) ) ) );
	}

	public function test_official_file_is_ok() {
		$abs = $this->put( 'wp-includes/sample.php', $this->official );
		$this->assertSame( CoreIntegrity::OK, $this->integrity()->verify( 'wp-includes/sample.php', $abs ) );
	}

	public function test_injected_code_is_modified() {
		$abs = $this->put( 'wp-includes/sample.php', $this->official . "\nerror_reporting(0);\n" );
		$this->assertSame( CoreIntegrity::MODIFIED, $this->integrity()->verify( 'wp-includes/sample.php', $abs ) );
	}

	public function test_windows_line_endings_and_bom_are_ok() {
		$abs = $this->put( 'wp-includes/sample.php', "\xEF\xBB\xBF" . str_replace( "\n", "\r\n", $this->official ) );
		$this->assertSame( CoreIntegrity::OK, $this->integrity()->verify( 'wp-includes/sample.php', $abs ) );
	}

	public function test_line_ending_change_does_not_hide_injected_code() {
		$abs = $this->put( 'wp-includes/sample.php', str_replace( "\n", "\r\n", $this->official ) . "@include '/tmp/x.ico';\r\n" );
		$this->assertSame( CoreIntegrity::MODIFIED, $this->integrity()->verify( 'wp-includes/sample.php', $abs ) );
	}

	public function test_missing_or_unreadable_listed_file_is_unreadable_not_modified() {
		$this->assertSame( CoreIntegrity::UNREADABLE, $this->integrity()->verify( 'wp-includes/sample.php', $this->dir . '/wp-includes/sample.php' ) );

		if ( function_exists( 'posix_geteuid' ) && 0 === posix_geteuid() ) {
			return; // Root reads files regardless of their mode.
		}
		$abs = $this->put( 'wp-includes/sample.php', $this->official );
		chmod( $abs, 0000 );
		$this->assertSame( CoreIntegrity::UNREADABLE, $this->integrity()->verify( 'wp-includes/sample.php', $abs ) );
	}

	public function test_file_matching_any_set_is_ok() {
		$localized = "<?php\n\$wp_local_package = 'tr_TR';\n";
		$abs       = $this->put( 'wp-includes/version.php', $localized );
		$integrity = new CoreIntegrity(
			array(
				array( 'wp-includes/version.php' => md5( "<?php\n" ) ),
				array( 'wp-includes/version.php' => md5( $localized ) ),
			)
		);
		$this->assertSame( CoreIntegrity::OK, $integrity->verify( 'wp-includes/version.php', $abs ) );
	}

	public function test_unlisted_file_is_unknown() {
		$abs = $this->put( 'wp-includes/wp-cache.php', "<?php\n\$x = 1;\n" );
		$this->assertSame( CoreIntegrity::UNKNOWN, $this->integrity()->verify( 'wp-includes/wp-cache.php', $abs ) );
	}

	public function test_stray_copy_of_an_official_file_is_copy() {
		// A file name cut short by an archiver, with the content of the official file.
		$abs = $this->put( 'wp-includes/sampl', $this->official );
		$this->assertSame( CoreIntegrity::COPY, $this->integrity()->verify( 'wp-includes/sampl', $abs ) );
	}

	public function test_required_paths_are_listed_by_every_set() {
		$integrity = new CoreIntegrity(
			array(
				array(
					'a.php' => md5( 'a' ),
					'b.php' => md5( 'b' ),
				),
				array( 'a.php' => md5( 'a' ) ),
			)
		);
		$this->assertSame( array( 'a.php' ), $integrity->required_paths() );
		$this->assertTrue( $integrity->is_listed( 'b.php' ) );
	}
}
