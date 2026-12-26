<?php
/**
 * Plugin and theme package tests.
 *
 * @package TowerHound
 */

use PHPUnit\Framework\TestCase;
use TowerHound\Scanner\PackageChecksums;
use TowerHound\Scanner\Packages;

/**
 * Finding packages by path, reading their version and comparing files with a release.
 */
final class PackagesTest extends TestCase {

	const ROOTS = array(
		'plugin' => 'wp-content/plugins',
		'theme'  => 'wp-content/themes',
	);

	const UPLOADS = 'wp-content/uploads/';

	/**
	 * Temporary plugin directory.
	 *
	 * @var string
	 */
	private $dir;

	protected function setUp(): void {
		$this->dir = sys_get_temp_dir() . '/th-package-' . uniqid() . '/sample-plugin';
		mkdir( $this->dir, 0777, true );
	}

	protected function tearDown(): void {
		array_map( 'unlink', glob( $this->dir . '/*' ) );
		rmdir( $this->dir );
		rmdir( dirname( $this->dir ) );
	}

	/**
	 * Writes a file into the temporary directory.
	 *
	 * @param string $name    Name.
	 * @param string $content Content.
	 * @return string Absolute path.
	 */
	private function put( $name, $content ) {
		file_put_contents( $this->dir . '/' . $name, $content );
		return $this->dir . '/' . $name;
	}

	/**
	 * PHP file with a plugin header.
	 *
	 * @param string $version Version.
	 * @param string $extra   More header lines.
	 * @return string
	 */
	private function header( $version, $extra = '' ) {
		return "<?php\n/**\n * Plugin Name: Sample\n * Version: {$version}\n{$extra} */\n";
	}

	/**
	 * @dataProvider directories
	 */
	public function test_type_of_directory( $dir, $expected ) {
		$this->assertSame( $expected, Packages::type_of( $dir, self::ROOTS, self::UPLOADS ) );
	}

	public function directories() {
		return array(
			array( 'wp-content/plugins/sample', 'plugin' ),
			array( 'wp-content/themes/sample', 'theme' ),
			array( 'staging_u/wp-content/plugins/sample', 'plugin' ),
			array( 'old/2025/wp-content/themes/sample', 'theme' ),
			array( 'wp-content/plugins', null ),
			array( 'wp-content/plugins/sample/vendor', null ),
			array( 'wp-content/mu-plugins/sample', null ),
			array( 'my-wp-content/plugins/sample', null ),
			array( 'api/vendor/sample', null ),
			array( 'wp-content/uploads/copy/wp-content/plugins/sample', null ),
			array( 'wp-content/plugins/bad name', null ),
			array( "wp-content/plugins/sample\n", null ),
			array( 'sample', null ),
			array( '', null ),
		);
	}

	public function test_renamed_plugin_directory_of_the_site() {
		$roots = array(
			'plugin' => 'app/addons',
			'theme'  => '/srv/themes',
		);
		$this->assertSame( 'plugin', Packages::type_of( 'app/addons/sample', $roots, self::UPLOADS ) );
		$this->assertSame( 'theme', Packages::type_of( '/srv/themes/sample', $roots, self::UPLOADS ) );
	}

	public function test_directories_containing_a_file() {
		$this->assertSame(
			array( 'staging_u/wp-content/plugins/sample' => 'plugin' ),
			Packages::containing( 'staging_u/wp-content/plugins/sample/src/a.php', self::ROOTS, self::UPLOADS )
		);
		$this->assertSame( array(), Packages::containing( 'wp-content/plugins/hello.php', self::ROOTS, self::UPLOADS ) );
		$this->assertSame( array(), Packages::containing( 'api/vendor/a.php', self::ROOTS, self::UPLOADS ) );
	}

	public function test_version_comes_from_the_main_file_first() {
		$this->put( 'another.php', $this->header( '9.9' ) );
		$this->put( 'sample-plugin.php', $this->header( '1.2.3' ) );
		$this->put( 'no-header.php', "<?php\n// Version: 5\n" );
		$this->assertSame( array( '1.2.3', '9.9' ), Packages::versions( 'plugin', $this->dir ) );
	}

	public function test_unusable_versions() {
		$this->put( 'sample-plugin.php', $this->header( '../1.0' ) );
		$this->assertSame( array(), Packages::versions( 'plugin', $this->dir ) );
		$this->assertSame( array(), Packages::versions( 'theme', $this->dir ) );
		$this->assertSame( array(), Packages::versions( 'plugin', $this->dir . '/missing' ) );
	}

	public function test_plugins_updated_from_elsewhere_are_left_out() {
		$this->put( 'sample-plugin.php', $this->header( '1.0', " * Update URI: https://example.com/sample\n" ) );
		$this->assertSame( array(), Packages::versions( 'plugin', $this->dir ) );
		$this->put( 'sample-plugin.php', $this->header( '1.0', " * Update URI: https://wordpress.org/plugins/sample/\n" ) );
		$this->assertSame( array( '1.0' ), Packages::versions( 'plugin', $this->dir ) );
	}

	public function test_only_identical_content_is_original() {
		$content   = "<?php\nreturn chr( 128 ) . chr( 131 );\n";
		$abs       = $this->put( 'a.php', $content );
		$checksums = array( 'src/a.php' => array( str_repeat( '0', 64 ), hash( 'sha256', $content ) ) );

		$this->assertTrue( Packages::is_original( $checksums, 'src/a.php', $abs ) );
		$this->assertFalse( Packages::is_original( $checksums, 'src/b.php', $abs ), 'Same content, but not a file of the release.' );
		$this->assertFalse( Packages::is_original( $checksums, 'src/a.php', $this->dir . '/missing.php' ) );

		$this->put( 'a.php', $content . ' ' );
		$this->assertFalse( Packages::is_original( $checksums, 'src/a.php', $abs ) );
		$this->put( 'a.php', str_replace( "\n", "\r\n", $content ) );
		$this->assertFalse( Packages::is_original( $checksums, 'src/a.php', $abs ) );
	}

	public function test_tag_names_what_was_compared() {
		defined( 'TOWERHOUND_VERSION' ) || define( 'TOWERHOUND_VERSION', 'test' );
		$tag = Packages::tag( 'plugin', 'wp-content/plugins/sample', '1.0' );
		$this->assertSame( 32, strlen( $tag ) );
		$this->assertSame( 0, strpos( $tag, Packages::TAG_PREFIX ) );
		$this->assertNotSame( $tag, Packages::tag( 'plugin', 'wp-content/plugins/sample', '1.1' ) );
		$this->assertNotSame( $tag, Packages::tag( 'plugin', 'staging_u/wp-content/plugins/sample', '1.0' ) );
		$this->assertNotSame( $tag, Packages::CORE_TAG );
		$this->assertSame( 0, strpos( Packages::CORE_TAG, Packages::TAG_PREFIX ) );
	}

	public function test_checksum_list() {
		$a    = str_repeat( 'a', 64 );
		$b    = str_repeat( 'b', 64 );
		$json = json_encode(
			array(
				'files' => array(
					'sample.php'  => array( 'sha256' => $a ),
					'src/two.php' => array( 'sha256' => array( $a, $b ) ),
					'bad.php'     => array( 'sha256' => 'not a hash' ),
					'md5.php'     => array( 'md5' => str_repeat( 'c', 32 ) ),
					'logo.png'    => array( 'sha256' => $a ),
				),
			)
		);
		$this->assertSame(
			array(
				'sample.php'  => array( $a ),
				'src/two.php' => array( $a, $b ),
			),
			PackageChecksums::parse( $json )
		);
		$this->assertSame( array( 'sample.php', 'src/two.php', 'logo.png' ), array_keys( PackageChecksums::parse( $json, true ) ) );
		$this->assertSame( PackageChecksums::FAILED, PackageChecksums::parse( '<html>' ) );
		$this->assertSame( PackageChecksums::FAILED, PackageChecksums::parse( '{"files":[]}' ) );
	}

	/**
	 * Paths and whether they can be in a package.
	 *
	 * @return array[]
	 */
	public function package_paths() {
		return array(
			array( 'sample.php', true ),
			array( '0', true ),
			array( '.htaccess', true ),
			array( 'js/jquery..min.js', true ),
			array( 'lib/v1./load.php', true ),
			array( "templates/It's (new) & \u{e7}ay+100%25@2x~1,2.php", true ),
			array( '', false ),
			array( 'src/', false ),
			array( 'src//two.php', false ),
			array( './two.php', false ),
			array( '../two.php', false ),
			array( 'src/../../../wp-config.php', false ),
			array( 'src/..', false ),
			array( '/etc/passwd', false ),
			array( 'C:/two.php', false ),
			array( 'src\\two.php', false ),
			array( 'phar://src/two.php', false ),
			array( 'src/<script>alert(1)</script>.php', false ),
			array( 'src/"onclick=.php', false ),
			array( "src/two.php\n", false ),
			array( "src/two.php\0.png", false ),
			array( "src/\xFF.php", false ),
			array( str_repeat( 'a', 1021 ) . '.php', false ),
		);
	}

	/**
	 * @dataProvider package_paths
	 */
	public function test_paths_that_a_package_may_have( $path, $is_valid ) {
		$this->assertSame( $is_valid, PackageChecksums::is_path( $path ) );
	}

	public function test_only_valid_paths_of_a_checksum_list_are_stored() {
		require_once dirname( __DIR__ ) . '/repair-stubs.php';
		$sum   = str_repeat( 'a', 64 );
		$files = array();
		foreach ( $this->package_paths() as list( $path, $is_valid ) ) {
			if ( preg_match( '//u', $path ) ) {
				$files[ $path ] = array( 'sha256' => $sum );
			}
		}
		$GLOBALS['th_site'] = array(
			'asked'      => array(),
			'downloads'  => array( PackageChecksums::PLUGIN_ENDPOINT . 'paths/1.0.json' => json_encode( array( 'files' => $files, 'plugin' => '<b>x</b>' ) ) ),
			'transients' => array(),
		);
		PackageChecksums::fetch( Packages::PLUGIN, 'paths', '1.0', 5 );
		$this->assertSame(
			array( array( 'sample.php', '.htaccess', 'js/jquery..min.js', 'lib/v1./load.php', "templates/It's (new) & \u{e7}ay+100%25@2x~1,2.php" ) ),
			array_map( 'array_keys', array_values( $GLOBALS['th_site']['transients'] ) )
		);
	}

	public function test_theme_package() {
		if ( ! class_exists( 'ZipArchive' ) ) {
			$this->markTestSkipped( 'The zip extension is not installed.' );
		}
		$file = $this->dir . '/theme.zip';
		$zip  = new ZipArchive();
		$zip->open( $file, ZipArchive::CREATE );
		$zip->addFromString( 'sample/functions.php', '<?php' );
		$zip->addFromString( 'sample/screenshot.png', 'png' );
		$zip->addFromString( 'other/functions.php', '<?php' );
		$zip->addFromString( 'sample/../../evil.php', '<?php' );
		$zip->addFromString( 'sample/<b>.php', '<?php' );
		$zip->close();

		$this->assertSame( array( 'functions.php' => array( hash( 'sha256', '<?php' ) ) ), PackageChecksums::hash_zip( $file, 'sample' ) );
		$this->assertSame( array( 'functions.php', 'screenshot.png' ), array_keys( PackageChecksums::hash_zip( $file, 'sample', true ) ) );

		$this->put( 'theme.zip', substr( file_get_contents( $file ), 0, 60 ) );
		$this->assertSame( PackageChecksums::FAILED, PackageChecksums::hash_zip( $file, 'sample' ) );
	}
}
