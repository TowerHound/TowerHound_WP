<?php

namespace TowerHound\Tests;

use PHPUnit\Framework\TestCase;
use TowerHound\Recovery\KeyFile;
use TowerHound\Recovery\Keys;
use TowerHound\Support\Lock;

/**
 * New security keys: what is changed in wp-config.php, and what happens when something goes wrong.
 *
 * @runTestsInSeparateProcesses
 * @preserveGlobalState disabled
 */
final class RecoveryTest extends TestCase {

	/** @var string */
	private $file;

	protected function setUp(): void {
		require_once dirname( __DIR__ ) . '/repair-stubs.php';
		require_once dirname( __DIR__ ) . '/recovery-stubs.php';
		$this->clean();
		$this->file            = ABSPATH . 'wp-config.php';
		$GLOBALS['th_options'] = array();
		$GLOBALS['th_salt']    = null; // What another plugin does with the keys.
		$GLOBALS['wpdb']       = new \TowerHound_Table_Database();
		$GLOBALS['th_site']    = array(
			'session' => 'token-1',
			'page'    => array( __CLASS__, 'healthy' ),
		);
	}

	protected function tearDown(): void {
		$this->clean();
	}

	private function clean() {
		foreach ( array_merge( glob( ABSPATH . 'wp-*.php' ), glob( ABSPATH . '.towerhound-*' ) ) as $file ) {
			unlink( $file );
		}
	}

	public static function healthy( $page ) {
		return array( 200, 'admin' === $page ? '<div id="th-main"></div></html>' : '</html>' );
	}

	/** Writes wp-config.php and defines the constants in it. */
	private function config( array $keys, $more = '' ) {
		$code = "<?php\n" . $more;
		foreach ( $keys as $name => $value ) {
			$code .= "define( '$name', '$value' );\n";
			define( $name, $value );
		}
		file_put_contents( $this->file, $code );
		chmod( $this->file, 0640 );
		return $code;
	}

	private static function all() {
		return array_combine( Keys::NAMES, array_map( function ( $name ) { return 'old ' . $name; }, Keys::NAMES ) );
	}

	/** Renews the keys. Returns {code, how often new cookies were made}. */
	private function renew() {
		$code   = Keys::get_ready();
		$signed = 0;
		if ( '' === $code ) {
			$code = Keys::renew( function () use ( &$signed ) { ++$signed; } );
		}
		clearstatcache();
		return array( $code, $signed );
	}

	private function assertNothingIsLeft( $code ) {
		$this->assertSame( $code, file_get_contents( $this->file ) );
		$this->assertSame( 0640, fileperms( $this->file ) & 07777 );
		$this->assertSame( array(), glob( ABSPATH . '.towerhound-*' ) );
		$this->assertArrayNotHasKey( Keys::OPTION, $GLOBALS['th_options'] );
		$this->assertSame( array(), $GLOBALS['wpdb']->locks );
	}

	/* ---- Code ---- */

	public function test_only_values_change() {
		$code = "<?php\r\n// define( 'AUTH_KEY', 'comment' );\r\n\$x = \"define( 'AUTH_KEY', 'text' );\";\r\ndefine('AUTH_KEY',   'it\\'s \\\\ old');\r\n\\DEFINE /* a */ ( \"AUTH_SALT\" , # b\r\n \"a\\\$b\\\"c\" , true );\r\ndefine( 'DB_PASSWORD', 'AUTH_KEY' );\r\n?>\nrest";
		$this->assertSame( array( 'AUTH_KEY' => array( "it's \\ old" ), 'AUTH_SALT' => array( 'a$b"c' ) ), KeyFile::values( $code, Keys::NAMES ) );
		$this->assertSame(
			str_replace( array( "'it\\'s \\\\ old'", '"a\\$b\\"c"' ), array( "'n1'", "'n2'" ), $code ),
			KeyFile::replace( $code, array( 'AUTH_KEY' => 'n1', 'AUTH_SALT' => 'n2' ) )
		);
	}

	public function test_every_definition_of_a_key_changes() {
		$code = "<?php if ( \$dev ) { define( 'AUTH_KEY', 'a' ); } else { define( 'AUTH_KEY', 'b' ); }";
		$this->assertSame( array( 'AUTH_KEY' => array( 'a', 'b' ) ), KeyFile::values( $code, array( 'AUTH_KEY' ) ) );
		$this->assertSame( str_replace( array( "'a'", "'b'" ), "'n'", $code ), KeyFile::replace( $code, array( 'AUTH_KEY' => 'n' ) ) );
	}

	/** @dataProvider unusual */
	public function test_what_is_not_a_plain_value_is_not_touched( $code ) {
		$this->assertSame( array(), array_filter( array_map( 'array_filter', KeyFile::values( $code, array( 'AUTH_KEY' ) ) ) ) );
	}

	public static function unusual() {
		return array(
			array( "<?php define( 'AUTH_KEY', getenv( 'AUTH_KEY' ) );" ),
			array( "<?php define( 'AUTH_KEY', 'a' . 'b' );" ),
			array( '<?php define( "AUTH_KEY", "a$b" );' ),
			array( '<?php define( "AUTH_KEY", "a\n" );' ),
			array( "<?php define( 'AUTH_' . 'KEY', 'a' );" ),
			array( "<?php foreach ( array( 'AUTH_KEY' ) as \$k ) { define( \$k, 'a' ); }" ),
			array( "<?php // define( 'AUTH_KEY', 'a' );" ),
			array( "define( 'AUTH_KEY', 'a' );" ),
			array( '' ),
		);
	}

	public function test_code_that_cannot_be_changed_safely() {
		$this->assertNull( KeyFile::replace( "<?php define( 'AUTH_KEY', 'a' );", array( 'AUTH_KEY' => "'; evil" ) ) );
		$this->assertNull( KeyFile::replace( "<?php define( 'AUTH_KEY', 'a' );", array( 'AUTH_KEY' => 'n', 'AUTH_SALT' => 'n' ) ), 'one is missing' );
		$this->assertNull( KeyFile::replace( "<?php define( 'AUTH_KEY', 'a' ); if (", array( 'AUTH_KEY' => 'n' ) ), 'broken already' );
	}

	/* ---- The file ---- */

	public function test_new_keys() {
		$old = $this->config( self::all(), "define( 'DB_PASSWORD', 'secret' );\n" );

		$this->assertSame( array( '', 1 ), $this->renew() );
		$new = file_get_contents( $this->file );
		$this->assertSame( preg_replace( "/'old \\w+'/", 'X', $old ), preg_replace( "/'[0-9a-f]{64}'/", 'X', $new ) );
		$this->assertCount( 8, array_unique( array_merge( ...array_values( KeyFile::values( $new, Keys::NAMES ) ) ) ) );
		$this->assertNothingIsLeft( $new );
		$values = KeyFile::values( $new, Keys::NAMES );
		$this->assertSame( $values['AUTH_KEY'][0] . $values['AUTH_SALT'][0], wp_salt( 'auth' ), 'this request uses them too' );
	}

	public function test_the_copy_is_there_while_the_site_is_checked() {
		$old  = $this->config( self::all() );
		$seen = array();

		$GLOBALS['th_site']['page'] = function ( $page ) use ( $old, &$seen ) {
			if ( file_get_contents( $this->file ) !== $old ) {
				foreach ( glob( ABSPATH . '.towerhound-*' ) as $file ) {
					$seen[ file_get_contents( $file ) ] = fileperms( $file ) & 0777;
				}
			}
			return self::healthy( $page );
		};
		$this->assertSame( array( '', 1 ), $this->renew() );
		$this->assertSame( array( $old => 0600 ), $seen );
	}

	public function test_a_site_that_breaks_gets_its_file_back() {
		$old = $this->config( self::all() );

		$GLOBALS['th_site']['page'] = function ( $page ) use ( $old ) {
			return file_get_contents( $this->file ) === $old ? self::healthy( $page ) : array( 500, '' );
		};
		$this->assertSame( array( 'undone', 2 ), $this->renew() );
		$this->assertNothingIsLeft( $old );
		$this->assertSame( 'old AUTH_KEYold AUTH_SALT', wp_salt( 'auth' ) );
	}

	public function test_an_interrupted_change_is_taken_back() {
		$old = $this->config( self::all() );

		$GLOBALS['th_site']['page'] = function ( $page ) use ( $old ) {
			if ( file_get_contents( $this->file ) !== $old ) {
				throw new \RuntimeException( 'stop' );
			}
			return self::healthy( $page );
		};
		try {
			$this->renew();
			$this->fail( 'Was not interrupted.' );
		} catch ( \RuntimeException $error ) {
			$this->assertNothingIsLeft( $old );
		}
	}

	public function test_a_file_that_somebody_else_changed_is_left_alone() {
		$old = $this->config( self::all() );

		$GLOBALS['th_site']['page'] = function ( $page ) use ( $old ) {
			if ( file_get_contents( $this->file ) === $old ) {
				return self::healthy( $page );
			}
			file_put_contents( $this->file, '<?php // theirs' );
			return array( 500, '' );
		};
		$this->assertSame( array( 'undone', 2 ), $this->renew() );
		$this->assertNothingIsLeft( '<?php // theirs' );
	}

	public function test_nothing_is_changed_if_the_site_cannot_be_checked() {
		$old = $this->config( self::all() );

		$GLOBALS['th_site']['page'] = function () { return null; };
		$this->assertSame( array( 'unchecked', 0 ), $this->renew() );
		$this->assertNothingIsLeft( $old );
	}

	public function test_nothing_is_changed_while_another_file_is_changed() {
		$old  = $this->config( self::all() );
		$lock = new Lock( 'files', 60 );
		$lock->take();
		$this->assertSame( array( 'busy', 0 ), $this->renew() );
		$lock->release();
		$this->assertNothingIsLeft( $old );
	}

	public function test_a_directory_that_is_not_writable() {
		$old = $this->config( self::all() );
		chmod( ABSPATH, 0555 );
		if ( is_writable( ABSPATH ) ) {
			chmod( ABSPATH, 0755 );
			$this->markTestSkipped( 'Runs as root.' );
		}
		$code = $this->renew();
		chmod( ABSPATH, 0755 );
		$this->assertSame( array( 'readonly', 0 ), $code );
		$this->assertNothingIsLeft( $old );
	}

	public function test_a_link() {
		$this->config( self::all() );
		rename( $this->file, ABSPATH . 'wp-real.php' );
		symlink( ABSPATH . 'wp-real.php', $this->file );
		$this->assertSame( 'readonly', Keys::problem() );
	}

	public function test_wordpress_may_not_change_files() {
		$this->config( self::all() );
		define( 'DISALLOW_FILE_MODS', true );
		$this->assertSame( 'mods', Keys::problem() );
	}

	public function test_a_key_from_elsewhere() {
		$keys = self::all();
		define( 'NONCE_SALT', 'from the server' );
		unset( $keys['NONCE_SALT'] );
		$this->config( $keys, "define( 'NONCE_SALT', getenv( 'NONCE_SALT' ) );\n" );
		$this->assertSame( 'elsewhere', Keys::problem() );
	}

	public function test_a_value_in_the_file_that_is_not_the_one_in_use() {
		$keys = self::all();
		define( 'NONCE_SALT', 'from the server' );
		unset( $keys['NONCE_SALT'] );
		$this->config( $keys, "if ( ! defined( 'NONCE_SALT' ) ) { define( 'NONCE_SALT', 'not used' ); }\n" );
		$this->assertSame( 'elsewhere', Keys::problem() );
	}

	public function test_keys_that_another_plugin_provides() {
		$this->config( self::all() );
		$GLOBALS['th_salt'] = function ( $salt ) { return md5( $salt ); };
		$this->assertSame( 'other', Keys::problem() );
	}

	/* ---- The database ---- */

	public function test_keys_in_the_database() {
		wp_salt( 'auth' );
		wp_salt( 'nonce' );
		$before = array( wp_salt( 'auth' ), wp_salt( 'secure_auth' ), wp_salt( 'logged_in' ), wp_salt( 'nonce' ) );
		$this->assertSame( array( '', 1 ), $this->renew() );
		$this->assertFileDoesNotExist( $this->file );
		foreach ( array( 'auth', 'secure_auth', 'logged_in', 'nonce' ) as $i => $scheme ) {
			$this->assertNotSame( $before[ $i ], wp_salt( $scheme ) );
			$this->assertSame( get_option( $scheme . '_key' ) . get_option( $scheme . '_salt' ), wp_salt( $scheme ) );
		}
	}

	public function test_keys_in_both_places_are_all_taken_back() {
		$keys = self::all();
		unset( $keys['NONCE_KEY'], $keys['NONCE_SALT'] );
		$keys['AUTH_KEY'] = 'put your unique phrase here'; // WordPress uses one from the database instead.

		$old    = $this->config( $keys );
		$before = array( wp_salt( 'auth' ), wp_salt( 'nonce' ) );

		$GLOBALS['th_site']['page'] = function ( $page ) use ( $old ) {
			return file_get_contents( $this->file ) === $old ? self::healthy( $page ) : array( 500, '' );
		};
		$this->assertSame( array( 'undone', 2 ), $this->renew() );
		$this->assertNothingIsLeft( $old );
		$this->assertSame( $before, array( wp_salt( 'auth' ), wp_salt( 'nonce' ) ) );

		$GLOBALS['th_site']['page'] = array( __CLASS__, 'healthy' );
		$this->assertSame( array( '', 1 ), $this->renew() );
		$this->assertStringNotContainsString( 'unique phrase', file_get_contents( $this->file ) );
		$this->assertNotSame( $before[1], wp_salt( 'nonce' ) );
	}

	/* ---- What is left behind ---- */

	public function test_files_of_an_interrupted_change_are_deleted_later() {
		$code  = $this->config( self::all() );
		$names = array( '.towerhound-' . str_repeat( 'a', 32 ) . '.tmp', '.towerhound-' . str_repeat( 'b', 32 ) . '.tmp' );
		file_put_contents( ABSPATH . $names[0], 'copy' );
		update_option( Keys::OPTION, array( $names[0], $names[1], 'wp-config.php', '../x', 7 ), false );
		Keys::settle();
		$this->assertNothingIsLeft( $code );
	}

	/** As if PHP had been killed after the new file took its place: nothing of this process runs any more. Returns the name of the copy. */
	private function interrupted( $old, $new ) {
		$names = array( '.towerhound-' . str_repeat( 'a', 32 ) . '.tmp', '.towerhound-' . str_repeat( 'b', 32 ) . '.tmp' );
		file_put_contents( $this->file, $new );
		file_put_contents( ABSPATH . $names[1], $old );
		update_option( Keys::OPTION, $names, false );
		return $names[1];
	}

	public function test_the_old_file_stays_until_the_administrator_decides() {
		$old  = $this->config( self::all() );
		$new  = str_replace( 'old AUTH_KEY', 'new', $old );
		$copy = $this->interrupted( $old, $new );

		$this->assertSame( $copy, Keys::settle() );
		$this->assertSame( $copy, Keys::settle(), 'nor does the daily cleanup delete it later' );
		$this->assertSame( $old, file_get_contents( ABSPATH . $copy ) );
		$this->assertSame( array( 'kept', 0 ), $this->renew(), 'another change would forget its name' );

		Keys::forget();
		$this->assertNothingIsLeft( $new );
		$this->assertSame( '', Keys::settle() );
	}

	public function test_the_old_file_goes_once_it_is_back_in_its_place() {
		$old = $this->config( self::all() );
		$this->interrupted( $old, $old );
		$this->assertSame( '', Keys::settle() );
		$this->assertNothingIsLeft( $old );
	}

	public function test_the_old_file_stays_if_it_cannot_be_put_back() {
		$old = $this->config( self::all() );

		$GLOBALS['th_site']['page'] = function ( $page ) use ( $old ) {
			if ( file_get_contents( $this->file ) === $old ) {
				return self::healthy( $page );
			}
			chmod( ABSPATH, 0555 );
			return array( 500, '' );
		};
		$code = $this->renew();
		chmod( ABSPATH, 0755 );
		if ( 'undone' === $code[0] ) {
			$this->markTestSkipped( 'Runs as root.' );
		}
		$this->assertSame( array( 'undo_failed', 1 ), $code );
		$keys = KeyFile::values( file_get_contents( $this->file ), Keys::NAMES );
		$this->assertSame( $keys['AUTH_KEY'][0] . $keys['AUTH_SALT'][0], wp_salt( 'auth' ), 'the cookies fit to the file that is in place' );
		$copy = Keys::settle();
		$this->assertSame( $old, file_get_contents( ABSPATH . $copy ) );
		$this->assertSame( 0600, fileperms( ABSPATH . $copy ) & 0777 );
		Keys::forget();
		$this->assertSame( array(), glob( ABSPATH . '.towerhound-*' ) );
	}

	public function test_lines_for_somebody_who_does_it_by_hand() {
		$values = KeyFile::values( '<?php ' . Keys::lines(), Keys::NAMES );
		$this->assertSame( Keys::NAMES, array_keys( $values ) );
		$this->assertNotSame( Keys::lines(), Keys::lines() );
	}
}
