<?php

namespace TowerHound\Tests;

use PHPUnit\Framework\TestCase;
use TowerHound\Tweaks\Uploads;

/**
 * The rules for the uploads folder. The test plays the web server: it gets the requests and decides what a file does.
 *
 * @runTestsInSeparateProcesses
 * @preserveGlobalState disabled
 */
final class UploadsTest extends TestCase {

	const OTHERS = "# Rules of the host\r\nOptions -Indexes\n";

	/** @var string */
	private $uploads;

	/** @var string How the server treats the folder: follows, ignores or breaks, see answer(). */
	private $server = 'follows';

	/** @var string[] Endings that a rule of the host refuses. */
	private $refused = array();

	/** @var callable|null Happens during the next request. */
	private $meanwhile = null;

	protected function setUp(): void {
		require_once dirname( __DIR__ ) . '/repair-stubs.php';
		if ( ! function_exists( 'site_url' ) ) {
			eval( 'function site_url( $path ) { return "http://site.test" . $path; } function content_url( $path ) { return "http://site.test/wp-content" . $path; }' );
		}
		$this->clean( rtrim( ABSPATH, '/' ) );
		$this->uploads = WP_CONTENT_DIR . '/uploads';
		mkdir( $this->uploads, 0755, true );
		$GLOBALS['th_options'] = array();
		$GLOBALS['wpdb']       = new \TowerHound_Table_Database();
		$GLOBALS['th_test']    = array( 'hooks' => array() );
		$GLOBALS['th_site']    = array(
			'asked' => array(),
			'page'  => array( $this, 'answer' ),
		);
		$_SERVER['SERVER_SOFTWARE'] = 'Apache/2.4.66 (Unix)';
	}

	protected function tearDown(): void {
		$this->clean( rtrim( ABSPATH, '/' ) );
	}

	/**
	 * Plays the web server.
	 */
	public function answer() {
		$url  = end( $GLOBALS['th_site']['asked'] );
		$file = ABSPATH . substr( $url, strlen( 'http://site.test/' ) );
		$this->assertFileExists( $file );
		$has_rules = false !== strpos( $this->rules(), '<FilesMatch' );
		$ending    = pathinfo( $file, PATHINFO_EXTENSION );
		$is_php    = 'txt' !== $ending;
		if ( $this->meanwhile ) {
			$meanwhile       = $this->meanwhile;
			$this->meanwhile = null;
			$meanwhile();
		}
		if ( 'down' === $this->server ) {
			return null;
		}
		if ( 'fails' === $this->server || ( 'breaks' === $this->server && $has_rules ) ) {
			return array( 500, 'Internal Server Error' );
		}
		if ( 'hides' === $this->server && ! $is_php ) {
			return array( 403, 'Forbidden' );
		}
		if ( 'page' === $this->server && $is_php ) {
			return array( 200, '<html>Please wait</html>' );
		}
		if ( in_array( $ending, $this->refused, true ) ) {
			return array( 403, 'Forbidden' );
		}
		if ( $is_php && ( 'refuses' === $this->server || ( $has_rules && 'ignores' !== $this->server ) ) ) {
			return array( 403, 'Forbidden' );
		}
		if ( $is_php && 'sends' !== $this->server ) {
			ob_start();
			include $file;
			return array( 200, ob_get_clean() );
		}
		return array( 200, file_get_contents( $file ) );
	}

	private function rules() {
		return is_file( $this->uploads . '/.htaccess' ) ? file_get_contents( $this->uploads . '/.htaccess' ) : '';
	}

	private function assert_nothing_is_left() {
		$this->assertSame( array(), glob( $this->uploads . '/' . Uploads::CHECK . '*' ) );
		$this->assertSame( array(), glob( $this->uploads . '/.*.tmp' ) );
	}

	public function test_kinds_of_servers() {
		$this->assertSame( Uploads::HTACCESS, Uploads::kind( 'Apache' ) );
		$this->assertSame( Uploads::HTACCESS, Uploads::kind( 'LiteSpeed' ) );
		$this->assertSame( Uploads::NGINX, Uploads::kind( 'nginx/1.28.0' ) );
		$this->assertSame( Uploads::NGINX, Uploads::kind( 'openresty' ) );
		foreach ( array( '', 'Caddy', 'Microsoft-IIS/10.0', 'PHP 8.4 Development Server', 'nginxy' ) as $software ) {
			$this->assertSame( '', Uploads::kind( $software ) );
		}
	}

	public function test_it_is_not_on_before_anybody_tested_it() {
		$this->assertFalse( Uploads::is_on() );
		$this->assertSame( 0, Uploads::state()['time'] );
		Uploads::maintain();
		$this->assertSame( array(), $GLOBALS['th_site']['asked'] );
		$this->assertSame( '', $this->rules() );
	}

	public function test_on_and_off_again() {
		$this->assertSame( 'uploads_on', Uploads::switch_on() );
		$this->assertSame( Uploads::rules(), $this->rules() );
		$this->assertTrue( Uploads::is_on() );
		$this->assertTrue( Uploads::state()['ours'] );
		$this->assert_nothing_is_left();

		$this->assertSame( 'uploads_off', Uploads::switch_off() );
		$this->assertFileDoesNotExist( $this->uploads . '/.htaccess' );
		$this->assertFalse( Uploads::is_on() );
		$this->assertSame( Uploads::RUNS, Uploads::state()['result'] );
		$this->assert_nothing_is_left();
	}

	public function test_other_rules_in_the_file_stay_byte_for_byte() {
		file_put_contents( $this->uploads . '/.htaccess', self::OTHERS );
		$this->assertSame( 'uploads_on', Uploads::switch_on() );
		$this->assertSame( Uploads::rules() . self::OTHERS, $this->rules() );
		$this->assertSame( 'uploads_on', Uploads::switch_on() );
		$this->assertSame( Uploads::rules() . self::OTHERS, $this->rules() );
		Uploads::remove();
		$this->assertSame( self::OTHERS, $this->rules() );
		$this->assertArrayNotHasKey( Uploads::OPTION, $GLOBALS['th_options'] );
	}

	public function failures() {
		return array(
			'rules ignored'         => array( 'ignores', 'uploads_ignored', Uploads::RUNS ),
			'images break'          => array( 'breaks', 'uploads_refused', Uploads::RUNS ),
			'no answer'             => array( 'down', 'uploads_unchecked', Uploads::UNKNOWN ),
			'a page of a proxy'     => array( 'page', 'uploads_unchecked', Uploads::UNKNOWN ),
		);
	}

	/**
	 * @dataProvider failures
	 */
	public function test_it_is_taken_back_when_it_does_not_work( $server, $code, $result ) {
		$this->server = $server;
		file_put_contents( $this->uploads . '/.htaccess', self::OTHERS );
		$this->assertSame( $code, Uploads::switch_on() );
		$this->assertSame( self::OTHERS, $this->rules() );
		$this->assertFalse( Uploads::is_on() );
		$this->assertSame( $result, Uploads::state()['result'] );
		$this->assert_nothing_is_left();
	}

	public function test_a_server_that_refuses_php_files_itself() {
		foreach ( array( 'refuses', 'sends' ) as $server ) {
			$this->server = $server;
			$this->assertSame( 'uploads_already', Uploads::switch_on() );
			$this->assertSame( '', $this->rules() );
			$this->assertTrue( Uploads::is_on() );
			$this->assertFalse( Uploads::state()['ours'] );
		}
	}

	public function test_a_refusal_means_nothing_when_other_files_do_not_open_either() {
		$this->server = 'refuses';
		$this->assertSame( 'uploads_safe', Uploads::check() );
		$GLOBALS['th_site']['page'] = function () {
			return array( 403, 'Forbidden' );
		};
		$this->assertSame( 'uploads_unchecked', Uploads::check() );
		$this->assertFalse( Uploads::is_on() );
	}

	public function test_nginx_is_tested_but_not_changed() {
		$_SERVER['SERVER_SOFTWARE'] = 'nginx/1.28.0';
		$this->assertSame( 'uploads_manual', Uploads::switch_on() );
		$this->assertSame( '', $this->rules() );
		$this->assertSame( 'uploads_runs', Uploads::check() );
		$this->assertFalse( Uploads::is_on() );
		$this->server = 'refuses';
		$this->assertSame( 'uploads_safe', Uploads::check() );
		$this->assertTrue( Uploads::is_on() );
		$this->assertSame( 'location ~* ^/wp-content/uploads/(?s:.*)\.(?:php[0-9]*|phtml|phar|pht)(?:/|$) { deny all; }', Uploads::nginx_line() );
	}

	public function addresses() {
		return array(
			array( 'shell.php', true ),
			array( '2026/12/shell.PHTML', true ),
			array( 'shell.php/more', true ),
			array( "photo.jpg/\n.php", true ),
			array( "a\nb/shell.phar", true ),
			array( '2026/12/photo.jpg', false ),
			array( 'php-manual.pdf', false ),
		);
	}

	/**
	 * @dataProvider addresses
	 */
	public function test_the_line_for_nginx( $path, $is_refused ) {
		$this->assertSame( 1, preg_match( '/^location ~\* (\S+) \{ deny all; \}$/D', Uploads::nginx_line(), $found ) );
		$this->assertSame( (int) $is_refused, preg_match( '#' . $found[1] . '#i', '/wp-content/uploads/' . $path ) );
	}

	/**
	 * Rules of a host often name only .php, while the server runs the other endings too.
	 */
	public function test_every_ending_has_to_be_refused() {
		foreach ( Uploads::ENDINGS as $ending ) {
			$this->refused = array_diff( Uploads::ENDINGS, array( $ending ) );
			$this->assertSame( 'uploads_runs', Uploads::check(), $ending );
			$this->assertFalse( Uploads::is_on() );
			$this->assertSame( 'uploads_on', Uploads::switch_on(), $ending );
			$this->assertSame( Uploads::rules(), $this->rules() );
			$this->assertSame( 'uploads_off', Uploads::switch_off(), $ending );
			$this->assert_nothing_is_left();
		}
		$this->refused = Uploads::ENDINGS;
		$this->assertSame( 'uploads_already', Uploads::switch_on() );
		$this->assertSame( '', $this->rules() );
	}

	public function test_a_change_during_the_test_makes_it_worthless() {
		Uploads::switch_on();
		$this->meanwhile = function () {
			unlink( $this->uploads . '/.htaccess' );
		};
		$this->server    = 'refuses';
		$this->assertSame( 'uploads_unchecked', Uploads::check() );
		$this->assertFalse( Uploads::is_on() );
		$this->assertSame( Uploads::UNKNOWN, Uploads::state()['result'] );
	}

	public function test_nobody_switches_it_off_during_a_test() {
		Uploads::switch_on();
		$code            = '';
		$this->meanwhile = function () use ( &$code ) {
			$code = Uploads::switch_off();
		};
		$this->assertSame( 'uploads_safe', Uploads::check() );
		$this->assertSame( 'fix_busy', $code );
		$this->assertTrue( Uploads::is_on() );
	}

	public function test_rules_that_break_the_folder_later_are_removed() {
		file_put_contents( $this->uploads . '/.htaccess', self::OTHERS );
		Uploads::switch_on();
		$this->server = 'breaks';
		Uploads::maintain();
		$this->assertSame( self::OTHERS, $this->rules() );
		$this->assertSame( Uploads::RUNS, Uploads::state()['result'] );

		$this->server = 'follows';
		Uploads::switch_on();
		$this->server = 'breaks';
		$this->assertSame( 'uploads_removed', Uploads::check() );
		$this->assertSame( self::OTHERS, $this->rules() );
		$this->assert_nothing_is_left();
	}

	public function test_an_error_that_goes_away_by_itself_does_not_remove_the_rules() {
		file_put_contents( $this->uploads . '/.htaccess', self::OTHERS );
		Uploads::switch_on();
		foreach ( array( 'maintain', 'check' ) as $method ) {
			$failed                     = false;
			$GLOBALS['th_site']['page'] = function () use ( &$failed ) {
				if ( ! $failed ) {
					$failed = true;
					return array( 500, 'Internal Server Error' );
				}
				return $this->answer();
			};
			$this->assertSame( 'check' === $method ? 'uploads_safe' : null, Uploads::$method() );
			$this->assertTrue( $failed );
			$this->assertSame( Uploads::rules() . self::OTHERS, $this->rules() );
			$this->assertTrue( Uploads::is_on() );
			$this->assert_nothing_is_left();
		}
	}

	public function test_a_file_that_somebody_repairs_meanwhile_is_not_overwritten() {
		Uploads::switch_on();
		$GLOBALS['th_site']['page'] = function () {
			if ( '' === $this->rules() ) {
				file_put_contents( $this->uploads . '/.htaccess', self::OTHERS );
			}
			return false === strpos( $this->rules(), '<FilesMatch' ) ? $this->answer() : array( 500, 'Internal Server Error' );
		};
		$this->assertSame( 'uploads_removed', Uploads::check() );
		$this->assertSame( self::OTHERS, $this->rules() );
		$this->assertFalse( Uploads::is_on() );
	}

	public function test_rules_stay_when_they_are_not_the_reason() {
		file_put_contents( $this->uploads . '/.htaccess', self::OTHERS );
		Uploads::switch_on();
		foreach ( array( 'fails', 'down', 'page', 'hides' ) as $server ) {
			$this->server = $server;
			Uploads::maintain();
			$this->assertSame( Uploads::rules() . self::OTHERS, $this->rules(), $server );
			$this->assertSame( Uploads::UNKNOWN, Uploads::state()['result'], $server );
			$this->assertGreaterThan( 0, Uploads::state()['time'] );
			$this->assertSame( 'uploads_unchecked', Uploads::check(), $server );
		}
		$this->server = 'follows';
		Uploads::maintain();
		$this->assertTrue( Uploads::is_on() );
		$this->assert_nothing_is_left();
	}

	public function test_an_old_result_does_not_count_after_a_change() {
		Uploads::switch_on();
		$_SERVER['SERVER_SOFTWARE'] = 'nginx/1.28.0'; // The site moved.
		$this->assertFalse( Uploads::is_on() );
		$_SERVER['SERVER_SOFTWARE'] = 'Apache';
		$this->assertTrue( Uploads::is_on() );
		unset( $_SERVER['SERVER_SOFTWARE'] ); // WP-CLI cannot tell.
		$this->assertTrue( Uploads::is_on() );
		unlink( $this->uploads . '/.htaccess' );
		$this->assertFalse( Uploads::is_on() );
	}

	public function test_the_daily_test_notices_that_the_server_changed() {
		Uploads::switch_on();
		$this->server = 'ignores';
		Uploads::maintain();
		$this->assertFalse( Uploads::is_on() );
		$this->assertSame( Uploads::RUNS, Uploads::state()['result'] );
		$this->assertTrue( Uploads::state()['ours'] );
		$this->server = 'follows';
		Uploads::maintain();
		$this->assertTrue( Uploads::is_on() );
	}

	public function test_a_test_that_was_interrupted_is_cleaned_up() {
		$old = $this->uploads . '/' . Uploads::CHECK . str_repeat( 'a', 16 );
		$new = $this->uploads . '/' . Uploads::CHECK . str_repeat( 'b', 16 );
		$own = $this->uploads . '/' . Uploads::CHECK . 'notes';
		foreach ( array( $old, $new, $own ) as $dir ) {
			mkdir( $dir );
			file_put_contents( $dir . '/check.php', '<?php' );
		}
		touch( $old, time() - 3600 );
		touch( $own, time() - 3600 );
		Uploads::maintain();
		$this->assertDirectoryDoesNotExist( $old );
		$this->assertFileExists( $new . '/check.php' );
		$this->assertFileExists( $own . '/check.php' );
	}

	public function test_it_is_refused_where_wordpress_is_inside_the_folder() {
		mkdir( WP_PLUGIN_DIR, 0755, true );
		symlink( WP_PLUGIN_DIR, $this->uploads . '/x' );
		$this->assertSame( '', Uploads::problem() );
		unlink( $this->uploads . '/x' );
		rmdir( $this->uploads );
		symlink( WP_CONTENT_DIR, $this->uploads );
		$this->assertSame( 'uploads_place', Uploads::switch_on() );
		$this->assertFileDoesNotExist( WP_CONTENT_DIR . '/.htaccess' );
	}

	public function test_it_respects_that_files_must_not_change() {
		define( 'DISALLOW_FILE_MODS', true );
		$this->assertSame( 'file_mods', Uploads::switch_on() );
		$this->assertSame( '', $this->rules() );
	}

	public function names() {
		return array(
			array( 'shell.php', true ),
			array( 'shell.PHP', true ),
			array( 'shell.php7', true ),
			array( 'shell.phtml', true ),
			array( 'shell.phar', true ),
			array( 'image.php.jpg', true ),
			array( '.php', true ),
			array( 'photo.jpg', false ),
			array( 'php-manual.pdf', false ),
			array( 'my.phpstorm.zip', false ),
			array( 'about.phphoto.png', false ),
		);
	}

	/**
	 * @dataProvider names
	 */
	public function test_file_names( $name, $is_refused ) {
		$this->assertSame( 1, preg_match( '/<FilesMatch "(.+)">/', Uploads::rules(), $found ) );
		$this->assertSame( (int) $is_refused, preg_match( '~' . $found[1] . '~', $name ) );
	}

	private function clean( $dir ) {
		foreach ( is_dir( $dir ) ? array_diff( scandir( $dir ), array( '.', '..' ) ) : array() as $name ) {
			$path = $dir . '/' . $name;
			if ( is_dir( $path ) && ! is_link( $path ) ) {
				$this->clean( $path );
				rmdir( $path );
			} else {
				unlink( $path );
			}
		}
	}
}
