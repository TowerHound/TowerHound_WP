<?php

namespace TowerHound\Tests;

use PHPUnit\Framework\TestCase;
use TowerHound\Tweaks\Recommendations;

/**
 * Settings that are worth correcting: when something is reported, and what is said about it.
 *
 * @runTestsInSeparateProcesses
 * @preserveGlobalState disabled
 */
final class RecommendationsTest extends TestCase {

	protected function setUp(): void {
		require_once dirname( __DIR__ ) . '/option-stubs.php';
		require_once dirname( __DIR__ ) . '/recommendations-stubs.php';
		$this->clean();
		foreach ( array( 'wp-content', 'wp-admin/includes' ) as $folder ) {
			if ( ! is_dir( ABSPATH . $folder ) ) {
				mkdir( ABSPATH . $folder, 0755, true );
			}
		}
		foreach ( array( 'wp-admin/includes/class-wp-upgrader.php', 'wp-admin/includes/file.php', 'wp-config.php' ) as $file ) {
			file_put_contents( ABSPATH . $file, "<?php\n" ); // PHP 7.3 does not read the tag without the end of the line.
		}
		chmod( ABSPATH . 'wp-config.php', 0644 );
		ini_set( 'display_errors', '0' );
		$GLOBALS['wpdb'] = new class() extends \TowerHound_Counting_Database {
			public function get_blog_prefix( $site = null ) {
				return 'wp_';
			}
		};
		$GLOBALS['th_options'] = array();
		foreach ( array( 'home' => 'https://site.test', 'siteurl' => 'https://site.test', 'default_role' => 'subscriber', 'users_can_register' => '0' ) as $name => $value ) {
			$this->option( $name, $value );
		}
	}

	protected function tearDown(): void {
		$this->clean();
	}

	private function clean() {
		foreach ( array( 'wp-config.php', 'wp-content/debug.log', 'wp-admin/includes/class-wp-upgrader.php', 'wp-admin/includes/file.php' ) as $file ) {
			if ( is_file( ABSPATH . $file ) ) {
				unlink( ABSPATH . $file );
			}
		}
	}

	private function option( $name, $value ) {
		$GLOBALS['th_options'][ $name ] = array( 'value' => $value, 'autoload' => true );
	}

	/** Checks that an entry has something to say, and returns all of its texts. */
	private function open( $name, $level ) {
		$item = Recommendations::all()[ $name ];
		$this->assertSame( $level, $item['level'], $name );
		foreach ( array( 'title', 'now', 'risk', 'fix' ) as $part ) {
			$this->assertNotSame( '', $item[ $part ], $part );
		}
		return implode( "\n", array( $item['now'], $item['risk'], $item['fix'] ) );
	}

	private function fine( $name ) {
		$item = Recommendations::all()[ $name ];
		$this->assertSame( array( '', '', '', array() ), array( $item['level'], $item['risk'], $item['fix'], $item['link'] ), $name );
		$this->assertNotSame( '', $item['now'] );
		return $item['now'];
	}

	public function test_a_site_with_good_settings_has_only_the_editor_to_lock() {
		$all = Recommendations::all();
		unset( $all['php'] ); // Depends on where the tests run.
		$this->assertCount( 8, $all );
		$this->assertSame( array( 'file_editor' ), array_keys( array_filter( $all, array( Recommendations::class, 'is_open' ) ) ) );
		$this->assertStringContainsString( 'tab=tweaks#th-tweak_file_editor', $all['file_editor']['link'][1] );
		define( 'DISALLOW_FILE_EDIT', true );
		$this->fine( 'file_editor' );
	}

	public function test_nothing_is_changed() {
		$files = array();
		foreach ( array( 0, 1 ) as $i ) {
			$files[ $i ] = array( $GLOBALS['th_options'], fileperms( ABSPATH . 'wp-config.php' ), md5_file( ABSPATH . 'wp-config.php' ), ini_get( 'display_errors' ) );
			Recommendations::all( true );
			clearstatcache();
		}
		$this->assertSame( $files[0], $files[1] );
		foreach ( $GLOBALS['wpdb']->queries as $query ) {
			$this->assertStringStartsWith( 'SELECT', $query );
		}
	}

	public function test_the_most_important_comes_first() {
		$this->option( 'users_can_register', '1' );
		$this->option( 'default_role', 'administrator' );
		$this->option( 'home', 'http://site.test' );
		$levels = array_column( Recommendations::all(), 'level' );
		$sorted = $levels;
		usort(
			$sorted,
			function ( $a, $b ) {
				return array_search( $a, Recommendations::LEVELS, true ) - array_search( $b, Recommendations::LEVELS, true );
			}
		);
		$this->assertSame( $sorted, $levels );
		$this->assertSame( 'high', $levels[0] );
		$open = Recommendations::open();
		$this->assertSame( array( 'Registration', 'Encrypted connection (HTTPS)' ), array_slice( array_keys( $open ), 0, 2 ) );
		$this->assertNotContains( '', array_column( $open, 'level' ) );
	}

	public function versions() {
		return array(
			array( '7.3.33', '2027-01-02', true, '8.4' ),
			array( '8.2.30', '2026-12-31', false, '' ), // The last day counts.
			array( '8.2.30', '2027-01-01', true, '8.4' ),
			array( '8.3.1-ubuntu', '2027-01-02', false, '' ),
			array( '8.5.0', '2030-06-01', true, '8.6' ),
			array( '8.9.0', '2040-01-01', false, '' ), // Not known here.
			array( '9.0.0', '2027-01-02', false, '' ),
			array( '8.6.0', '2035-01-01', true, '8.6' ), // The list itself is old.
		);
	}

	/**
	 * @dataProvider versions
	 */
	public function test_old_versions_of_php( $version, $day, $is_old, $better ) {
		$item = Recommendations::php( $version, strtotime( $day . ' 15:00 UTC' ) );
		$this->assertSame( $is_old ? 'medium' : '', $item['level'] );
		$this->assertStringContainsString( $version, $item['now'] );
		if ( $is_old ) {
			$this->assertStringContainsString( 'PHP ' . $better . ' or newer', $item['fix'] );
		}
	}

	public function test_addresses_without_encryption() {
		$this->fine( 'https' );
		$this->option( 'siteurl', 'http://site.test/wp' );
		$this->assertStringContainsString( 'http://site.test/wp', $this->open( 'https', 'medium' ) );
		$this->option( 'home', 'http://site.test' );
		$text = $this->open( 'https', 'medium' );
		$this->assertStringContainsString( 'has a certificate already', $text );
		$this->assertStringContainsString( 'Settings, General', $text );
		$GLOBALS['th_wp']['ssl'] = false;
		$this->assertStringContainsString( 'Switch on a certificate', $this->open( 'https', 'medium' ) );
		define( 'WP_HOME', 'http://site.test' );
		$this->assertStringContainsString( 'in wp-config.php', $this->open( 'https', 'medium' ) );
		$this->option( 'home', 'HTTPS://site.test' );
		$this->option( 'siteurl', 'https://site.test' );
		$this->fine( 'https' );
	}

	public function test_https_that_ends_in_front_of_the_server() {
		$this->option( 'home', 'http://site.test' );
		$GLOBALS['th_wp']['ssl'] = false;
		foreach ( array( 'HTTP_X_FORWARDED_PROTO' => array( 'https', 'HTTPS, http' ), 'HTTP_CF_VISITOR' => array( '{"scheme":"https"}', '{\"scheme\":\"https\"}' ) ) as $name => $values ) {
			foreach ( $values as $value ) {
				$_SERVER[ $name ] = $value;
				$this->assertStringContainsString( 'Do not change the addresses yet', $this->open( 'https', 'medium' ), $value );
			}
			unset( $_SERVER[ $name ] );
		}
		foreach ( array( 'HTTP_X_FORWARDED_PROTO' => 'http, https', 'HTTP_CF_VISITOR' => '{"scheme":"http"}' ) as $name => $value ) {
			$_SERVER[ $name ] = $value;
			$this->assertStringContainsString( 'Switch on a certificate', $this->open( 'https', 'medium' ), $value );
		}
		$_SERVER['HTTP_X_FORWARDED_PROTO'] = 'https';
		$GLOBALS['th_wp']['ssl']           = true; // WordPress knows.
		$this->assertStringContainsString( 'has a certificate already', $this->open( 'https', 'medium' ) );
	}

	public function test_messages_on_the_pages() {
		foreach ( array( '1', 'On', 'stdout', 'yes' ) as $value ) {
			$this->assertTrue( Recommendations::shows_errors( $value ), $value );
		}
		foreach ( array( '', '0', 'Off', 'stderr', 'no' ) as $value ) {
			$this->assertFalse( Recommendations::shows_errors( $value ), $value );
		}
		ini_set( 'display_errors', '1' );
		$this->assertStringContainsString( 'PHP settings of your server', $this->open( 'errors', 'medium' ) );
		define( 'WP_DEBUG', true );
		define( 'WP_DEBUG_DISPLAY', true );
		$this->assertStringContainsString( 'set WP_DEBUG to false', $this->open( 'errors', 'medium' ) );
		ini_set( 'display_errors', '0' ); // Something else switched them off.
		$this->fine( 'errors' );
	}

	public function test_where_wordpress_writes_its_log() {
		$default = WP_CONTENT_DIR . '/debug.log';
		foreach ( array( true, 1, '1', 'true', 'TRUE' ) as $value ) {
			$this->assertSame( $default, Recommendations::log_path( true, $value ) );
			$this->assertSame( '', Recommendations::log_path( false, $value ) );
		}
		$this->assertSame( '', Recommendations::log_path( true, false ) );
		$this->assertSame( '/var/log/site.log', Recommendations::log_path( true, '/var/log/site.log' ) );
		$GLOBALS['th_wp']['version'] = '4.7';
		$this->assertSame( $default, Recommendations::log_path( true, '/var/log/site.log' ) );
	}

	public function test_a_log_inside_the_site() {
		$this->fine( 'debug_log' );
		file_put_contents( WP_CONTENT_DIR . '/debug.log', 'old' );
		$this->assertStringContainsString( 'old debug log inside your site: wp-content/debug.log', $this->open( 'debug_log', 'medium' ) );
		$this->assertSame( 'https://site.test/wp-content/debug.log', Recommendations::all()['debug_log']['link'][1] );
		define( 'WP_DEBUG', true );
		define( 'WP_DEBUG_LOG', true );
		$this->assertStringContainsString( 'The debug mode of WordPress is on', $this->open( 'debug_log', 'medium' ) );
		unlink( WP_CONTENT_DIR . '/debug.log' );
		$this->open( 'debug_log', 'medium' ); // The next error makes it.
		$this->assertSame( array(), Recommendations::all()['debug_log']['link'] );
	}

	public function test_a_log_outside_the_site() {
		define( 'WP_DEBUG', true );
		define( 'WP_DEBUG_LOG', dirname( ABSPATH ) . '/towerhound-tests-log/debug.log' ); // Begins like the folder of the site.
		$this->assertStringContainsString( 'outside your site', $this->fine( 'debug_log' ) );
	}

	public function test_a_log_above_wordpress_that_visitors_can_open() {
		define( 'WP_DEBUG', true );
		define( 'WP_DEBUG_LOG', dirname( ABSPATH ) . '/debug.log' );
		foreach ( array( '', '/', rtrim( ABSPATH, '/' ) ) as $folder ) {
			$_SERVER['DOCUMENT_ROOT'] = $folder;
			$this->fine( 'debug_log' );
		}
		$_SERVER['DOCUMENT_ROOT'] = dirname( ABSPATH ); // WordPress has a folder of its own below.
		$this->assertStringContainsString( 'inside your site: ' . WP_DEBUG_LOG, $this->open( 'debug_log', 'medium' ) );
	}

	public function test_rights_of_the_configuration() {
		foreach ( array( 0600, 0640, 0644, 0664 ) as $mode ) {
			chmod( ABSPATH . 'wp-config.php', $mode );
			clearstatcache();
			$this->assertStringContainsString( sprintf( '%o', $mode ), $this->fine( 'config' ) );
		}
		chmod( ABSPATH . 'wp-config.php', 0666 );
		clearstatcache();
		$this->assertStringContainsString( '(666)', $this->open( 'config', 'medium' ) );
		unlink( ABSPATH . 'wp-config.php' );
		clearstatcache();
		$this->assertArrayNotHasKey( 'config', Recommendations::all() );
	}

	public function test_updates_that_do_not_install_themselves() {
		$this->fine( 'updates' );
		$this->assertSame( '7.2.999', \Core_Upgrader::$asked );
		$GLOBALS['th_wp']['version'] = '7.3-beta1';
		$this->fine( 'updates' );
		$this->assertSame( '7.3.999', \Core_Upgrader::$asked );
		$GLOBALS['th_wp']['vcs'] = true;
		$this->assertStringContainsString( 'version control', $this->open( 'updates', 'low' ) );
		$GLOBALS['th_wp']['vcs']   = false;
		$GLOBALS['th_wp']['minor'] = false;
		$this->assertStringContainsString( 'a plugin, the theme or a setting', $this->open( 'updates', 'low' ) );
		define( 'WP_AUTO_UPDATE_CORE', false );
		$this->assertStringContainsString( 'line with WP_AUTO_UPDATE_CORE', $this->open( 'updates', 'low' ) );
		$GLOBALS['th_wp']['disabled'] = true;
		$this->assertStringContainsString( 'a plugin, the theme or a setting', $this->open( 'updates', 'low' ) );
		define( 'AUTOMATIC_UPDATER_DISABLED', true );
		$this->assertStringContainsString( 'line with AUTOMATIC_UPDATER_DISABLED', $this->open( 'updates', 'low' ) );
	}

	public function test_updates_that_a_filter_switches() {
		$GLOBALS['th_wp']['filter'] = false;
		$this->assertStringContainsString( 'a plugin, the theme or a setting', $this->open( 'updates', 'low' ) );
		$GLOBALS['th_wp']['minor']  = false;
		$GLOBALS['th_wp']['filter'] = true;
		$this->fine( 'updates' );
		$this->assertSame( '7.2.999', $GLOBALS['th_wp']['offer']->current );
	}

	public function test_updates_without_access_to_the_files() {
		$GLOBALS['th_wp']['files'] = false;
		$this->assertStringContainsString( 'PHP may not change the files', $this->open( 'updates', 'low' ) );
		$this->assertSame( array( false, ABSPATH, false ), \Automatic_Upgrader_Skin::$asked );
		$GLOBALS['th_wp']['filter'] = true; // Changes nothing about the files.
		$this->assertStringContainsString( 'PHP may not change the files', $this->open( 'updates', 'low' ) );
	}

	public function test_an_administrator_called_admin() {
		$this->assertStringContainsString( 'No account', $this->fine( 'admin' ) );
		$GLOBALS['th_wp']['users'] = array( 'admin' => array( 'subscriber' => true ) );
		$this->assertStringContainsString( 'not an administrator', $this->fine( 'admin' ) );
		foreach ( array( 'administrator', 'helper', 'edit_users' ) as $right ) {
			$GLOBALS['th_wp']['users'] = array( 'admin' => array( $right => true ) );
			$this->open( 'admin', 'low' );
		}
	}

	public function test_registration_that_gives_too_much() {
		$this->option( 'default_role', 'administrator' );
		$this->fine( 'registration' ); // Nobody can register.
		$this->option( 'users_can_register', '1' );
		foreach ( array( 'administrator' => 'high', 'helper' => 'high', 'author' => 'medium', 'publisher' => 'medium', 'cleaner' => 'medium' ) as $role => $level ) {
			$this->option( 'default_role', $role );
			$this->open( 'registration', $level );
		}
		foreach ( array( 'contributor' => 'can write drafts', 'subscriber' => 'cannot do much', 'gone' => 'cannot do much' ) as $role => $text ) {
			$this->option( 'default_role', $role );
			$this->assertStringContainsString( $text, $this->fine( 'registration' ) );
		}
	}
}
