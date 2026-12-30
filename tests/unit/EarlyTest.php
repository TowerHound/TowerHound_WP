<?php

namespace TowerHound\Tests;

use PHPUnit\Framework\TestCase;
use TowerHound\Early\Guard;
use TowerHound\Early\Passes;
use TowerHound\Early\Server;
use TowerHound\Early\Setup;
use TowerHound\Early\Snapshot;
use TowerHound\Early\Spool;
use TowerHound\Firewall\BlockPage;
use TowerHound\Firewall\Blocks;
use TowerHound\Firewall\Exceptions;
use TowerHound\Firewall\Request;
use TowerHound\Repair\Repairs;
use TowerHound\Support\PrivateDir;
use TowerHound\Support\Settings;

/**
 * The firewall for PHP files that do not load WordPress. The requests go to a real PHP server that runs the loader first.
 *
 * @runTestsInSeparateProcesses
 * @preserveGlobalState disabled
 */
final class EarlyTest extends TestCase {

	const ATTACK = '/file.php?q=%3Cscript%3Ealert(1)%3C/script%3E';

	/** @var string */
	private $site;

	/** @var resource|null */
	private $server = null;

	/** @var int */
	private $port = 0;

	protected function setUp(): void {
		require_once dirname( __DIR__ ) . '/repair-stubs.php';
		if ( ! function_exists( 'wp_cache_delete' ) ) {
			eval( 'function wp_cache_delete( $key, $group ) {} function wp_clear_scheduled_hook( $hook ) { unset( $GLOBALS["th_events"][ $hook ] ); } function wp_schedule_event( $time, $every, $hook ) {} function site_url( $path ) { return "http://site.test" . $path; } function get_user_meta( $id, $name, $single ) { return isset( $GLOBALS["th_sessions"][ $id ] ) ? $GLOBALS["th_sessions"][ $id ] : ""; }' );
		}
		defined( 'LOGGED_IN_COOKIE' ) || define( 'LOGGED_IN_COOKIE', 'wordpress_logged_in_x' );
		$this->site = rtrim( ABSPATH, '/' );
		$this->clean( $this->site );
		mkdir( WP_CONTENT_DIR . '/uploads', 0755, true );
		$GLOBALS['th_options'] = array();
		$GLOBALS['wpdb']       = new \TowerHound_Counting_Database();
		Setup::install();
		Setup::store( array( 'mode' => Server::INI ) );
		( new PrivateDir( Snapshot::DIR_OPTION, 'early' ) )->path( true ); // The command line leaves that to a web request.
		file_put_contents( ABSPATH . 'file.php', '<?php echo "ran";' );
	}

	protected function tearDown(): void {
		if ( $this->server ) {
			proc_terminate( $this->server );
			proc_close( $this->server );
		}
		$this->clean( $this->site );
	}

	/* ---- The server and its files ---- */

	public function servers() {
		return array(
			array( 'apache2handler', 'Apache', '.user.ini', 'Linux', Server::HTACCESS ),
			array( 'apache2handler', 'Apache/2.4.62 (Debian)', '', 'Linux', Server::HTACCESS ),
			array( 'fpm-fcgi', 'Apache/2.4.62', '.user.ini', 'Linux', Server::INI ),
			array( 'cgi-fcgi', 'Apache', '.user.ini', 'FreeBSD', Server::INI ),
			array( 'fpm-fcgi', 'Apache', '', 'Linux', '' ),
			array( 'fpm-fcgi', 'Apache', '../x', 'Linux', '' ),
			array( 'fpm-fcgi', 'Apache', '.htaccess', 'Linux', '' ),
			array( 'fpm-fcgi', 'nginx/1.28.0', '.user.ini', 'Linux', Server::MANUAL ),
			array( 'fpm-fcgi', 'openresty', '', 'Linux', Server::MANUAL ),
			array( 'cgi-fcgi', 'nginx', '.user.ini', 'Linux', '' ),
			array( 'litespeed', 'LiteSpeed', '.user.ini', 'Linux', '' ),
			array( 'fpm-fcgi', 'Caddy/2', '.user.ini', 'Linux', '' ),
			array( 'fpm-fcgi', '', '.user.ini', 'Linux', '' ),
			array( 'cgi-fcgi', 'Microsoft-IIS/10.0', '.user.ini', 'WINNT', '' ),
			array( 'apache2handler', 'Apache', '.user.ini', 'WINNT', '' ),
			array( 'cli', '', '.user.ini', 'Linux', '' ),
		);
	}

	/**
	 * @dataProvider servers
	 */
	public function test_only_known_servers_are_supported( $sapi, $software, $ini, $os, $kind ) {
		$this->assertSame( $kind, Server::kind( $sapi, $software, $ini, $os ) );
	}

	public function test_a_server_that_is_not_supported_cannot_be_switched_on() {
		Setup::store( array( 'mode' => '' ) );
		$this->assertSame( 'early_unsupported', Setup::problem() ); // The tests run on the command line.
		$this->assertSame( 'early_unsupported', Setup::switch_on() );
		$this->assertSame( '', Setup::state()['mode'] );
		$this->assertFileDoesNotExist( Setup::loader() );
	}

	public function test_the_rest_of_a_file_stays_as_it_is() {
		$path = '/srv/www/my site/towerhound-firewall.php';
		foreach ( array( Server::HTACCESS, Server::INI ) as $kind ) {
			$lines = Server::lines( $kind, $path );
			$this->assertTrue( Server::calls_loader( $lines ) );
			$this->assertFalse( Server::is_taken( $lines ) );
			foreach ( array( '', "a\n", 'no line break', "\r\nRewriteEngine On\r\n# END\r\n", "\n\n# BEGIN WordPress\nx\n# END WordPress\n", "\xEF\xBB\xBF; x\n" ) as $rest ) {
				$this->assertSame( $rest, Server::strip( $lines . $rest ) );
				$this->assertSame( $rest, Server::strip( $rest ) );
				$this->assertSame( "first\n" . $rest, Server::strip( "first\n" . $lines . $rest ) );
				$this->assertSame( $rest, Server::strip( str_replace( "\n", "\r\n", $lines ) . $rest ), 'an editor changed the line breaks' );
			}
		}
	}

	public function test_a_damaged_block_loses_the_setting_and_nothing_else() {
		$lines = Server::lines( Server::HTACCESS, '/srv/towerhound-firewall.php' );
		$cut   = str_replace( "# END TowerHound\n", '', $lines ) . "# BEGIN WordPress\nRewriteEngine On\n# END WordPress\n";
		$after = Server::strip( $cut );
		$this->assertFalse( Server::calls_loader( $after ) );
		$this->assertStringContainsString( "# BEGIN WordPress\nRewriteEngine On\n# END WordPress\n", $after );
		$this->assertSame( substr_count( $after, '<IfModule' ), substr_count( $after, '</IfModule' ) );
	}

	public function test_the_setting_goes_from_a_damaged_ini_file_as_well() {
		$lines = str_replace( "; END TowerHound\n", '', Server::lines( Server::INI, '/srv/towerhound-firewall.php' ) );
		$this->assertFalse( Server::calls_loader( Server::strip( $lines . "a = 1\n" ) ) );
		$this->assertStringEndsWith( "\na = 1\n", Server::strip( $lines . "a = 1\n" ) );
	}

	public function test_a_long_file_is_not_lost() {
		$lines = Server::lines( Server::HTACCESS, '/srv/towerhound-firewall.php' );
		$long  = str_repeat( "Deny from 192.0.2.7\n", 50000 );
		$this->assertSame( $long, Server::strip( $lines . $long ) );
		$this->assertStringEndsWith( $long, Server::strip( str_replace( "# END TowerHound\n", '', $lines ) . $long ) );
		$line = str_repeat( 'a ', 1000000 );
		$this->assertSame( $line, Server::strip( $lines . $line ) );
		$this->assertTrue( Server::calls_loader( $line . "\n" . $lines ) );
		$this->assertTrue( Server::is_taken( $line . "\nphp_value auto_prepend_file " . $line ) );
	}

	public function test_another_file_that_runs_first_is_noticed() {
		foreach ( array( "auto_prepend_file = '/x/waf.php'", 'php_value auto_prepend_file /x/waf.php', "a\n  php_value auto_prepend_file \"/x/waf.php\"\n", 'AUTO_PREPEND_FILE=/x/waf.php' ) as $text ) {
			$this->assertTrue( Server::is_taken( $text ), $text );
			$this->assertFalse( Server::calls_loader( $text ), $text );
			$this->assertTrue( Server::is_taken( Server::lines( Server::INI, '/srv/towerhound-firewall.php' ) . $text ), $text );
		}
		foreach ( array( '', '; auto_prepend_file = /x/waf.php', '# php_value auto_prepend_file /x/waf.php', 'auto_append_file = /x.php' ) as $text ) {
			$this->assertFalse( Server::is_taken( $text ), $text );
		}
	}

	public function test_paths_with_special_characters_are_refused() {
		foreach ( array( '/var/www/html/f.php', '/home/müller/my site/f.php', '/a/b-c_d.e,f+g@h/f.php' ) as $path ) {
			$this->assertTrue( Server::is_plain( $path ), $path );
		}
		foreach ( array( 'relative/f.php', "/a\"b/f.php", '/a$b/f.php', '/a${HOME}/f.php', '/a%b/f.php', "/a\nb/f.php", "/a/f.php\n", '/a;b/f.php', "/a'b/f.php", '/a\\b/f.php', "/\xff/f.php", 'C:/www/f.php' ) as $path ) {
			$this->assertFalse( Server::is_plain( $path ), $path );
		}
	}

	public function test_the_setting_goes_with_the_plugin_and_the_loader_later() {
		$rest = "upload_max_filesize = 64M\n";
		file_put_contents( ABSPATH . '.user.ini', Server::lines( Server::INI, Setup::loader() ) . $rest );
		file_put_contents( ABSPATH . '.htaccess', "RewriteEngine On\n" );
		$this->assertTrue( Snapshot::write() );
		file_put_contents( Setup::loader(), Server::loader( '/x/run.php', Snapshot::file(), ABSPATH ) );
		$data = Snapshot::file();

		Setup::deactivate();
		$this->assertSame( $rest, file_get_contents( ABSPATH . '.user.ini' ) );
		$this->assertSame( "RewriteEngine On\n", file_get_contents( ABSPATH . '.htaccess' ) );
		$this->assertSame( '', Setup::state()['mode'] );
		$this->assertFileDoesNotExist( $data );
		$this->assertFileExists( Setup::loader(), 'PHP may still have the setting in mind' );
		$this->assertGreaterThanOrEqual( time() + 300, get_option( Setup::LEFT ) );

		Setup::clean();
		$this->assertFileExists( Setup::loader(), 'too early' );
		update_option( Setup::LEFT, time() - 1 );
		file_put_contents( ABSPATH . '.user.ini', Server::lines( Server::INI, Setup::loader() ) );
		Setup::clean();
		$this->assertFileExists( Setup::loader(), 'a file still names it' );
		unlink( ABSPATH . '.user.ini' );
		Setup::clean();
		$this->assertFileDoesNotExist( Setup::loader() );
	}

	/**
	 * @testWith ["off", false]
	 *           ["on", true]
	 *           ["", true]
	 */
	public function test_deactivation_right_after_switching_off_deletes_the_loader_when_nothing_calls_it( $answer, $stays ) {
		Setup::store( array( 'mode' => '' ) );
		file_put_contents( Setup::loader(), Server::loader( '/x/run.php', '/x/data.txt', ABSPATH ) );
		update_option( Setup::LEFT, time() + 50 );
		$GLOBALS['th_site']['page'] = function () use ( $answer ) {
			$file = ABSPATH . ltrim( (string) parse_url( end( $GLOBALS['th_site']['asked'] ), PHP_URL_PATH ), '/' );
			preg_match( "/echo '([a-f0-9]{32}) '/", file_get_contents( $file ), $token );
			return array( 200, '' === $answer ? 'Maintenance' : $token[1] . ' ' . $answer );
		};
		Setup::deactivate();
		$this->assertSame( $stays, file_exists( Setup::loader() ) );
		$this->assertSame( $stays, false !== get_option( Setup::LEFT ) );
		$this->assertSame( array(), glob( ABSPATH . Setup::CHECK . '*' ) );
	}

	/* ---- Switching on fails ---- */

	/**
	 * Calls a private method of Setup.
	 */
	private function call( $method, $argument ) {
		return \Closure::bind(
			function () use ( $method, $argument ) {
				return Setup::$method( $argument );
			},
			null,
			Setup::class
		)();
	}

	/**
	 * Has the pages of the site answer as they should, and the files in new folders with the texts in $answers.
	 */
	private function answer( array $answers ) {
		$GLOBALS['th_test'] = array( 'can' => false );
		$GLOBALS['th_site']['page'] = function ( $page ) use ( &$answers ) {
			$url = end( $GLOBALS['th_site']['asked'] );
			if ( ! strpos( $url, Setup::CHECK ) ) {
				return array( 200, 'ajax' === $page ? \TowerHound\Repair\Probe::ANSWER : '<p id="th-main"></p></html>' );
			}
			preg_match( "/echo '([a-f0-9]{32}) '/", file_get_contents( ABSPATH . ltrim( (string) parse_url( $url, PHP_URL_PATH ), '/' ) ), $token );
			$answer = array_shift( $answers );
			return null === $answer ? null : array( 200, $token[1] . ' ' . $answer );
		};
	}

	private function put_loader() {
		file_put_contents( Setup::loader(), Server::loader( '/x/run.php', '/x/data.txt', ABSPATH ) );
	}

	public function test_the_loader_of_a_first_attempt_goes_at_once() {
		Setup::store( array( 'mode' => '' ) );
		$this->answer( array( 'off', null ) );
		$this->assertSame( 'early_unchecked', $this->call( 'begin', Server::INI ) );
		$this->assertFileDoesNotExist( Setup::loader() );
		$this->assertSame( '', Setup::state()['mode'] );
		$this->assertFalse( get_option( Setup::LEFT ) );
	}

	public function test_a_failed_attempt_right_after_switching_off_does_not_delete_the_loader() {
		Setup::store( array( 'mode' => '' ) );
		$this->put_loader();
		$until = time() + 300;
		update_option( Setup::LEFT, $until );
		$this->answer( array( 'off', null ) );
		$this->assertSame( 'early_unchecked', $this->call( 'begin', Server::INI ) );
		$this->assertFileExists( Setup::loader(), 'PHP may still have the setting in mind' );
		$this->assertGreaterThanOrEqual( $until, get_option( Setup::LEFT ) );
		$this->assertArrayHasKey( Setup::CLEAN_HOOK, $GLOBALS['th_events'] );
	}

	public function test_a_loader_of_unknown_age_is_not_deleted_at_once() {
		Setup::store( array( 'mode' => '' ) );
		$this->put_loader();
		$this->answer( array( 'off', 'off' ) );
		$this->assertSame( 'early_ignored', $this->call( 'begin', Server::INI ) );
		$this->assertFileExists( Setup::loader() );
		$this->assertGreaterThan( time() + 290, get_option( Setup::LEFT ) );
	}

	public function test_the_setting_in_a_file_counts_even_if_nothing_is_stored_about_it() {
		Setup::store( array( 'mode' => '' ) );
		file_put_contents( ABSPATH . '.user.ini', Server::lines( Server::INI, Setup::loader() ) );
		$this->answer( array( 'off', null ) );
		$this->assertSame( 'early_unchecked', $this->call( 'begin', Server::INI ) );
		$this->assertFileDoesNotExist( ABSPATH . '.user.ini' );
		$this->assertFileExists( Setup::loader() );
		$this->assertGreaterThan( time() + 290, get_option( Setup::LEFT ) );
	}

	public function test_switching_on_twice_changes_nothing() {
		$lines = Server::lines( Server::INI, Setup::loader() );
		file_put_contents( ABSPATH . '.user.ini', $lines );
		$this->put_loader();
		$this->answer( array() );
		$this->assertSame( 'early_already', $this->call( 'begin', Server::INI ) );
		$this->assertSame( Server::INI, Setup::state()['mode'] );
		$this->assertSame( $lines, file_get_contents( ABSPATH . '.user.ini' ) );
		$this->assertFileExists( Setup::loader() );
		$this->assertArrayNotHasKey( 'asked', $GLOBALS['th_site'] );
	}

	public function test_an_attempt_that_was_killed_is_taken_back_by_the_next_one() {
		Setup::store( array( 'mode' => Server::INI, 'trying' => time() - 100 ) );
		file_put_contents( ABSPATH . '.user.ini', Server::lines( Server::INI, Setup::loader() ) . "a = 1\n" );
		$this->put_loader();
		$this->answer( array( 'off', null ) );
		$this->assertSame( 'early_files', $this->call( 'begin', Server::INI ), 'the command line does not make the folder in uploads again' );
		$this->assertSame( "a = 1\n", file_get_contents( ABSPATH . '.user.ini' ) );
		$this->assertSame( '', Setup::state()['mode'] );
		$this->assertFileExists( Setup::loader() );
		$this->assertGreaterThan( time() + 290, get_option( Setup::LEFT ) );
	}

	public function test_the_deleted_plugin_leaves_the_loader_of_a_new_one_alone() {
		Setup::store( array( 'mode' => '' ) );
		$this->put_loader();
		$old = file_get_contents( Setup::loader() );
		$this->answer( array( 'off', 'on', 'on' ) );
		$this->assertSame( 'early_on', $this->call( 'begin', Server::INI ) );
		$this->call( 'take_out', true );
		$this->call( 'remove_old_loader', $old );
		$this->assertFileExists( Setup::loader(), 'PHP may have the new setting in mind' );
		$this->put_loader();
		$this->call( 'remove_old_loader', $old );
		$this->assertFileDoesNotExist( Setup::loader() );
	}

	public function test_a_successful_attempt_keeps_the_loader() {
		Setup::store( array( 'mode' => '' ) );
		update_option( Setup::LEFT, time() + 10 );
		$GLOBALS['th_events'] = array( Setup::CLEAN_HOOK => time() + 10 );
		$this->answer( array( 'off', 'on', 'on' ) );
		$this->assertSame( 'early_on', $this->call( 'begin', Server::INI ) );
		$this->assertTrue( Server::calls_loader( file_get_contents( ABSPATH . '.user.ini' ) ) );
		$this->assertFalse( get_option( Setup::LEFT ) );
		$this->assertArrayNotHasKey( Setup::CLEAN_HOOK, $GLOBALS['th_events'] );
	}

	public function test_switching_off_twice_does_not_delete_the_loader_that_nginx_names() {
		Setup::store( array( 'mode' => Server::MANUAL ) );
		$this->put_loader();
		foreach ( array( 1, 2 ) as $time ) {
			$this->assertSame( 'early_off_file', $this->call( 'take_out', true ) );
			$this->assertSame( 0, get_option( Setup::LEFT ) );
		}
		$this->assertFileExists( Setup::loader() );
	}

	public function test_the_loader_is_not_quarantined_while_php_may_call_it() {
		$this->put_loader();
		$this->assertSame( 'file_loader', Repairs::refusal( Server::LOADER ), 'switched on' );
		Setup::store( array( 'mode' => '' ) );
		foreach ( array( 0, time() + 50 ) as $left ) {
			update_option( Setup::LEFT, $left );
			$this->assertSame( 'file_loader', Repairs::refusal( Server::LOADER ) );
		}
		update_option( Setup::LEFT, time() - 1 );
		$this->assertNotSame( 'file_loader', Repairs::refusal( Server::LOADER ) );
		define( 'TOWERHOUND_EARLY', realpath( Setup::loader() ) );
		$this->assertSame( 'file_loader', Repairs::refusal( Server::LOADER ), 'PHP ran it before this request' );
	}

	public function test_a_file_that_is_not_ours_is_never_deleted() {
		Setup::store( array( 'mode' => '' ) );
		file_put_contents( Setup::loader(), '<?php // somebody else' );
		update_option( Setup::LEFT, 1 );
		Setup::clean();
		$this->assertFileExists( Setup::loader() );
	}

	public function test_nothing_is_asked_from_the_database_when_it_is_off() {
		if ( ! function_exists( 'add_action' ) ) {
			$this->markTestSkipped();
		}
		$GLOBALS['th_options'][ Setup::OPTION ] = array( 'value' => array(), 'autoload' => true );
		$GLOBALS['wpdb']->queries               = array();
		Setup::register();
		Setup::store( array( 'mode' => Server::INI, 'basis' => Snapshot::basis() ) );
		$GLOBALS['wpdb']->queries = array();
		Setup::register();
		$this->assertSame( array(), $GLOBALS['wpdb']->queries );
	}

	/* ---- Which requests are checked ---- */

	public function test_wordpress_and_other_sites_are_left_alone() {
		foreach ( array( 'wp-admin', 'wp-content/plugins/x', 'blog/wp-content', 'tool' ) as $dir ) {
			mkdir( ABSPATH . $dir, 0755, true );
		}
		mkdir( $this->site . '-other' );
		symlink( $this->site . '-other', ABSPATH . 'linked' );
		foreach ( array( 'index.php', 'wp-login.php', 'xmlrpc.php', 'wp-cron.php', 'wp-load.php', 'wp-admin/admin-ajax.php', 'wp-admin/plugins.php', 'wp-admin/install.php', 'wp-admin/load-styles.php', 'wp-content/plugins/x/index.php', 'wp-content/plugins/x/wp-login.php', 'blog/wp-load.php', 'blog/index.php', 'blog/wp-content/x.php', 'tool/x.php', '../' . basename( $this->site ) . '-other/x.php' ) as $file ) {
			touch( ABSPATH . $file );
		}
		$is_needed = function ( $file ) {
			return Guard::is_needed( $this->site, array( 'SCRIPT_FILENAME' => $file ) );
		};
		foreach ( array( 'index.php', 'wp-login.php', 'xmlrpc.php', 'wp-cron.php', 'wp-admin/admin-ajax.php', 'wp-admin/plugins.php', 'blog/index.php', 'blog/wp-content/x.php', 'wp-admin/../index.php' ) as $file ) {
			$this->assertFalse( $is_needed( ABSPATH . $file ), $file );
		}
		foreach ( array( 'file.php', 'wp-load.php', 'wp-admin/install.php', 'wp-admin/load-styles.php', 'wp-content/plugins/x/index.php', 'wp-content/plugins/x/wp-login.php', 'tool/x.php', 'linked/x.php', 'does-not-exist.php' ) as $file ) {
			$this->assertTrue( $is_needed( ABSPATH . $file ), $file );
		}
		$this->assertFalse( $is_needed( $this->site . '-other/x.php' ), 'another site' );
		$this->assertTrue( Guard::is_needed( $this->site, array() ) );
		$this->clean( $this->site . '-other' );
		rmdir( $this->site . '-other' );
	}

	/* ---- Requests ---- */

	public function test_requests_are_checked_like_those_to_wordpress() {
		$this->start();
		$this->assertSame( array( 200, 'ran' ), $this->ask( '/file.php?q=hello' ) );
		list( $status, $body ) = $this->ask( self::ATTACK );
		$this->assertSame( 403, $status );
		$this->assertStringNotContainsString( 'ran', $body );
		$this->assertSame( 403, $this->ask( '/file.php', array(), 'x=%3C%3Fphp+system(1)%3B' )[0] );
		$this->assertSame( 403, $this->ask( '/file.php', array( 'Content-Type: application/json' ), '{"a":{"b":"1 UNION SELECT user_pass FROM wp_users"}}' )[0] );
		$this->assertCount( 3, array_filter( $this->entries(), function ( $row ) {
			return '0' === (string) $row['log_only'] && '/file.php' === substr( $row['uri'], 0, 9 );
		} ) );
	}

	public function test_log_only_lets_the_request_through() {
		Settings::update( array( 'firewall_log_only' => true ) );
		$this->start();
		$this->assertSame( array( 200, 'ran' ), $this->ask( self::ATTACK ) );
		$rows = $this->entries();
		$this->assertCount( 1, $rows );
		$this->assertSame( 1, $rows[0]['log_only'] );
		$this->assertSame( 'query:q', $rows[0]['location'] );
	}

	public function test_exceptions_hold_here_too() {
		$item = array( 'rule_id' => 'xss.script_tag', 'category' => 'xss', 'path' => '/file.php', 'target' => '', 'location' => 'query:q', 'created_at' => 1 );
		$this->start( array( 'exceptions' => array( $item ) ) );
		$this->assertSame( 200, $this->ask( self::ATTACK )[0] );
		$this->assertSame( 403, $this->ask( str_replace( 'q=', 'other=', self::ATTACK ) )[0], 'another field' );
		file_put_contents( ABSPATH . 'two.php', '<?php echo "ran";' );
		$this->assertSame( 403, $this->ask( str_replace( 'file', 'two', self::ATTACK ) )[0], 'another file' );
		$this->assertSame( 403, $this->ask( '/file.php?q=../../../../etc/passwd' )[0], 'another rule' );
	}

	public function test_blocked_and_allowed_addresses() {
		$blocks = array( '192.0.2.0/24' => array( 1, 0 ), '198.51.100.7' => array( 1, time() - 5 ) );
		$this->start( array( 'ip_source' => 'x_forwarded_for', 'blocks' => $blocks, 'allowed' => array( '192.0.2.99' ) ) );
		$this->assertSame( 403, $this->ask( '/file.php', array( 'X-Forwarded-For: 192.0.2.7' ) )[0] );
		$this->assertStringContainsString( 'Your address was blocked', $this->ask( '/file.php', array( 'X-Forwarded-For: 192.0.2.7' ) )[1] );
		$this->assertSame( 200, $this->ask( '/file.php', array( 'X-Forwarded-For: 198.51.100.7' ) )[0], 'the block has ended' );
		$this->assertSame( 200, $this->ask( self::ATTACK, array( 'X-Forwarded-For: 192.0.2.99' ) )[0], 'always allowed' );
		$this->assertSame( array( 'ip.blocked' ), array_unique( array_column( $this->entries(), 'rule_id' ) ) );
	}

	public function test_a_proxy_header_counts_only_from_a_proxy() {
		$blocks = array( '192.0.2.7' => array( 1, 0 ), '198.51.100.20' => array( 1, 0 ) );
		$this->start( array( 'blocks' => $blocks, 'allowed' => array( '192.0.2.99' ), 'network' => array( 'cloudflare' => false, 'proxies' => array( '203.0.113.0/24' ) ) ) );
		file_put_contents( Setup::loader(), preg_replace( '/^<\?php/', '<?php $_SERVER["REMOTE_ADDR"] = $_SERVER["HTTP_X_TEST_REMOTE"];', file_get_contents( Setup::loader() ), 1 ) );
		foreach ( array(
			'x_forwarded_for'  => 'X-Forwarded-For: ',
			'x_real_ip'        => 'X-Real-IP: ',
			'cf_connecting_ip' => 'CF-Connecting-IP: ',
		) as $source => $header ) {
			$this->change( array( 'ip_source' => $source ) );
			$ask = function ( $path, $remote, $named ) use ( $header ) {
				return $this->ask( $path, array( 'X-Test-Remote: ' . $remote, $header . $named ) )[0];
			};
			$this->assertSame( 403, $ask( '/file.php', '198.51.100.20', '192.0.2.8' ), "$source: does not get around the block" );
			$this->assertSame( 200, $ask( '/file.php', '198.51.100.21', '192.0.2.7' ), "$source: does not pass for somebody else" );
			$this->assertSame( 403, $ask( self::ATTACK, '198.51.100.21', '192.0.2.99' ), "$source: does not get onto the allowlist" );
			foreach ( array( '10.0.0.2', '203.0.113.5' ) as $proxy ) {
				$this->assertSame( 403, $ask( '/file.php', $proxy, '192.0.2.7' ), "$source: $proxy" );
				$this->assertSame( 200, $ask( '/file.php', $proxy, '192.0.2.8' ), "$source: $proxy" );
				$this->assertSame( 200, $ask( self::ATTACK, $proxy, '192.0.2.99' ), "$source: $proxy" );
			}
		}
	}

	public function test_known_logins_are_not_checked() {
		$pass = function ( $cookie, $ends_at, $is_admin ) {
			return array( hash( 'sha256', $cookie ) => array( $ends_at, $is_admin ) );
		};
		$this->start(
			array(
				'ip_source' => 'x_forwarded_for',
				'blocks'    => array( '192.0.2.7' => array( 1, 0 ) ),
				'passes'    => $pass( 'admin|1|a|b', time() + 99, true ) + $pass( 'editor|1|a|b', time() + 99, false ) + $pass( 'old|1|a|b', time() - 1, true ),
			)
		);
		$ask = function ( $cookie, $path, $ip = '192.0.2.8' ) {
			return $this->ask( $path, array( 'X-Forwarded-For: ' . $ip, 'Cookie: ' . LOGGED_IN_COOKIE . '=' . rawurlencode( $cookie ) ) )[0];
		};
		$this->assertSame( 200, $ask( 'admin|1|a|b', self::ATTACK ) );
		$this->assertSame( 200, $ask( 'admin|1|a|b', self::ATTACK, '192.0.2.7' ), 'an administrator is never locked out' );
		$this->assertSame( 200, $ask( 'editor|1|a|b', self::ATTACK ) );
		$this->assertSame( 403, $ask( 'editor|1|a|b', '/file.php', '192.0.2.7' ) );
		$this->assertSame( 403, $ask( 'old|1|a|b', self::ATTACK ) );
		$this->assertSame( 403, $ask( 'made up', self::ATTACK ) );
		$this->assertSame( 403, $this->ask( self::ATTACK, array( 'Cookie: ' . LOGGED_IN_COOKIE . '[]=x' ) )[0] );
	}

	public function test_a_file_runs_when_the_firewall_cannot() {
		$this->start( array( 'off' => true ) );
		$this->assertSame( 200, $this->ask( self::ATTACK )[0], 'disabled in wp-config.php' );
		$this->change( array( 'off' => false, 'inspect' => false ) );
		$this->assertSame( 200, $this->ask( self::ATTACK )[0], 'the rules are off' );
		$this->change( array( 'inspect' => true ) );
		$this->assertSame( 403, $this->ask( self::ATTACK )[0] );
		$this->change( array( 'format' => 99 ) );
		$this->assertSame( array( 200, 'ran' ), $this->ask( self::ATTACK ), 'a version that does not know the file' );
		file_put_contents( Snapshot::file(), '{"format":1,"off":fal' );
		$this->assertSame( array( 200, 'ran' ), $this->ask( self::ATTACK ), 'damaged' );
		unlink( Snapshot::file() );
		$this->assertSame( array( 200, 'ran' ), $this->ask( self::ATTACK ), 'missing' );
		file_put_contents( Setup::loader(), Server::loader( '/not/there/run.php', Snapshot::file(), ABSPATH ) );
		$this->assertSame( array( 200, 'ran' ), $this->ask( self::ATTACK ), 'the plugin was deleted' );
	}

	public function test_abspath_stays_undefined() {
		// Plugins look at it to refuse requests that go straight to their files.
		file_put_contents( ABSPATH . 'file.php', '<?php echo defined( "ABSPATH" ) ? "defined" : "undefined", count( spl_autoload_functions() ?: array() ), implode( ",", array_diff( array_keys( get_defined_vars() ), array_keys( $GLOBALS ) ) );' );
		$this->start();
		$this->assertSame( 'undefined0', $this->ask( '/file.php?a=1' )[1] );
	}

	/* ---- The copy of the settings ---- */

	public function test_the_copy_holds_what_the_firewall_uses() {
		Settings::update( array( 'firewall_log_only' => true, 'allowlist_ips' => array( '192.0.2.1' ), 'ip_source' => 'x_real_ip' ) );
		Blocks::add( '198.51.100.0/24', 'hour' );
		$this->assertTrue( Snapshot::write() );
		$data = Snapshot::read( Snapshot::file() );
		$this->assertTrue( $data['inspect'] );
		$this->assertTrue( $data['log_only'] );
		$this->assertSame( array( '192.0.2.1' ), $data['allowed'] );
		$this->assertSame( 'x_real_ip', $data['ip_source'] );
		$this->assertSame( array( '198.51.100.0/24' ), array_keys( $data['blocks'] ) );
		$this->assertNull( $data['rules'], 'the built-in rules' );
		$this->assertSame( LOGGED_IN_COOKIE, $data['cookie'] );

		$before = stat( Snapshot::file() );
		$this->assertTrue( Snapshot::write() );
		clearstatcache();
		$this->assertSame( $before['ino'], stat( Snapshot::file() )['ino'], 'not written without a change' );
	}

	public function test_rules_of_another_version_of_the_plugin_are_not_used() {
		$rule = array( 'id' => 'x.y', 'category' => 'x', 'action' => 'block', 'conditions' => array( array( 'targets' => array( 'query' ), 'name' => null, 'pattern' => base64_encode( '~harm/less~' ) ) ) );
		$this->start( array( 'rules' => array( $rule ) ) );
		$this->assertSame( '~harm/less~', Snapshot::read( Snapshot::file() )['rules'][0]['conditions'][0]['pattern'] );
		$this->assertSame( 403, $this->ask( '/file.php?q=harm/less(1)' )[0] );
		$this->change( array( 'plugin' => 'another' ) );
		$this->assertSame( 200, $this->ask( '/file.php?q=harm/less(1)' )[0] );
		$this->assertSame( 403, $this->ask( self::ATTACK )[0] );
	}

	public function test_logins_end_with_the_user() {
		$GLOBALS['th_sessions'] = array( 1 => array( 's' => array() ), 2 => array( 's' => array() ) );
		update_option( Passes::OPTION, array( 'a' => array( time() + 9, true, 1, 's' ), 'b' => array( time() + 9, false, 2, 's' ), 'c' => array( time() - 9, true, 2, 's' ), 'd' => 'damaged' ) );
		$this->assertSame( array( 'a', 'b' ), array_keys( Passes::active() ) );
		Passes::drop_user( 1 );
		$this->assertSame( array( 'b' ), array_keys( Passes::active() ) );
		Passes::drop_user( (object) array( 'ID' => 2 ) );
		$this->assertSame( array(), Passes::active() );
	}

	public function test_logins_end_with_the_session() {
		$until                  = time() + 9;
		$GLOBALS['th_sessions'] = array( 1 => array( 's' => array(), 't' => array() ) );
		update_option( Passes::OPTION, array( 'a' => array( $until, true, 1, 's' ), 'b' => array( $until, true, 1, 't' ) ) );
		$GLOBALS['th_sessions'] = array( 1 => array( 't' => array() ) );
		$this->assertSame( array( 'b' ), array_keys( Passes::active() ), 'the copy does not have it even if nobody said so' );
		Passes::drop_ended( 5, 1, 'nickname' );
		$this->assertCount( 2, get_option( Passes::OPTION ) );
		Passes::drop_ended( 5, 1, 'session_tokens' );
		$this->assertSame( array( 'b' ), array_keys( get_option( Passes::OPTION ) ) );
		$GLOBALS['th_sessions'] = array();
		Passes::drop_ended( array( 5 ), 0, 'session_tokens' );
		$this->assertSame( array(), get_option( Passes::OPTION ) );
	}

	/* ---- Log entries ---- */

	public function test_entries_wait_in_a_form_that_cannot_run() {
		$dir   = dirname( $this->file() );
		$entry = ( new Request( array( 'REQUEST_METHOD' => 'POST', 'REQUEST_URI' => "/ü<?php a();?>\n", 'HTTP_USER_AGENT' => "<?php b();\xff" ), array(), array() ) )->entry( '192.0.2.7', 'x.y', 'x', 'body:a', '<?php c();' );
		Spool::add( $dir, Spool::REFUSED, $entry );
		Spool::add( $dir, Spool::ONCE, $entry );
		$this->assertMatchesRegularExpression( '~^[A-Za-z0-9+/=]+\n$~D', file_get_contents( $dir . '/' . Spool::ATTACKS ) );
		$this->assertMatchesRegularExpression( '~^[A-Za-z0-9+/=]+\n$~D', file_get_contents( $dir . '/' . Spool::OTHERS ) );
		$this->assertContains( 'wp-content/uploads/towerhound/' . basename( $dir ) . '/' . Spool::ATTACKS, Snapshot::paths() );
	}

	public function test_the_end_of_a_long_file_is_not_hidden_from_the_scanner() {
		$file = dirname( $this->file() ) . '/' . Spool::ATTACKS . '.0123456789abcdef';
		file_put_contents( $file, str_repeat( "YQ==\n", (int) ( 2 * Spool::MAX_BYTES / 5 ) ) );
		$this->assertStringContainsString( basename( $file ), implode( ' ', Snapshot::paths() ) );
		file_put_contents( $file, str_repeat( "YQ==\n", (int) ( 2 * Spool::MAX_BYTES / 5 ) + 1 ) . '<?php evil();' );
		\Closure::bind( function () { Snapshot::$paths = null; }, null, Snapshot::class )();
		$this->assertStringNotContainsString( basename( $file ), implode( ' ', Snapshot::paths() ) );
	}

	/**
	 * @testWith ["a"]
	 *           ["\u0001"]
	 *           ["\u00fc"]
	 *           ["\""]
	 */
	public function test_long_values_do_not_push_out_other_entries( $letter ) {
		$dir   = dirname( $this->file() );
		$entry = array_fill_keys( array_keys( Spool::SIZES ), 'first' );
		for ( $i = 0; $i < 200; $i++ ) {
			Spool::add( $dir, Spool::REFUSED, $entry );
		}
		$long = array_fill_keys( array_keys( Spool::SIZES ), str_repeat( $letter, 8000 ) );
		for ( $i = 0; $i < 150; $i++ ) {
			Spool::add( $dir, Spool::REFUSED, $long );
		}
		$rows = array_count_values( array_column( $this->entries(), 'ip' ) );
		$this->assertSame( 200, $rows['first'] );
	}

	public function test_a_cut_value_is_like_the_one_in_the_log() {
		$dir   = dirname( $this->file() );
		$entry = array_fill_keys( array_keys( Spool::SIZES ), 'a' );
		Spool::add( $dir, Spool::REFUSED, array( 'uri' => '/' . str_repeat( 'b%0%0ad', 1100 ), 'excerpt' => str_repeat( 'a', 499 ) . "\u{fc}b", 'location' => "a\n\x01b" ) + $entry );
		$row = $this->entries()[0];
		$this->assertTrue( \TowerHound\Firewall\Log::is_cut( $row['uri'] ) );
		$this->assertStringNotContainsStringIgnoringCase( '%0', $row['uri'] );
		$this->assertSame( str_repeat( 'a', 499 ), $row['excerpt'] );
		$this->assertSame( 'a b', $row['location'] );
	}

	public function test_what_others_write_to_the_file_is_not_believed() {
		$dir  = dirname( $this->file() );
		$good = array( time() - 100, Spool::REFUSED, array_fill_keys( array_keys( Spool::SIZES ), 'a' ) );
		$rows = array( $good, array( time() + 1000 ) + $good, array( -1 ) + $good, array( 1 => 9 ) + $good, array( 1 => '0' ) + $good, array( 2 => 'x' ) + $good, array( 2 => array( 'ip' => 'a' ) ) + $good, array( 2 => array( 'uri' => array() ) + $good[2] ) + $good, 'text', null );
		foreach ( $rows as &$row ) {
			is_array( $row ) && ksort( $row );
			$row = base64_encode( json_encode( $row ) );
		}
		file_put_contents( $dir . '/' . Spool::ATTACKS, implode( "\n", $rows ) . "\n<?php evil();\n" );
		$list = $this->entries();
		$this->assertCount( 1, $list );
		$this->assertSame( $good[0], $list[0]['created_at'] );
		$this->assertSame( array(), glob( $dir . '/*attacks*' ) );
	}

	public function test_a_full_file_takes_the_place_of_the_one_before() {
		$dir   = dirname( $this->file() );
		$entry = array_fill_keys( array_keys( Spool::SIZES ), str_repeat( 'a', 3000 ) );
		for ( $i = 0; $i < 450; $i++ ) {
			Spool::add( $dir, Spool::REFUSED, $entry );
			clearstatcache();
		}
		$this->assertSame( array( 'attacks.txt', 'attacks.txt.full' ), array_map( 'basename', glob( $dir . '/attacks*' ) ) );
		$this->assertLessThan( 2.2 * Spool::MAX_BYTES, array_sum( array_map( 'filesize', glob( $dir . '/attacks*' ) ) ) );
	}

	/* ---- Texts and forms that exist twice ---- */

	public function test_the_path_is_the_one_in_the_log() {
		// Results of esc_url_raw() in WordPress 7.2.
		foreach ( array(
			'/a/b.php?x=1'     => '/a/b.php',
			'/a b/ü.php'       => '/a%20b/%C3%BC.php',
			'/a/%C3%BC.php'    => '/a/%C3%BC.php',
			'/a[1]/b.php'      => '/a%5B1%5D/b.php',
			'/a//b[1].php'     => '/a//b[1].php',
			'/a[1]//'          => '/a%5B1%5D//',
			'/a;//b'           => '/a://b',
			"/<a>\"'`{}|\\^"   => "/%3Ca%3E%22'%60%7B%7D|%5C%5E",
		) as $uri => $path ) {
			$this->assertSame( $path, ( new Request( array( 'REQUEST_URI' => $uri ), array(), array() ) )->path(), $uri );
		}
	}

	public function test_line_breaks_inside_of_line_breaks_take_no_time() {
		foreach ( array( '/a%0Db' => '/ab', '%%0a0d' => '', '%0%0Adx' => 'x', '%%0%0aab' => '%b', '/a%0b' => '/a%0b', '%0' => '%0', '' => '' ) as $uri => $result ) {
			$this->assertSame( $result, Request::drop_breaks( $uri ), $uri );
		}
		$start = microtime( true );
		$this->assertSame( '/', Request::drop_breaks( '/' . str_repeat( '%0', 20000 ) . str_repeat( 'd', 20000 ) ) );
		$this->assertLessThan( 0.5, microtime( true ) - $start );
	}

	public function test_known_bad_addresses_are_refused_here_too() {
		$list = $this->site . '/list.bin';
		$head = json_encode( array( 'v' => 1, 'version' => 1, 'issued_at' => time(), 'ipv4' => 1, 'ipv6' => 0, 'sources' => array() ) );
		file_put_contents( $list, $head . "\n" . inet_pton( '192.0.2.0' ) . inet_pton( '192.0.2.255' ) );
		$this->start( array( 'ip_source' => 'x_forwarded_for', 'ip_list' => $list, 'own' => array( '192.0.2.80' ), 'allowed' => array( '192.0.2.99' ) ) );
		$status = function ( $ip ) {
			return $this->ask( '/file.php', array( 'X-Forwarded-For: ' . $ip ) )[0];
		};
		$answer = $this->ask( '/file.php', array( 'X-Forwarded-For: 192.0.2.7' ) );
		$this->assertSame( 403, $answer[0] );
		$this->assertStringContainsString( BlockPage::texts( 'listed' )['reason'], $answer[1] );
		$this->assertSame( array( 200, 200, 200 ), array_map( $status, array( '192.0.2.80', '192.0.2.99', '198.51.100.7' ) ) );
		$this->change( array( 'log_only' => true ) );
		$this->assertSame( 200, $status( '192.0.2.8' ) );
		$rows = array_map( function ( $row ) {
			return array( $row['ip'], $row['rule_id'], $row['category'], (int) $row['log_only'] );
		}, $this->entries() );
		$this->assertSame( array( array( '192.0.2.7', 'ip.listed', 'list', 0 ), array( '192.0.2.8', 'ip.listed', 'list', 1 ) ), $rows );
		// A list that is gone, and a copy from before there was one.
		unlink( $list );
		$this->change( array( 'log_only' => false ) );
		$this->assertSame( 200, $status( '192.0.2.7' ) );
		$data = json_decode( file_get_contents( Snapshot::file() ), true );
		unset( $data['ip_list'], $data['own'] );
		file_put_contents( Snapshot::file(), json_encode( $data ) );
		$this->assertSame( 200, $status( '192.0.2.7' ) );
	}

	public function test_blocked_countries_are_refused_here_too() {
		$file = $this->site . '/countries.bin';
		$head = array( 'v' => 1, 'version' => 1, 'issued_at' => time(), 'data' => '2026-12', 'ipv4' => 3, 'ipv6' => 0, 'countries' => array( 'AA', 'BB' ), 'sources' => array( array( 'name' => 'Some data', 'url' => 'https://source.example/', 'notice' => '' ) ) );
		file_put_contents( $file, json_encode( $head ) . "\n" . "\0\0\0\0\0" . inet_pton( '192.0.2.0' ) . chr( 2 ) . inet_pton( '192.0.3.0' ) . chr( 1 ) );
		$this->start( array( 'ip_source' => 'x_forwarded_for', 'country_file' => $file, 'countries' => array( 'BB' ), 'own' => array( '192.0.2.80' ), 'allowed' => array( '192.0.2.99' ) ) );
		$status = function ( $ip ) {
			return $this->ask( '/file.php', array( 'X-Forwarded-For: ' . $ip ) )[0];
		};
		$answer = $this->ask( '/file.php', array( 'X-Forwarded-For: 192.0.2.7' ) );
		$this->assertSame( 403, $answer[0] );
		$this->assertStringContainsString( BlockPage::texts( 'country' )['reason'], $answer[1] );
		$this->assertStringContainsString( 'href="https://source.example/"', $answer[1] );
		$this->assertSame( array( 200, 200, 200, 200 ), array_map( $status, array( '192.0.2.80', '192.0.2.99', '192.0.3.7', '191.0.0.1' ) ) );
		$this->change( array( 'log_only' => true ) );
		$this->assertSame( 200, $status( '192.0.2.8' ) );
		$rows = array_map( function ( $row ) {
			return array( $row['ip'], $row['rule_id'], $row['category'], $row['excerpt'], (int) $row['log_only'] );
		}, $this->entries() );
		$this->assertSame( array( array( '192.0.2.7', 'ip.country', 'country', 'BB', 0 ), array( '192.0.2.8', 'ip.country', 'country', 'BB', 1 ) ), $rows );
		unlink( $file );
		$this->change( array( 'log_only' => false ) );
		$this->assertSame( 200, $status( '192.0.2.7' ) );
		// A copy that an older version wrote.
		$data = json_decode( file_get_contents( Snapshot::file() ), true );
		unset( $data['country_file'], $data['countries'] );
		file_put_contents( Snapshot::file(), json_encode( $data ) );
		$this->assertSame( 200, $status( '192.0.2.7' ) );
	}

	public function test_the_answers_are_those_of_the_other_firewall() {
		$this->start( array( 'ip_source' => 'x_forwarded_for', 'blocks' => array( '192.0.2.7' => array( 1, 0 ) ) ) );
		$pages = array(
			'attack'  => $this->ask( self::ATTACK ),
			'address' => $this->ask( '/file.php', array( 'X-Forwarded-For: 192.0.2.7' ) ),
		);
		foreach ( $pages as $why => $answer ) {
			$expected = BlockPage::html( $why, 403, BlockPage::texts( $why ) );
			$this->assertSame( 403, $answer[0] );
			$this->assertSame( preg_replace( '~<time.+</time>~', '', $expected ), preg_replace( '~<time.+</time>~', '', $answer[1] ) );
		}
	}

	/* ---- Helpers ---- */

	/**
	 * Path of the copy, which is written if it is not there.
	 */
	private function file() {
		$this->assertTrue( Snapshot::write() );
		return Snapshot::file();
	}

	/**
	 * Changes values in the copy.
	 */
	private function change( array $values ) {
		file_put_contents( Snapshot::file(), json_encode( $values + json_decode( file_get_contents( Snapshot::file() ), true ) ) );
	}

	/**
	 * Starts a server that runs the loader before every file.
	 */
	private function start( array $values = array() ) {
		$file = $this->file();
		$this->change( $values );
		file_put_contents( Setup::loader(), Server::loader( dirname( dirname( __DIR__ ) ) . '/src/Early/run.php', $file, ABSPATH ) );
		$free       = stream_socket_server( 'tcp://127.0.0.1:0' );
		$this->port = (int) substr( strrchr( stream_socket_get_name( $free, false ), ':' ), 1 );
		fclose( $free );
		$log          = array( 'file', '/dev/null', 'w' );
		$command      = 'exec ' . escapeshellarg( PHP_BINARY ) . ' -d display_errors=1 -d error_reporting=-1 -d auto_prepend_file=' . escapeshellarg( Setup::loader() ) . ' -S 127.0.0.1:' . $this->port . ' -t ' . escapeshellarg( $this->site );
		$this->server = proc_open( $command, array( $log, $log, $log ), $pipes );
		for ( $i = 0; $i < 100; $i++ ) {
			$try = @fsockopen( '127.0.0.1', $this->port );
			if ( $try ) {
				fclose( $try );
				return;
			}
			usleep( 50000 );
		}
		$this->fail( 'The server did not start.' );
	}

	/**
	 * Sends a request.
	 *
	 * @return array {status, body}
	 */
	private function ask( $path, array $headers = array(), $body = null ) {
		$http = array( 'ignore_errors' => true, 'header' => $headers, 'timeout' => 10 );
		if ( null !== $body ) {
			$http = array( 'method' => 'POST', 'content' => $body ) + $http;
			if ( ! preg_grep( '/^Content-Type/', $headers ) ) {
				$http['header'][] = 'Content-Type: application/x-www-form-urlencoded';
			}
		}
		$handle = fopen( 'http://127.0.0.1:' . $this->port . $path, 'rb', false, stream_context_create( array( 'http' => $http ) ) );
		$text   = stream_get_contents( $handle );
		$meta   = stream_get_meta_data( $handle );
		return array( (int) explode( ' ', $meta['wrapper_data'][0] )[1], $text );
	}

	/**
	 * Moves the entries and returns the rows of the log.
	 */
	private function entries() {
		$GLOBALS['wpdb']->queries = array();
		Setup::collect();
		$rows = array();
		foreach ( $GLOBALS['wpdb']->queries as $sql ) {
			if ( 0 === strpos( $sql, 'INSERT wp_th_firewall_log ' ) ) {
				$rows[] = json_decode( substr( $sql, 26 ), true );
			}
		}
		return $rows;
	}

	/**
	 * Empties a directory.
	 */
	private function clean( $dir ) {
		foreach ( array_diff( (array) scandir( $dir ), array( '.', '..' ) ) as $name ) {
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
