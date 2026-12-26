<?php

namespace TowerHound\Tests;

use PHPUnit\Framework\TestCase;
use TowerHound\Connect\Connection;
use TowerHound\Connect\KeyPair;
use TowerHound\Rules\Package;
use TowerHound\Rules\RuleStore;
use TowerHound\Scanner\Findings;
use TowerHound\Scanner\ScanRunner;
use TowerHound\Scanner\SignatureEngine;

/**
 * Whole scans of a small site: when a finding stays, and when it is closed.
 *
 * @runTestsInSeparateProcesses
 * @preserveGlobalState disabled
 */
final class ScanRulesTest extends TestCase {

	const VERSION = 2030010101;
	const SHELL   = "<?php\n@eval( \$_POST['c'] );\n";
	const DIR     = 'wp-content/plugins/shop/';

	protected function setUp(): void {
		require_once dirname( __DIR__ ) . '/scan-stubs.php';
		$GLOBALS['th_options'] = array();
		$GLOBALS['th_events']  = array();
		$GLOBALS['wpdb']       = new \TowerHound_Scan_Database();
		$GLOBALS['th_site']    = array( 'asked' => array() );
		update_option( 'home', 'https://shop.example' );
		Connection::save( array( 'state' => Connection::ACTIVE, 'site_id' => '01KD7Q3T5V7X9Z1B3D5F7H9K2M', 'seed' => 'ICEiIyQlJicoKSorLC0uLzAxMjM0NTY3ODk6Ozw9Pj8=', 'url' => 'https://shop.example' ) );
		mkdir( TOWERHOUND_DIR . 'data', 0755, true );
		copy( dirname( __DIR__, 2 ) . '/data/signatures.json', TOWERHOUND_DIR . 'data/signatures.json' );
		self::put( self::DIR . 'shop.php', "<?php\n/*\nPlugin Name: Shop\nVersion: 1.0\n*/\n" );
	}

	protected function tearDown(): void {
		self::remove( WP_CONTENT_DIR );
		@unlink( ABSPATH . '.user.ini' );
		if ( is_dir( ABSPATH . 'wp-admin' ) ) {
			self::remove( ABSPATH . 'wp-admin' );
		}
	}

	private static function remove( $dir ) {
		foreach ( array_diff( scandir( $dir ), array( '.', '..' ) ) as $name ) {
			is_dir( $dir . '/' . $name ) ? self::remove( $dir . '/' . $name ) : unlink( $dir . '/' . $name );
		}
		rmdir( $dir );
	}

	/** Writes a file. The time changes with the content, because the scanner reads only files that look changed. */
	private static function put( $path, $content ) {
		static $time = 1700000000;
		if ( ! is_dir( dirname( ABSPATH . $path ) ) ) {
			mkdir( dirname( ABSPATH . $path ), 0755, true );
		}
		file_put_contents( ABSPATH . $path, $content );
		touch( ABSPATH . $path, ++$time );
	}

	/** Installs a package that the test key signed. */
	private static function install( array $content, $version = self::VERSION, $channel = 'live' ) {
		$vector = json_decode( file_get_contents( dirname( __DIR__ ) . '/fixtures/site-protocol.json' ), true )['rules'];
		$packed = gzencode( json_encode( $content + array( 'v' => 1, 'version' => $version, 'channel' => $channel ) ) );
		$answer = array(
			'key_id'  => $vector['answer']['key_id'],
			'sig'     => KeyPair::from_seed( base64_encode( hex2bin( $vector['seed_hex'] ) ) )->sign( Package::PREFIX . $packed ),
			'package' => base64_encode( $packed ),
		);
		self::assertSame( '', RuleStore::install( $answer, array( $vector['answer']['key_id'] => $vector['public_key'] ) ) );
		ScanRunner::use_new_rules( 5 );
	}

	/** The package is gone, and the next request starts. */
	private static function lose() {
		unlink( WP_CONTENT_DIR . '/uploads/towerhound/' . get_option( RuleStore::OPTION ) . '/' . RuleStore::FILE );
		RuleStore::forget();
		ScanRunner::use_new_rules( 5 );
		self::assertTrue( RuleStore::is_lost() );
	}

	private static function hash_rule( $content ) {
		return base64_encode( substr( hash( 'sha256', $content, true ), 0, 8 ) );
	}

	private static function id( $family, $content ) {
		return $family . '.' . substr( hash( 'sha256', $content ), 0, 16 );
	}

	/** Scans the site and returns the open findings: path => list of rule => severity. */
	private static function scan() {
		clearstatcache();
		ScanRunner::start( 'cli' );
		$scan = ScanRunner::tick( 60 );
		self::assertSame( 'completed', $scan['status'], $scan['notes'] );
		return self::open();
	}

	private static function open() {
		$open = array();
		foreach ( $GLOBALS['wpdb']->get_results( "SELECT * FROM wp_th_findings WHERE status = 'open' ORDER BY id" ) as $row ) {
			$open[ basename( $row['path'] ) ][ $row['rule_id'] ] = $row['severity'];
		}
		return $open;
	}

	private static function recheck( $rule ) {
		return ScanRunner::recheck( $GLOBALS['wpdb']->get_row( "SELECT * FROM wp_th_findings WHERE rule_id = '$rule'", ARRAY_A ) );
	}

	public function test_a_byte_string_that_is_a_whole_file_is_no_checksum() {
		$bytes = '<?php this_is_the_whole_file();';
		$rule  = self::id( 'php.drop', $bytes );
		self::put( 'wp-content/drop.php', $bytes ); // Files with findings in a plugin are read again by every scan, this one is not.
		self::install( array( 'bytes' => array( 'php.drop' => array( base64_encode( $bytes ) ) ) ) );
		$found = array( 'drop.php' => array( $rule => 'high' ) );
		$this->assertSame( $found, self::scan() );
		$this->assertSame( $found, self::scan() );
		$this->assertSame( 'open', self::recheck( $rule ) );

		// The same rule for both: the finding goes only when the file has neither.
		self::install( array( 'bytes' => array( 'php.drop' => array( base64_encode( $bytes ) ) ), 'hashes' => array( 'php.drop' => self::hash_rule( $bytes ) ) ), self::VERSION + 1 );
		$this->assertArrayHasKey( $rule, self::scan()['drop.php'] );
		self::install( array( 'bytes' => array( 'php.drop' => array( base64_encode( $bytes ) ) ) ), self::VERSION + 2 );
		$this->assertArrayHasKey( $rule, self::scan()['drop.php'] );
		self::install( array(), self::VERSION + 3 );
		$this->assertSame( array(), self::scan() );
	}

	public function test_a_checksum_that_was_withdrawn_or_does_not_fit_any_more() {
		$style = 'body{background:url(evil)}';
		$rules = array( 'hashes' => array( 'css.a' => self::hash_rule( $style ) ) );
		self::put( self::DIR . 'a.css', $style );
		self::install( $rules );
		$found = array( 'a.css' => array( self::id( 'css.a', $style ) => 'critical' ) );
		$this->assertSame( $found, self::scan() );
		$this->assertSame( $found, self::scan() );
		self::install( array(), self::VERSION + 1 );
		$this->assertSame( array(), self::scan() );
		self::install( $rules, self::VERSION + 2 );
		$this->assertSame( $found, self::open(), 'Found again without a scan' );
		self::put( self::DIR . 'a.css', 'body{}' );
		$this->assertSame( array(), self::scan() );
	}

	public function test_a_pattern_that_gives_up_closes_nothing() {
		$nested = '<?php if ( 0 ) { eval( ' . str_repeat( 'trim(', 5000 ) . '1' . str_repeat( ')', 5000 ) . ' ); } ?>';
		self::put( self::DIR . 'x.php', self::SHELL );
		$found = array( 'x.php' => array( 'php.eval_request' => 'critical' ) );
		$this->assertSame( $found, self::scan() );
		self::put( self::DIR . 'x.php', $nested . self::SHELL );
		$this->assertSame( $found, self::scan(), 'The second attempt gets through' );

		$limit = ini_set( 'pcre.backtrack_limit', '1000' );
		self::put( self::DIR . 'x.php', $nested . $nested . self::SHELL );
		$open = self::scan();
		$this->assertSame( 'critical', $open['x.php']['php.eval_request'] );
		$this->assertSame( 'medium', $open['x.php'][ SignatureEngine::INCOMPLETE ] );
		$this->assertSame( 'unknown', self::recheck( 'php.eval_request' ) );
		$this->assertSame( 'open', self::recheck( SignatureEngine::INCOMPLETE ) );
		ini_set( 'pcre.backtrack_limit', $limit );

		self::put( self::DIR . 'x.php', '<?php // Cleaned.' );
		$this->assertSame( 'resolved', self::recheck( 'php.eval_request' ) );
		$this->assertSame( array(), self::scan() );
	}

	public function test_a_prepend_file_stays_open_after_an_update() {
		self::put( '.user.ini', "auto_prepend_file=/tmp/a.php\n" );
		self::put( 'wp-admin/.user.ini', "auto_prepend_file=\"/tm\"\"p/a.php\"\n" );
		self::put( 'wp-admin/php.ini', "auto_prepend_file=/home/x/waf.php\n)" );
		$rule  = 'server.prepend_from_uploads';
		$found = self::scan();
		$this->assertSame( array( '.user.ini' => array( $rule => 'high' ), 'php.ini' => array( SignatureEngine::INCOMPLETE => 'medium' ) ), $found );
		$this->assertSame( '2', $GLOBALS['wpdb']->get_var( "SELECT COUNT(*) FROM wp_th_findings WHERE rule_id = '$rule'" ) );

		// The version before looked at the text only: it knew one of the two, and has read both files.
		$GLOBALS['wpdb']->query( "DELETE FROM wp_th_findings WHERE path = 'wp-admin/.user.ini'" );
		$GLOBALS['wpdb']->query( "UPDATE wp_th_files SET scanned_rules = 'before' WHERE scanned_rules <> ''" );
		$this->assertEquals( $found, self::scan() );
		$this->assertSame( '2', $GLOBALS['wpdb']->get_var( "SELECT COUNT(*) FROM wp_th_findings WHERE rule_id = '$rule' AND status = 'open'" ) );

		// A new signature package does not close them either, and neither does a mistake in the file.
		self::install( array( 'patterns' => json_decode( file_get_contents( TOWERHOUND_DIR . 'data/signatures.json' ), true )['patterns'] ) );
		$this->assertEquals( $found, self::scan() );
		self::put( 'wp-admin/.user.ini', "auto_prepend_file=\"/tm\"\"p/a.php\"\n)" );
		self::scan();
		$this->assertSame( 'open', $GLOBALS['wpdb']->get_var( "SELECT status FROM wp_th_findings WHERE rule_id = '$rule' AND path = 'wp-admin/.user.ini'" ) );

		foreach ( array( '.user.ini', 'wp-admin/.user.ini', 'wp-admin/php.ini' ) as $path ) {
			self::put( $path, "auto_prepend_file=/home/x/waf.php\n" );
		}
		$this->assertSame( array(), self::scan() );
	}

	public function test_the_end_of_the_paid_plan_closes_nothing() {
		$files = array(
			'pattern.php' => '<?php new_malware_a();',
			'bytes.php'   => '<?php 1; new_malware_b();',
			'hash.php'    => '<?php 2;',
			'hash.css'    => 'body{background:url(evil)}',
		);
		foreach ( $files as $name => $content ) {
			self::put( self::DIR . $name, $content );
		}
		$new = array(
			'patterns' => array( array( 'id' => 'php.new', 'severity' => 'critical', 'targets' => array( 'php' ), 'anchors' => array( base64_encode( 'new_malware_a' ) ), 'pattern' => base64_encode( '/new_malware_a/' ) ) ),
			'bytes'    => array( 'php.new' => array( base64_encode( 'new_malware_b' ) ) ),
			'hashes'   => array( 'php.new' => self::hash_rule( $files['hash.php'] ), 'css.new' => self::hash_rule( $files['hash.css'] ) ),
		);
		self::install( $new );
		$found = self::scan();
		$this->assertSame( array_keys( $files ), array_intersect( array_keys( $files ), array_keys( $found ) ) );

		self::install( array(), self::VERSION, 'delayed' );
		$this->assertEquals( $found, self::scan() );
		$this->assertEquals( $found, self::scan() );
		foreach ( $found as $rules ) {
			$this->assertSame( 'unknown', self::recheck( key( $rules ) ) );
		}
		$this->assertEquals( $found, self::open() );

		// A file that changes is not the one that was found.
		self::put( self::DIR . 'pattern.php', '<?php 3;' );
		self::put( self::DIR . 'hash.css', 'body{}' );
		$this->assertEquals( array_intersect_key( $found, array( 'bytes.php' => 1, 'hash.php' => 1 ) ), self::scan() );

		// In its own channel a missing signature was withdrawn.
		self::install( array( 'bytes' => $new['bytes'] ), self::VERSION + 1, 'delayed' );
		$this->assertCount( 2, self::scan() );
		self::install( array(), self::VERSION + 2, 'delayed' );
		$this->assertSame( array( 'hash.php' ), array_keys( self::scan() ) );
		self::install( array(), self::VERSION + 3, 'live' );
		$this->assertSame( array(), self::scan() );
	}

	public function test_an_older_form_of_a_pattern_closes_nothing() {
		$rule = function ( $pattern ) {
			return array( 'patterns' => array( array( 'id' => 'php.new', 'severity' => 'critical', 'targets' => array( 'php' ), 'anchors' => array( base64_encode( 'evil_' ) ), 'pattern' => base64_encode( $pattern ) ) ) );
		};
		self::put( 'wp-content/x.php', '<?php evil_b();' );
		self::install( $rule( '/evil_[ab]/' ) );
		$found = array( 'x.php' => array( 'php.new' => 'critical' ) );
		$this->assertSame( $found, self::scan() );
		self::install( $rule( '/evil_a/' ), self::VERSION, 'delayed' );
		$this->assertSame( $found, self::scan() );
		$this->assertSame( 'unknown', self::recheck( 'php.new' ) );
		// The free sites get the new form as well, and then it is taken back.
		self::install( $rule( '/evil_[ab]/' ), self::VERSION + 1, 'delayed' );
		$this->assertSame( $found, self::scan() );
		self::install( $rule( '/evil_a/' ), self::VERSION + 2, 'delayed' );
		$this->assertSame( array(), self::scan() );
	}

	public function test_a_file_that_grows_keeps_its_findings() {
		$hash = '<?php 1;';
		self::install( array( 'hashes' => array( 'php.a' => self::hash_rule( $hash ) ), 'patterns' => json_decode( file_get_contents( TOWERHOUND_DIR . 'data/signatures.json' ), true )['patterns'] ) );
		$files = array(
			'wp-content/x.php'          => array( self::SHELL, 'php.eval_request', 'critical' ),
			'wp-content/hash.php'       => array( $hash, self::id( 'php.a', $hash ), 'critical' ),
			'wp-content/uploads/a.jpg'  => array( self::SHELL, 'location.php_in_media', 'high' ),
			'wp-content/uploads/b.jpeg' => array( self::SHELL, 'location.php_in_media', 'high' ),
			'wp-content/uploads/c.php'  => array( '<?php 2;', 'location.php_in_uploads', 'high' ),
		);
		foreach ( $files as $path => $file ) {
			self::put( $path, $file[0] );
		}
		self::put( 'wp-content/clean.php', '<?php 3;' );
		$before = self::scan();
		$this->assertCount( 5, $before );
		$space = str_repeat( ' ', 1100000 );
		foreach ( $files as $path => $file ) {
			// The second picture stays below the limit, but its code is neither at the start nor at the end.
			self::put( $path, 'wp-content/uploads/b.jpeg' === $path ? substr( $space, 0, 20000 ) . $file[0] . substr( $space, 0, 20000 ) : $space . $file[0] . $space );
		}
		self::put( 'wp-content/clean.php', "<?php 3; $space$space" );
		foreach ( array( self::scan(), self::scan() ) as $open ) {
			foreach ( $files as $path => $file ) {
				$this->assertSame( $file[2], $open[ basename( $path ) ][ $file[1] ], $path );
			}
			$this->assertSame( 'critical', $open['a.jpg']['php.eval_request'] );
			$this->assertSame( 'medium', $open['x.php']['scan.too_large'] );
			$this->assertSame( 'medium', $open['hash.php']['scan.too_large'] );
			$this->assertSame( array( 'scan.too_large' => 'info' ), $open['clean.php'] );
		}
		$this->assertSame( 'unknown', self::recheck( 'php.eval_request' ) );
		$this->assertSame( 'open', self::recheck( 'scan.too_large' ) );

		// Replaced by files without code, whatever their size.
		self::put( 'wp-content/uploads/a.jpg', $space . $space );
		foreach ( array( 'x.php', 'hash.php', 'clean.php', 'uploads/b.jpeg' ) as $name ) {
			self::put( 'wp-content/' . $name, '<?php 4;' );
		}
		unlink( ABSPATH . 'wp-content/uploads/c.php' );
		$open = self::scan();
		$this->assertSame( array( 'b.jpeg' ), array_keys( $open ) );
		$this->assertSame( array( 'location.php_in_media' ), array_keys( $open['b.jpeg'] ) );
	}

	public function test_a_large_php_file_in_the_uploads_is_reported_by_its_place() {
		self::put( 'wp-content/uploads/big.php', '<?php //' . str_repeat( ' ', 2200000 ) );
		$this->assertSame( 'high', self::scan()['big.php']['location.php_in_uploads'] );
	}

	public function test_a_file_that_cannot_be_read_keeps_its_findings() {
		if ( 0 === posix_geteuid() ) {
			$this->markTestSkipped( 'Root can read everything.' );
		}
		self::put( self::DIR . 'x.php', self::SHELL );
		self::put( 'wp-content/new.php', self::SHELL );
		chmod( ABSPATH . 'wp-content/new.php', 0 );
		$open = self::scan();
		$this->assertSame( array( 'php.eval_request' => 'critical' ), $open['x.php'] );
		$this->assertSame( array( 'scan.unreadable' => 'low' ), $open['new.php'] );

		chmod( ABSPATH . self::DIR . 'x.php', 0 );
		foreach ( array( self::scan(), self::scan() ) as $open ) {
			$this->assertSame( array( 'php.eval_request' => 'critical', 'scan.unreadable' => 'medium' ), $open['x.php'] );
		}
		$this->assertSame( 'unknown', self::recheck( 'php.eval_request' ) );

		// Neither the size nor the time of the files changes.
		chmod( ABSPATH . self::DIR . 'x.php', 0644 );
		chmod( ABSPATH . 'wp-content/new.php', 0644 );
		$open = self::scan();
		$this->assertSame( array( 'php.eval_request' => 'critical' ), $open['x.php'] );
		$this->assertSame( array( 'php.eval_request' => 'critical' ), $open['new.php'] );
		$this->assertSame( hash( 'sha256', self::SHELL ), $GLOBALS['wpdb']->get_var( "SELECT sha256 FROM wp_th_files WHERE path = 'wp-content/new.php'" ) );
	}

	public function test_a_file_that_ends_the_slice_does_not_stop_the_scan() {
		foreach ( array( 'a', 'b', 'c' ) as $name ) {
			self::put( "wp-content/$name.php", self::SHELL );
		}
		self::scan();
		foreach ( array( 'a', 'b', 'c' ) as $name ) {
			self::put( "wp-content/$name.php", "<?php // $name" );
		}
		ScanRunner::start( 'cli' );
		// The server ends the request whenever the second file has been checked.
		$id    = $GLOBALS['wpdb']->get_var( "SELECT id FROM wp_th_findings WHERE path = 'wp-content/b.php'" );
		$ticks = 0;

		$GLOBALS['wpdb']->dies_at = "UPDATE wp_th_findings SET status = 'resolved' WHERE id IN ($id)";
		do {
			try {
				ScanRunner::tick( 60 );
			} catch ( \Exception $e ) {
				$GLOBALS['wpdb']->is_dead = false;
				delete_option( ScanRunner::LOCK_OPTION );
			}
			$scan = $GLOBALS['wpdb']->get_row( 'SELECT status FROM wp_th_scans ORDER BY id DESC', ARRAY_A );
		} while ( 'running' === $scan['status'] && ++$ticks < 9 );
		$this->assertSame( 'completed', $scan['status'] );
		$this->assertSame( 2, $ticks );
		$this->assertEquals( array( 'b.php' => array( 'php.eval_request' => 'critical', SignatureEngine::INCOMPLETE => 'medium' ) ), self::open() );
	}

	public function test_a_lost_package_closes_nothing() {
		$rule = array( 'hashes' => array( 'php.a' => self::hash_rule( '<?php 1;' ) ) );
		self::put( self::DIR . 'a.php', '<?php 1;' );
		self::install( $rule );
		$found = self::scan();
		$this->assertArrayHasKey( 'a.php', $found );
		// Too large for a checksum.
		self::put( self::DIR . 'big.php', '<?php 2;' );
		$file = fopen( ABSPATH . self::DIR . 'big.php', 'r+' );
		ftruncate( $file, ScanRunner::HASH_MAX_BYTES + 1 );
		fclose( $file );
		Findings::record( 1, self::DIR . 'big.php', Findings::CATEGORY_FILE, 'php.big', 'critical' );
		self::lose();
		$this->assertSame( 'unknown', self::recheck( 'php.big' ) );
		$this->assertSame( 'unknown', self::recheck( self::id( 'php.a', '<?php 1;' ) ) );
		$open = self::scan();
		$this->assertArrayHasKey( 'php.big', $open['big.php'] );
		$this->assertSame( $found['a.php'], $open['a.php'] );
		self::put( self::DIR . 'a.php', '<?php 3;' );
		$this->assertArrayNotHasKey( 'a.php', self::scan() );
	}

	public function test_only_what_towerhound_signed_is_left_out() {
		self::install( array( 'license' => "Some license\n" ) );
		$dir   = 'wp-content/uploads/towerhound/' . get_option( RuleStore::OPTION ) . '/';
		$index = function () use ( $dir ) {
			return $GLOBALS['wpdb']->get_col( "SELECT path FROM wp_th_files WHERE path LIKE '$dir%.txt' ORDER BY path" );
		};
		$this->assertSame( array(), self::scan() );
		$this->assertSame( array(), $index() );

		self::put( $dir . 'license.txt', self::SHELL );
		RuleStore::paths(); // This request has seen the right one; the next one looks again.
		self::install( array( 'license' => "Some license\n" ) );
		self::put( $dir . 'license.txt', self::SHELL );
		$this->assertArrayHasKey( 'location.php_in_media', self::scan()['license.txt'] );
		$this->assertSame( array( $dir . 'license.txt' ), $index() );

		self::put( $dir . RuleStore::FILE, self::SHELL );
		RuleStore::forget();
		$this->assertArrayHasKey( 'location.php_in_media', self::scan()[ RuleStore::FILE ] );
	}

	public function test_wordpress_org_is_not_asked_again_and_again() {
		$hashes = '';
		foreach ( array( 'one', 'two', 'three' ) as $slug ) {
			self::put( "wp-content/plugins/$slug/$slug.php", "<?php\n/*\nPlugin Name: $slug\nVersion: 1.0\n*/\n" );
			for ( $i = 0; $i < 5; $i++ ) {
				self::put( "wp-content/plugins/$slug/$slug-$i.css", "$slug $i" );
				$hashes .= substr( hash( 'sha256', "$slug $i", true ), 0, 8 );
			}
		}
		self::install( array( 'hashes' => array( 'css.a' => base64_encode( $hashes ) ) ) );
		$asked = function () {
			$GLOBALS['th_site']['asked'] = array();
			$this->assertCount( 15, self::scan() );
			return preg_grep( '/plugin-checksums/', $GLOBALS['th_site']['asked'] );
		};
		// The directory does not have them. The packages stage asks once for each plugin with new files or findings.
		$this->assertCount( 4, $asked() );
		$this->assertCount( 3, $asked() );
		// Answers that cannot be used.
		foreach ( array( 'one', 'two', 'three' ) as $slug ) {
			$GLOBALS['th_site']['downloads'][ "https://downloads.wordpress.org/plugin-checksums/$slug/1.0.json" ] = 'broken';
		}
		$this->assertCount( ScanRunner::MAX_FAILURES, $asked() );

		// A new package does not wait for them either.
		$GLOBALS['th_site']['asked'] = array();
		self::install( array( 'hashes' => array( 'css.b' => base64_encode( $hashes ) ) ), self::VERSION + 1 );
		$this->assertCount( ScanRunner::MAX_FAILURES + 1, $GLOBALS['th_site']['asked'], 'And once for the checksums of WordPress' );
	}
}
