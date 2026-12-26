<?php

namespace TowerHound\Tests;

use PHPUnit\Framework\TestCase;
use TowerHound\Admin\Confirm;
use TowerHound\Repair\Probe;
use TowerHound\Repair\Repairs;
use TowerHound\Repair\SafeFile;
use TowerHound\Repair\Vault;
use TowerHound\Scanner\Packages;
use TowerHound\Support\Lock;

/**
 * Quarantine, replacement and restoring on real files. Runs in processes of its own, because it defines where the
 * site is.
 *
 * @runTestsInSeparateProcesses
 * @preserveGlobalState disabled
 */
final class RepairsTest extends TestCase {

	const SHELL = 'wp-content/uploads/2026/shell.php';
	const CODE  = "<?php /* sample */ echo 'bad'; \n\0\xff?>";

	/** @var string */
	private $site;

	protected function setUp(): void {
		require_once dirname( __DIR__ ) . '/repair-stubs.php';
		$this->site = rtrim( ABSPATH, '/' );
		$this->clean( $this->site );
		mkdir( $this->site . '/wp-admin/includes', 0755, true );
		touch( $this->site . '/wp-admin/includes/file.php' ); // Its functions are in the stubs.
		$GLOBALS['th_options'] = array();
		$GLOBALS['wpdb']       = new \TowerHound_Table_Database();
		$GLOBALS['th_site']    = array(
			'transients' => array(),
			'downloads'  => array(),
			'password'   => 'right',
			'session'    => 'token-1',
			'page'       => array( __CLASS__, 'healthy' ),
		);
		$this->put( self::SHELL, self::CODE );
		chmod( ABSPATH . self::SHELL, 0640 );
		touch( ABSPATH . self::SHELL, 1700000000 );
	}

	protected function tearDown(): void {
		$_POST = array();
		$this->clean( $this->site );
	}

	public static function healthy( $page ) {
		if ( 'ajax' === $page ) {
			return array( 200, Probe::ANSWER );
		}
		return array( 200, 'admin' === $page ? '<div id="th-main"></div></html>' : '</html>' );
	}

	/* ---- Quarantine and restore ---- */

	public function test_quarantine_and_restore_give_back_the_same_file() {
		$this->assertSame( 'file_quarantined', $this->fix( self::SHELL, Repairs::QUARANTINE ) );
		$this->assertFileDoesNotExist( ABSPATH . self::SHELL );
		$this->assertSame( array( '.', '..' ), scandir( dirname( ABSPATH . self::SHELL ) ), 'no temporary files' );
		$this->assertSame( '', $this->row()['aside'] );

		$this->assertSame( 'file_restored', Repairs::restore( 1 ) );
		clearstatcache();
		$this->assertSame( self::CODE, file_get_contents( ABSPATH . self::SHELL ) );
		$this->assertSame( 0640, fileperms( ABSPATH . self::SHELL ) & 07777 );
		$this->assertSame( 1700000000, filemtime( ABSPATH . self::SHELL ) );
		$this->assertSame( array(), $GLOBALS['wpdb']->rows );
		$this->assertSame( array(), glob( Vault::dir() . '/*.quarantine' ) );
	}

	public function test_the_stored_copy_cannot_run() {
		$this->fix( self::SHELL, Repairs::QUARANTINE );
		$dir   = Vault::dir();
		$files = array_values( array_diff( scandir( $dir ), array( '.', '..' ) ) );
		$this->assertCount( 3, $files );
		foreach ( $files as $file ) {
			if ( ! in_array( $file, array( 'index.php', '.htaccess' ), true ) ) {
				$this->assertMatchesRegularExpression( '/^[a-f0-9]{32}\.quarantine$/', $file );
				$this->assertMatchesRegularExpression( '~^[A-Za-z0-9+/=]+$~D', file_get_contents( "$dir/$file" ) );
				$this->assertSame( 0600, fileperms( "$dir/$file" ) & 07777 );
			}
		}
		$this->assertMatchesRegularExpression( '~/uploads/towerhound/quarantine-[a-f0-9]{32}$~', $dir );
		$this->assertStringContainsString( 'Require all denied', file_get_contents( "$dir/.htaccess" ) );
		$this->assertFileExists( dirname( $dir ) . '/index.php' );
	}

	public function test_large_files_and_empty_files_survive() {
		foreach ( array( '', random_bytes( Vault::CHUNK ), random_bytes( 2 * Vault::CHUNK + 1 ) ) as $i => $content ) {
			$this->put( self::SHELL, $content );
			$this->assertSame( 'file_quarantined', $this->fix( self::SHELL, Repairs::QUARANTINE ) );
			$this->assertSame( 'file_restored', Repairs::restore( $i + 1 ) );
			$this->assertTrue( file_get_contents( ABSPATH . self::SHELL ) === $content );
		}
	}

	public function test_restore_never_overwrites_another_file() {
		$this->fix( self::SHELL, Repairs::QUARANTINE );
		$this->put( self::SHELL, 'newer' );
		$this->assertSame( 'restore_conflict', Repairs::restore( 1 ) );
		$this->assertSame( 'newer', file_get_contents( ABSPATH . self::SHELL ) );
	}

	public function test_a_damaged_copy_is_not_restored() {
		$this->fix( self::SHELL, Repairs::QUARANTINE );
		file_put_contents( Vault::dir() . '/' . $this->row()['vault_file'], base64_encode( 'other' ) );
		$this->assertSame( 'restore_damaged', Repairs::restore( 1 ) );
		$this->assertSame( array( '.', '..' ), scandir( dirname( ABSPATH . self::SHELL ) ) );
		$this->assertCount( 1, $GLOBALS['wpdb']->rows );
	}

	public function test_a_database_that_cannot_take_the_note_stops_everything() {
		$GLOBALS['wpdb']->refuses = true;
		$this->assertSame( 'vault_failed', $this->fix( self::SHELL, Repairs::QUARANTINE ) );
		$this->assert_untouched();
	}

	/* ---- The site has to go on working ---- */

	public function broken_pages() {
		return array(
			'error page'        => array( 'home', array( 500, '</html>' ) ),
			'cut off page'      => array( 'home', array( 200, '<html>' ) ),
			'no answer'         => array( 'home', null ),
			'admin sent away'   => array( 'admin', array( 302, '' ) ),
			'admin is not ours' => array( 'admin', array( 200, '</html>' ) ),
			'login is broken'   => array( 'login', array( 500, '' ) ),
		);
	}

	/**
	 * @dataProvider broken_pages
	 */
	public function test_the_file_comes_back_when_the_site_breaks( $broken, $answer ) {
		$inode                       = fileinode( ABSPATH . self::SHELL );
		$GLOBALS['th_site']['page'] = function ( $page ) use ( $broken, $answer ) {
			clearstatcache();
			return $page === $broken && ! file_exists( ABSPATH . self::SHELL ) ? $answer : self::healthy( $page );
		};
		$this->assertSame( 'fix_undone', $this->fix( self::SHELL, Repairs::QUARANTINE ) );
		$this->assert_untouched();
		$this->assertSame( $inode, fileinode( ABSPATH . self::SHELL ), 'the same file, not a copy' );
	}

	public function test_nothing_happens_when_the_site_cannot_be_checked() {
		$GLOBALS['th_site']['page'] = function () {
			return null;
		};
		$this->assertSame( 'fix_unchecked', $this->fix( self::SHELL, Repairs::QUARANTINE ) );
		$this->assert_untouched();
	}

	public function test_a_change_from_the_panel_needs_no_login() {
		$pages                      = array();
		$GLOBALS['th_site']['page'] = function ( $page, $args ) use ( &$pages ) {
			$pages[] = $page;
			$this->assertArrayNotHasKey( 'cookies', $args );
			return self::healthy( $page );
		};
		$this->assertSame( 'file_quarantined', $this->fix( self::SHELL, Repairs::QUARANTINE, 0 ) );
		$this->assertSame( 'file_restored', Repairs::restore( 1, false ) );
		$this->assertSame( array( 'ajax', 'home', 'login' ), array_values( array_unique( $pages ) ) );
		$this->assertSame( self::CODE, file_get_contents( ABSPATH . self::SHELL ) );

		foreach ( array( '0', '', 'Error' ) as $answer ) {
			$GLOBALS['th_site']['page'] = function ( $page ) use ( $answer ) {
				return 'ajax' === $page ? array( 200, $answer ) : self::healthy( $page );
			};
			$this->assertSame( 'fix_unchecked', $this->fix( self::SHELL, Repairs::QUARANTINE, 0 ) );
		}
	}

	public function test_a_file_that_changes_during_the_check_is_not_moved() {
		$GLOBALS['th_site']['page'] = function ( $page ) {
			$this->put( self::SHELL, 'clean' );
			return self::healthy( $page );
		};
		$this->assertSame( 'file_changed', $this->fix( self::SHELL, Repairs::QUARANTINE, 0, hash( 'sha256', self::CODE ) ) );
		$this->assertSame( 'clean', file_get_contents( ABSPATH . self::SHELL ) );
		$this->assertSame( array(), $GLOBALS['wpdb']->rows );
		$this->assertSame( array(), glob( Vault::dir() . '/*.quarantine' ) );
		$this->assertSame( 'file_quarantined', $this->fix( self::SHELL, Repairs::QUARANTINE, 0, hash( 'sha256', 'clean' ) ) );
	}

	public function test_a_page_that_was_broken_before_does_not_stop_the_repair() {
		$GLOBALS['th_site']['page'] = function ( $page ) {
			return 'home' === $page ? array( 500, '' ) : self::healthy( $page );
		};
		$this->assertSame( 'file_quarantined', $this->fix( self::SHELL, Repairs::QUARANTINE ) );
	}

	public function test_restoring_works_without_the_check_and_is_undone_when_it_breaks_the_site() {
		$this->fix( self::SHELL, Repairs::QUARANTINE );
		$GLOBALS['th_site']['page'] = function ( $page ) {
			clearstatcache();
			return file_exists( ABSPATH . self::SHELL ) ? array( 500, '' ) : self::healthy( $page );
		};
		$this->assertSame( 'fix_undone', Repairs::restore( 1 ) );
		$this->assertFileDoesNotExist( ABSPATH . self::SHELL );
		$this->assertCount( 1, $GLOBALS['wpdb']->rows );

		$GLOBALS['th_site']['page'] = function () {
			return null;
		};
		$this->assertSame( 'restored_unchecked', Repairs::restore( 1 ) );
		$this->assertFileExists( ABSPATH . self::SHELL );
	}

	public function test_only_the_login_of_the_user_goes_to_the_own_admin_page() {
		$_COOKIE                    = array(
			'wordpress_logged_in' => 'secret',
			'broken'              => "a\r\nX-Added: 1",
			"bro\nken"            => 'a',
			'list'                => array( 'a' ),
		);
		$sent                       = array();
		$GLOBALS['th_site']['page'] = function ( $page, $args ) use ( &$sent ) {
			$sent[ $page ] = array( isset( $args['cookies'] ) ? $args['cookies'] : null, $args['redirection'] );
			return self::healthy( $page );
		};
		Probe::run();
		$_COOKIE = array();
		$this->assertSame( array( array( 'wordpress_logged_in' => 'secret' ), 0 ), $sent['admin'] );
		$this->assertNull( $sent['home'][0] );
		$this->assertNull( $sent['login'][0] );
	}

	public function test_an_interrupted_change_is_taken_back_later() {
		$this->fix( self::SHELL, Repairs::QUARANTINE );
		$aside = SafeFile::beside( ABSPATH . self::SHELL );
		file_put_contents( $aside, self::CODE );
		$GLOBALS['wpdb']->rows[1]['aside'] = basename( $aside );
		$this->assertSame( 'fix_busy', Repairs::restore( 1 ) );

		Repairs::settle();
		$this->assertFileExists( $aside, 'may still be running' );

		$GLOBALS['wpdb']->rows[1]['created_at'] = (string) ( time() - Repairs::TIMEOUT - 1 );
		Repairs::settle();
		$this->assertFileDoesNotExist( $aside );
		$this->assertSame( self::CODE, file_get_contents( ABSPATH . self::SHELL ) );
		$this->assertSame( array(), $GLOBALS['wpdb']->rows );
	}

	/* ---- Several requests, and things that change files in the middle ---- */

	/**
	 * Runs something once, at the first time the pages are opened after the file was changed.
	 *
	 * @param callable $is_changed Whether the file was changed.
	 * @param callable $job        What to do.
	 * @param callable $answer     Answers of the pages.
	 */
	private function during_the_check( $is_changed, $job, $answer ) {
		$GLOBALS['th_site']['page'] = function ( $page ) use ( $is_changed, &$job, $answer ) {
			clearstatcache();
			if ( $job && $is_changed() ) {
				$now = $job;
				$job = null;
				$now();
				clearstatcache();
			}
			return $answer( $page );
		};
	}

	public function test_a_second_restore_waits_for_the_check_of_the_first() {
		$this->fix( self::SHELL, Repairs::QUARANTINE );
		$exists = function () {
			return file_exists( ABSPATH . self::SHELL );
		};
		$second = array();
		$this->during_the_check(
			$exists,
			function () use ( &$second ) {
				$second = array( Repairs::restore( 1 ), $this->row()['path'], count( $GLOBALS['wpdb']->locks ) );
			},
			function ( $page ) use ( $exists ) {
				return 'home' === $page && $exists() ? array( 500, '' ) : self::healthy( $page );
			}
		);
		$this->assertSame( 'fix_undone', Repairs::restore( 1 ) );
		$this->assertSame( array( 'fix_busy', self::SHELL, 1 ), $second );
		$this->assertFileDoesNotExist( ABSPATH . self::SHELL );
		$this->assertFileExists( Vault::dir() . '/' . $this->row()['vault_file'] );

		// The file is not lost: it can be put back when the site accepts it.
		$GLOBALS['th_site']['page'] = array( __CLASS__, 'healthy' );
		$this->assertSame( 'file_restored', Repairs::restore( 1 ) );
		$this->assertSame( self::CODE, file_get_contents( ABSPATH . self::SHELL ) );
	}

	public function test_two_changes_of_the_same_finding() {
		$gone   = function () {
			return ! file_exists( ABSPATH . self::SHELL );
		};
		$second = '';
		$this->during_the_check(
			$gone,
			function () use ( &$second ) {
				$second = Repairs::fix( 5, Repairs::QUARANTINE, 1 );
				Repairs::settle();
			},
			array( __CLASS__, 'healthy' )
		);
		$this->assertSame( 'file_quarantined', $this->fix( self::SHELL, Repairs::QUARANTINE ) );
		$this->assertSame( 'fix_busy', $second );

		$GLOBALS['wpdb']->finding['status'] = 'resolved';
		$this->assertSame( 'finding_missing', Repairs::fix( 5, Repairs::QUARANTINE, 1 ) );
	}

	public function test_the_lock_expires_and_cannot_be_held_twice() {
		$first  = new Lock( 'files', 60 );
		$second = new Lock( 'files', 60 );
		$this->assertTrue( $first->take() );
		$this->assertFalse( $second->take() );
		$this->assertFalse( $second->renew() );
		$second->release();
		$this->assertTrue( $first->renew(), 'only the owner can release it' );

		$GLOBALS['wpdb']->locks['towerhound_lock_files'] = ( time() - 1 ) . substr( $GLOBALS['wpdb']->locks['towerhound_lock_files'], 10 );
		$this->assertTrue( $second->take(), 'the owner was killed' );
		$this->assertFalse( $first->renew() );
		$first->release();
		$this->assertCount( 1, $GLOBALS['wpdb']->locks );
		$second->release();
		$this->assertCount( 0, $GLOBALS['wpdb']->locks );
	}

	public function test_a_request_that_lost_the_lock_changes_nothing() {
		$GLOBALS['th_site']['page'] = function ( $page ) {
			$GLOBALS['wpdb']->locks['towerhound_lock_files'] = ( time() + 99 ) . '|other';
			return self::healthy( $page );
		};
		$GLOBALS['wpdb']->finding   = array( 'id' => 5, 'path' => self::SHELL, 'rule_id' => 'x', 'status' => 'open' );
		$this->assertSame( 'fix_busy', Repairs::fix( 5, Repairs::QUARANTINE, 1 ) );
		$this->assertCount( 1, $GLOBALS['wpdb']->locks );
		$this->assert_untouched();
	}

	public function test_the_copy_stays_when_the_renamed_file_disappears() {
		$gone = function () {
			return ! file_exists( ABSPATH . self::SHELL );
		};
		$this->during_the_check(
			$gone,
			function () {
				array_map( 'unlink', glob( dirname( ABSPATH . self::SHELL ) . '/.towerhound-*' ) );
			},
			function ( $page ) use ( $gone ) {
				return 'home' === $page && $gone() ? array( 500, '' ) : self::healthy( $page );
			}
		);
		$this->assertSame( 'undo_failed', $this->fix( self::SHELL, Repairs::QUARANTINE ) );
		$this->assertSame( 'file_restored', Repairs::restore( 1 ) );
		$this->assertSame( self::CODE, file_get_contents( ABSPATH . self::SHELL ) );
	}

	public function test_taking_back_does_not_delete_a_file_of_someone_else() {
		$this->fix( self::SHELL, Repairs::QUARANTINE );
		$exists = function () {
			return file_exists( ABSPATH . self::SHELL );
		};
		$this->during_the_check(
			$exists,
			function () {
				$this->put( self::SHELL, 'deployed' );
			},
			function ( $page ) use ( $exists ) {
				return 'home' === $page && $exists() ? array( 500, '' ) : self::healthy( $page );
			}
		);
		$this->assertSame( 'fix_undone', Repairs::restore( 1 ) );
		$this->assertSame( 'deployed', file_get_contents( ABSPATH . self::SHELL ) );
		$this->assertFileExists( Vault::dir() . '/' . $this->row()['vault_file'] );
	}

	public function restored_file_changes() {
		return array(
			'deleted' => array( null ),
			'changed' => array( 'deployed' ),
		);
	}

	/**
	 * @dataProvider restored_file_changes
	 */
	public function test_the_copy_stays_when_the_restored_file_is_not_there_in_the_end( $content ) {
		$this->fix( self::SHELL, Repairs::QUARANTINE );
		$this->during_the_check(
			function () {
				return file_exists( ABSPATH . self::SHELL );
			},
			function () use ( $content ) {
				unlink( ABSPATH . self::SHELL );
				if ( null !== $content ) {
					$this->put( self::SHELL, $content );
				}
			},
			array( __CLASS__, 'healthy' )
		);
		$this->assertSame( 'file_gone', Repairs::restore( 1 ) );
		$this->assertFileExists( Vault::dir() . '/' . $this->row()['vault_file'] );
		$this->assertSame( null !== $content, file_exists( ABSPATH . self::SHELL ) );
	}

	public function test_a_file_that_appears_before_the_restore_is_not_overwritten() {
		$this->fix( self::SHELL, Repairs::QUARANTINE );
		$GLOBALS['th_site']['page'] = function ( $page ) {
			$this->put( self::SHELL, 'deployed' );
			return self::healthy( $page );
		};
		$this->assertSame( 'file_changed', Repairs::restore( 1 ) );
		$this->assertSame( 'deployed', file_get_contents( ABSPATH . self::SHELL ) );
		$this->assertSame( array( '.', '..', 'shell.php' ), scandir( dirname( ABSPATH . self::SHELL ) ) );
		$this->assertCount( 1, $GLOBALS['wpdb']->rows );
	}

	/**
	 * States that a killed request can leave behind when it replaces a file.
	 *
	 * @return array[] {content in the place of the file or null, whether the renamed file is there, content afterwards,
	 *                 whether the copy is kept}
	 */
	public function interrupted_replacements() {
		return array(
			'before the first step' => array( self::CODE, false, self::CODE, false ),
			'between the steps'     => array( null, true, self::CODE, false ),
			'before the check'      => array( 'original', true, self::CODE, false ),
			'at the very end'       => array( 'original', false, 'original', true ),
			'and updated since'     => array( 'updated', true, 'updated', true ),
		);
	}

	/**
	 * @dataProvider interrupted_replacements
	 */
	public function test_an_interrupted_replacement_never_leaves_a_gap( $there, $has_aside, $after, $keeps_copy ) {
		$path = 'wp-includes/th-test.php';
		$this->core( $path, 'original' );
		$this->put( $path, self::CODE );
		$this->fix( $path, Repairs::REPLACE );
		$aside = SafeFile::beside( ABSPATH . $path );
		unlink( ABSPATH . $path );
		if ( null !== $there ) {
			$this->put( $path, $there );
		}
		if ( $has_aside ) {
			file_put_contents( $aside, self::CODE );
		}
		$GLOBALS['wpdb']->rows[1]['aside']      = basename( $aside );
		$GLOBALS['wpdb']->rows[1]['created_at'] = (string) ( time() - Repairs::TIMEOUT - 1 );
		Repairs::settle();
		clearstatcache();
		$this->assertSame( $after, file_get_contents( ABSPATH . $path ) );
		$this->assertSame( array( '.', '..', 'th-test.php' ), scandir( ABSPATH . 'wp-includes' ) );
		$this->assertCount( $keeps_copy ? 1 : 0, $GLOBALS['wpdb']->rows );
		$this->assertCount( $keeps_copy ? 1 : 0, glob( Vault::dir() . '/*.quarantine' ) );
		$this->assertSame( array(), $GLOBALS['wpdb']->locks );
	}

	public function test_the_file_comes_back_when_php_stops_during_the_check() {
		$script = $this->site . '/stop.php';
		$setup  = '<?php require ' . var_export( dirname( __DIR__ ) . '/bootstrap.php', true ) . '; require ' . var_export( dirname( __DIR__ ) . '/repair-stubs.php', true ) . ';
			$GLOBALS["th_options"] = array();
			$GLOBALS["wpdb"]       = new TowerHound_Table_Database();
			$GLOBALS["th_site"]    = array( "transients" => array(), "page" => function ( $page ) {
				clearstatcache();
				if ( ! file_exists( ABSPATH . "' . self::SHELL . '" ) ) {
					echo "moved";
					missing_function(); // Fatal error.
				}
				return array( 200, "<div id=\"th-main\"></html>" );
			} );
			$GLOBALS["wpdb"]->finding = array( "id" => 5, "path" => "' . self::SHELL . '", "rule_id" => "x", "status" => "open" );
			register_shutdown_function( function () {
				register_shutdown_function( function () {
					echo count( $GLOBALS["wpdb"]->locks );
				} );
			} );
			TowerHound\Repair\Repairs::fix( 5, "quarantine", 1 );
			echo "finished";';
		file_put_contents( $script, $setup );
		$output = (string) shell_exec( escapeshellarg( PHP_BINARY ) . ' -d display_errors=0 -d log_errors=0 -d sys_temp_dir=' . escapeshellarg( sys_get_temp_dir() ) . ' ' . escapeshellarg( $script ) );
		$this->assertSame( 'moved0', $output, 'the lock is given back, too' );
		clearstatcache();
		$this->assertSame( array( '.', '..', 'shell.php' ), scandir( dirname( ABSPATH . self::SHELL ) ) );
		$this->assertSame( self::CODE, file_get_contents( ABSPATH . self::SHELL ) );
		$this->assertSame( 1700000000, filemtime( ABSPATH . self::SHELL ) );
	}

	/* ---- OPcache ---- */

	public function opcache_settings() {
		return array(
			'off'                => array( array( 'opcache.enable' => '0' ), false, 'file_quarantined', 0 ),
			'can be cleared'     => array( array( 'opcache.validate_timestamps' => '0' ), true, 'file_quarantined', 0 ),
			'restricted'         => array( array( 'opcache.revalidate_freq' => '2' ), false, 'file_quarantined', 3 ),
			'function disabled'  => array( array( 'opcache.revalidate_freq' => '60' ), null, 'file_quarantined', 61 ),
			'looks too seldom'   => array( array( 'opcache.revalidate_freq' => '61' ), false, 'fix_cached', 0 ),
			'never looks'        => array( array( 'opcache.validate_timestamps' => '0' ), false, 'fix_cached', 0 ),
			'never, no function' => array( array( 'opcache.validate_timestamps' => 'Off' ), null, 'fix_cached', 0 ),
		);
	}

	/**
	 * @dataProvider opcache_settings
	 */
	public function test_the_check_waits_until_opcache_has_seen_the_change( $settings, $clears, $code, $seconds ) {
		require_once dirname( __DIR__ ) . '/opcache-stubs.php';
		$GLOBALS['th_opcache'] = array(
			'ini'    => $settings + array(
				'opcache.enable'              => '1',
				'opcache.enable_cli'          => '1',
				'opcache.validate_timestamps' => '1',
				'opcache.revalidate_freq'     => '2',
			),
			'clears' => $clears,
			'slept'  => 0,
		);
		$slept_at_check             = 0;
		$GLOBALS['th_site']['page'] = function ( $page ) use ( &$slept_at_check ) {
			clearstatcache();
			if ( ! file_exists( ABSPATH . self::SHELL ) ) {
				$slept_at_check = $slept_at_check ? $slept_at_check : $GLOBALS['th_opcache']['slept'];
			}
			return self::healthy( $page );
		};
		$this->assertSame( $code, $this->fix( self::SHELL, Repairs::QUARANTINE ) );
		$this->assertSame( $seconds, $slept_at_check );
		if ( 'fix_cached' === $code ) {
			$this->assert_untouched();
		}
	}

	/* ---- Replacing ---- */

	public function test_core_files_are_replaced_with_the_verified_original() {
		$this->core( 'wp-includes/th-test.php', 'original' );
		$this->put( 'wp-includes/th-test.php', self::CODE );
		chmod( ABSPATH . 'wp-includes/th-test.php', 0604 );
		$this->assertSame( 'file_replaced', $this->fix( 'wp-includes/th-test.php', Repairs::REPLACE ) );
		clearstatcache();
		$this->assertSame( 'original', file_get_contents( ABSPATH . 'wp-includes/th-test.php' ) );
		$this->assertSame( 0604, fileperms( ABSPATH . 'wp-includes/th-test.php' ) & 07777 );

		$this->assertSame( 'file_restored', Repairs::restore( 1 ) );
		$this->assertSame( self::CODE, file_get_contents( ABSPATH . 'wp-includes/th-test.php' ) );
		$this->assertSame( array( '.', '..', 'th-test.php' ), scandir( ABSPATH . 'wp-includes' ) );
	}

	public function test_a_replaced_file_that_changed_since_is_not_overwritten() {
		$this->core( 'wp-includes/th-test.php', 'original' );
		$this->put( 'wp-includes/th-test.php', self::CODE );
		$this->fix( 'wp-includes/th-test.php', Repairs::REPLACE );
		$this->put( 'wp-includes/th-test.php', 'updated' );
		$this->assertSame( 'restore_conflict', Repairs::restore( 1 ) );
		$this->assertSame( 'updated', file_get_contents( ABSPATH . 'wp-includes/th-test.php' ) );
	}

	public function test_a_download_that_does_not_match_the_checksum_is_refused() {
		$this->core( 'wp-includes/th-test.php', 'original' );
		$GLOBALS['th_site']['downloads'] = array_fill_keys( array_keys( $GLOBALS['th_site']['downloads'] ), 'tampered' );
		$this->put( 'wp-includes/th-test.php', self::CODE );
		$this->assertSame( 'original_failed', $this->fix( 'wp-includes/th-test.php', Repairs::REPLACE ) );
		$this->assertSame( self::CODE, file_get_contents( ABSPATH . 'wp-includes/th-test.php' ) );
		$this->assertSame( array( '.', '..', 'th-test.php' ), scandir( ABSPATH . 'wp-includes' ) );
	}

	public function test_files_without_an_original_are_not_replaced() {
		$this->core( 'wp-includes/th-test.php', 'original' );
		$this->put( 'wp-includes/added.php', self::CODE );
		$this->put( 'wp-content/plugins/paid/paid.php', "<?php\n/*\nPlugin Name: Paid\nVersion: 1.0\n*/" );
		$this->assertSame( 'original_none', $this->fix( 'wp-includes/added.php', Repairs::REPLACE ) );
		$this->assertSame( 'original_none', $this->fix( 'wp-content/plugins/paid/paid.php', Repairs::REPLACE ) );
		$this->assertSame( 'original_none', $this->fix( self::SHELL, Repairs::REPLACE ) );
		$this->assert_untouched();
	}

	public function test_plugin_files_are_replaced_only_when_it_is_really_that_plugin() {
		$tool   = 'wp-content/plugins/tool/';
		$header = "<?php\n/*\nPlugin Name: Tool\nVersion: 2.0\n*/\n" . str_repeat( '// code ', 40 );
		$zip    = new \ZipArchive();
		$zip->open( $this->site . '/tool.zip', \ZipArchive::CREATE );
		$zip->addFromString( 'tool/tool.php', $header );
		$zip->addFromString( 'tool/inc/a.php', 'original' );
		$zip->close();
		$GLOBALS['th_site']['downloads']['https://downloads.wordpress.org/plugin/tool.2.0.zip'] = file_get_contents( $this->site . '/tool.zip' );
		$GLOBALS['th_site']['downloads']['https://downloads.wordpress.org/plugin-checksums/tool/2.0.json'] = json_encode(
			array(
				'files' => array(
					'tool.php'  => array( 'sha256' => hash( 'sha256', $header ) ),
					'inc/a.php' => array( 'sha256' => array( hash( 'sha256', 'older' ), hash( 'sha256', 'original' ) ) ),
				),
			)
		);
		$this->put( $tool . 'inc/a.php', self::CODE );

		$this->put( $tool . 'tool.php', $header . '// made for this site' );
		$this->assertSame( 'original_none', $this->fix( $tool . 'inc/a.php', Repairs::REPLACE ) );
		$this->assertSame( self::CODE, file_get_contents( ABSPATH . $tool . 'inc/a.php' ) );

		$this->put( $tool . 'tool.php', $header );
		$this->assertSame( 'file_replaced', $this->fix( $tool . 'inc/a.php', Repairs::REPLACE ) );
		$this->assertSame( 'original', file_get_contents( ABSPATH . $tool . 'inc/a.php' ) );
	}

	public function single_file_plugins() {
		return array(
			'same plugin'       => array( 'Name: Rules', 'Author: Someone', 'file_replaced' ),
			'other author'      => array( 'Name: Rules', 'Author: Agency', 'original_none' ),
			'other name'        => array( 'Name: Agency Rules', 'Author: Someone', 'original_none' ),
			'no author'         => array( 'Name: Rules', '', 'original_none' ),
			'download failed'   => array( 'Name: Rules', 'Author: Someone', 'original_failed' ),
			'nobody has a name' => array( 'Name: Rules', '', 'original_none', '' ),
		);
	}

	/**
	 * @dataProvider single_file_plugins
	 */
	public function test_a_plugin_of_one_file_is_recognized_by_its_header( $name, $author, $code, $public_author = 'Author: Someone' ) {
		$path   = 'wp-content/plugins/rules/rules.php';
		$public = "<?php\n/*\nPlugin Name: Rules\nVersion: 1.0\n$public_author\n*/\n" . str_repeat( '// public ', 40 );
		$mine   = "<?php\n/*\nPlugin $name\nVersion: 1.0\n$author\n*/\n" . self::CODE;
		$zip    = new \ZipArchive();
		$zip->open( $this->site . '/rules.zip', \ZipArchive::CREATE );
		$zip->addFromString( 'rules/rules.php', $public );
		$zip->close();
		if ( 'original_failed' !== $code ) {
			$GLOBALS['th_site']['downloads']['https://downloads.wordpress.org/plugin/rules.1.0.zip'] = file_get_contents( $this->site . '/rules.zip' );
		}
		$GLOBALS['th_site']['downloads']['https://downloads.wordpress.org/plugin-checksums/rules/1.0.json'] = json_encode( array( 'files' => array( 'rules.php' => array( 'sha256' => hash( 'sha256', $public ) ) ) ) );
		$this->put( $path, $mine );
		$this->assertSame( $code, $this->fix( $path, Repairs::REPLACE ) );
		$this->assertSame( 'file_replaced' === $code ? $public : $mine, file_get_contents( ABSPATH . $path ) );
	}

	public function test_one_file_of_a_package_can_be_read() {
		$file = $this->site . '/package.zip';
		$zip  = new \ZipArchive();
		$zip->open( $file, \ZipArchive::CREATE );
		$zip->addFromString( 'tool/inc/a.php', 'original' );
		$zip->close();
		$this->assertSame( 'original', \TowerHound\Scanner\PackageChecksums::read_zip( $file, 'tool/inc/a.php', 100 ) );
		$this->assertNull( \TowerHound\Scanner\PackageChecksums::read_zip( $file, 'tool/inc/a.php', 7 ) );
		$this->assertNull( \TowerHound\Scanner\PackageChecksums::read_zip( $file, 'tool/b.php', 100 ) );
	}

	/* ---- Paths ---- */

	public function escapes() {
		return array(
			array( '../etc/passwd' ),
			array( 'wp-content/../../etc/passwd' ),
			array( 'wp-content/uploads/../uploads/2026/shell.php' ),
			array( '/wp-content/uploads/2026/shell.php' ),
			array( './wp-content/uploads/2026/shell.php' ),
			array( "wp-content/uploads/2026/shell.php\0.jpg" ),
			array( '/etc/passwd' ),
			array( '' ),
			array( '..' ),
			array( 'wp-content/uploads/2026' ),
		);
	}

	/**
	 * @dataProvider escapes
	 */
	public function test_paths_that_leave_the_site_are_refused( $path ) {
		$this->assertSame( 'file_unsafe', $this->fix( $path, Repairs::QUARANTINE ) );
		$this->assert_untouched();
	}

	public function test_a_note_with_a_bad_path_is_not_restored() {
		$this->fix( self::SHELL, Repairs::QUARANTINE );
		$GLOBALS['wpdb']->rows[1]['path'] = 'wp-content/../../th-escaped.php';
		$this->assertSame( 'file_unsafe', Repairs::restore( 1 ) );
		$this->assertFileDoesNotExist( dirname( ABSPATH ) . '/th-escaped.php' );
	}

	public function test_symbolic_links_are_refused() {
		$this->put( 'outside/secret.php', self::CODE );
		symlink( ABSPATH . self::SHELL, $this->site . '/wp-content/link.php' );
		symlink( $this->site . '/outside', $this->site . '/wp-content/linked' );
		$this->assertSame( 'file_link', $this->fix( 'wp-content/link.php', Repairs::QUARANTINE ) );
		$this->assertSame( 'file_link', $this->fix( 'wp-content/linked/secret.php', Repairs::QUARANTINE ) );
		$this->assertFileExists( $this->site . '/outside/secret.php' );
		$this->assert_untouched();
	}

	public function test_restoring_does_not_follow_a_link_that_was_put_there_since() {
		$this->fix( self::SHELL, Repairs::QUARANTINE );
		$this->put( 'target.php', 'target' );
		symlink( $this->site . '/target.php', ABSPATH . self::SHELL );
		$this->assertSame( 'file_link', Repairs::restore( 1 ) );
		unlink( ABSPATH . self::SHELL );
		rmdir( dirname( ABSPATH . self::SHELL ) );
		$this->assertSame( 'restore_no_dir', Repairs::restore( 1 ) );
		mkdir( $this->site . '/elsewhere' );
		symlink( $this->site . '/elsewhere', dirname( ABSPATH . self::SHELL ) );
		$this->assertSame( 'file_link', Repairs::restore( 1 ) );
		$this->assertSame( 'target', file_get_contents( $this->site . '/target.php' ) );
		$this->assertSame( array( '.', '..' ), scandir( $this->site . '/elsewhere' ) );
	}

	public function test_missing_permissions_are_reported_and_nothing_changes() {
		if ( 0 === posix_geteuid() ) {
			$this->markTestSkipped( 'root may write everywhere' );
		}
		$dir = dirname( ABSPATH . self::SHELL );
		chmod( $dir, 0555 );
		$this->assertSame( 'file_readonly', $this->fix( self::SHELL, Repairs::QUARANTINE ) );
		chmod( $dir, 0755 );
		chmod( ABSPATH . self::SHELL, 0000 );
		$this->assertSame( 'file_unreadable', $this->fix( self::SHELL, Repairs::QUARANTINE ) );
		chmod( ABSPATH . self::SHELL, 0640 );
		$this->assert_untouched();

		// A file that is only write-protected itself can be moved. Malware likes to do that.
		chmod( ABSPATH . self::SHELL, 0444 );
		$this->assertSame( 'file_quarantined', $this->fix( self::SHELL, Repairs::QUARANTINE ) );
		Repairs::restore( 1 );
		clearstatcache();
		$this->assertSame( 0444, fileperms( ABSPATH . self::SHELL ) & 07777 );
	}

	public function test_an_uploads_folder_without_write_permission_stops_everything() {
		if ( 0 === posix_geteuid() ) {
			$this->markTestSkipped( 'root may write everywhere' );
		}
		chmod( $this->site . '/wp-content/uploads', 0555 );
		$result = $this->fix( self::SHELL, Repairs::QUARANTINE );
		chmod( $this->site . '/wp-content/uploads', 0755 );
		$this->assertSame( 'vault_failed', $result );
		$this->assert_untouched();
	}

	public function test_files_that_must_not_be_moved() {
		$this->put( 'wp-content/plugins/towerhound/src/a.php', self::CODE );
		$this->assertSame( 'file_own', $this->fix( 'wp-content/plugins/towerhound/src/a.php', Repairs::QUARANTINE ) );
		$this->assertSame( 'file_config', $this->fix( 'wp-config.php', Repairs::QUARANTINE ) );
		$this->fix( self::SHELL, Repairs::QUARANTINE );
		$stored = substr( Vault::dir(), strlen( ABSPATH ) ) . '/' . $this->row()['vault_file'];
		$this->assertSame( 'file_own', $this->fix( $stored, Repairs::QUARANTINE ) );
	}

	public function test_sites_that_forbid_file_changes_are_respected() {
		define( 'DISALLOW_FILE_MODS', true );
		$this->assertSame( 'file_mods', $this->fix( self::SHELL, Repairs::QUARANTINE ) );
		$this->assert_untouched();
	}

	/* ---- Password ---- */

	public function test_the_password_is_asked_once_per_login() {
		$this->assertSame( 'password_wrong', Confirm::check() );
		$_POST['password'] = 'wrong';
		$this->assertSame( 'password_wrong', Confirm::check() );
		$_POST['password'] = 'right';
		$this->assertSame( '', Confirm::check() );
		$_POST = array();
		$this->assertSame( '', Confirm::check(), 'remembered' );
		$GLOBALS['th_site']['session'] = 'token-2';
		$this->assertSame( 'password_wrong', Confirm::check(), 'another login' );
		$_POST['password']             = 'right';
		$GLOBALS['th_site']['session'] = '';
		$this->assertSame( '', Confirm::check() );
		$this->assertTrue( Confirm::is_needed(), 'nothing to remember it by' );
	}

	public function test_guessing_is_stopped() {
		$_POST['password'] = 'wrong';
		for ( $i = 0; $i < Confirm::MAX_TRIES; $i++ ) {
			$this->assertSame( 'password_wrong', Confirm::check() );
		}
		$_POST['password'] = 'right';
		$this->assertSame( 'password_wait', Confirm::check() );
	}

	public function test_the_confirmation_and_the_tries_expire() {
		$_POST['password'] = 'wrong';
		for ( $i = 0; $i <= Confirm::MAX_TRIES; $i++ ) {
			$code = Confirm::check();
		}
		$this->assertSame( 'password_wait', $code );
		$this->let_time_pass();
		$_POST['password'] = 'right';
		$this->assertSame( '', Confirm::check() );
		$this->assertFalse( Confirm::is_needed() );
		$this->assertCount( 1, $GLOBALS['wpdb']->store, 'the tries are forgotten' );
		$this->let_time_pass();
		$this->assertTrue( Confirm::is_needed() );
	}

	private function let_time_pass() {
		foreach ( $GLOBALS['wpdb']->store as $name => $row ) {
			$GLOBALS['wpdb']->store[ $name ]['expires_at'] = time();
		}
	}

	public function test_no_password_is_accepted_when_tries_cannot_be_counted() {
		$GLOBALS['wpdb']->refuses = true;
		$_POST['password']        = 'right';
		$this->assertSame( 'password_wait', Confirm::check() );
	}

	public function test_passwords_with_quotes_are_accepted_in_both_forms_that_wordpress_stores() {
		$_POST['password'] = 'it\\\'s';
		foreach ( array( "it's", 'it\\\'s' ) as $stored ) {
			$GLOBALS['wpdb']->store         = array();
			$GLOBALS['th_site']['password'] = $stored;
			$this->assertSame( '', Confirm::check() );
		}
	}

	public function test_uninstalling_deletes_the_vault() {
		$this->fix( self::SHELL, Repairs::QUARANTINE );
		$parent = dirname( Vault::dir() );
		Vault::destroy();
		$this->assertDirectoryDoesNotExist( $parent );
		$this->assertSame( '', Vault::dir() );
	}

	/* ---- Helpers ---- */

	private function fix( $path, $kind, $user_id = 1, $expected = '' ) {
		$GLOBALS['wpdb']->finding = array(
			'id'           => 5,
			'path'         => $path,
			'path_hash'    => md5( $path ),
			'rule_id'      => 'test.signature',
			'category'     => 'file',
			'last_scan_id' => 1,
			'status'       => 'open',
			'sha256'       => '',
			'original'     => 0,
		);
		$code                     = Repairs::fix( 5, $kind, $user_id, $expected );
		$this->assertSame( array(), $GLOBALS['wpdb']->locks, 'the lock is given back' );
		return $code;
	}

	private function row() {
		return end( $GLOBALS['wpdb']->rows );
	}

	private function put( $path, $content ) {
		$abs = ABSPATH . $path;
		if ( ! is_dir( dirname( $abs ) ) ) {
			mkdir( dirname( $abs ), 0755, true );
		}
		file_put_contents( $abs, $content );
	}

	private function core( $path, $content ) {
		$GLOBALS['th_site']['transients'][ \TowerHound\Scanner\CoreChecksums::CACHE_PREFIX . md5( '7.2|en_US' ) ] = array( $path => md5( $content ) );
		$GLOBALS['th_site']['downloads'][ 'https://core.svn.wordpress.org/tags/7.2/' . $path ] = $content;
	}

	private function assert_untouched() {
		clearstatcache();
		$this->assertSame( self::CODE, file_get_contents( ABSPATH . self::SHELL ) );
		$this->assertSame( 0640, fileperms( ABSPATH . self::SHELL ) & 07777 );
		$this->assertSame( 1700000000, filemtime( ABSPATH . self::SHELL ) );
		$this->assertSame( array( '.', '..', 'shell.php' ), scandir( dirname( ABSPATH . self::SHELL ) ) );
		$this->assertSame( array(), $GLOBALS['wpdb']->rows );
		$this->assertSame( array(), '' === Vault::dir() ? array() : glob( Vault::dir() . '/*.quarantine' ) );
	}

	private function clean( $dir ) {
		if ( is_link( $dir ) || is_file( $dir ) ) {
			unlink( $dir );
		} elseif ( is_dir( $dir ) ) {
			foreach ( array_diff( scandir( $dir ), array( '.', '..' ) ) as $name ) {
				$this->clean( "$dir/$name" );
			}
			rmdir( $dir );
		}
	}
}
