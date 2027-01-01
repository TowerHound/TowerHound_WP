<?php

namespace TowerHound\Tests;

use PHPUnit\Framework\TestCase;
use TowerHound\Admin\Finder;
use TowerHound\Admin\Ui;
use TowerHound\Scanner\ChangeGroups;
use TowerHound\Scanner\Origin;
use TowerHound\Scanner\Progress;
use TowerHound\Scanner\Scans;

/**
 * Pure helpers behind the scan screens.
 */
final class ScanReportTest extends TestCase {

	private function scan( array $fields ) {
		return $fields + array(
			'status'        => 'running',
			'stage'         => 'inventory',
			'state'         => array(),
			'progress'      => array(),
			'files_indexed' => 0,
			'files_scanned' => 0,
			'findings_new'  => 0,
		);
	}

	public function test_progress_never_goes_back() {
		$steps = array(
			$this->scan( array() ),
			$this->scan( array( 'files_indexed' => 500, 'state' => array( 'expected' => 1000 ) ) ),
			$this->scan( array( 'files_indexed' => 5000, 'state' => array( 'expected' => 1000 ) ) ),
			$this->scan( array( 'stage' => 'integrity' ) ),
			$this->scan( array( 'stage' => 'packages' ) ),
			$this->scan( array( 'stage' => 'packages', 'state' => array( 'pkg_queue' => array( array(), array(), array() ), 'pkg_pos' => 1 ) ) ),
			$this->scan( array( 'stage' => 'known' ) ),
			$this->scan( array( 'stage' => 'signatures', 'state' => array( 'sig_total' => 10 ) ) ),
			$this->scan( array( 'stage' => 'signatures', 'state' => array( 'sig_total' => 10 ), 'files_scanned' => 5 ) ),
			$this->scan( array( 'stage' => 'signatures', 'state' => array( 'sig_total' => 0 ) ) ),
			$this->scan( array( 'stage' => 'compare' ) ),
		);
		$this->assertSame( array( 0, 20, 40, 40, 45, 50, 60, 62, 78, 62, 95 ), array_map( array( Progress::class, 'percent' ), $steps ) );
		$this->assertSame( 100, Progress::percent( $this->scan( array( 'status' => 'completed', 'stage' => 'done' ) ) ) );
	}

	public function test_progress_moves_without_an_earlier_scan() {
		$few  = Progress::percent( $this->scan( array( 'files_indexed' => 5000 ) ) );
		$many = Progress::percent( $this->scan( array( 'files_indexed' => 900000 ) ) );
		$this->assertGreaterThan( 0, $few );
		$this->assertGreaterThan( $few, $many );
		$this->assertLessThan( 40, $many );
	}

	public function test_counter_uses_the_live_value() {
		$this->assertSame( 7, Progress::counter( $this->scan( array( 'files_scanned' => 3, 'progress' => array( 'files_scanned' => 7 ) ) ), 'files_scanned' ) );
		$this->assertSame( 9, Progress::counter( $this->scan( array( 'files_scanned' => 9, 'progress' => array( 'files_scanned' => 7 ) ) ), 'files_scanned' ) );
	}

	/**
	 * @dataProvider merges
	 */
	public function test_changes_of_a_stopped_scan_are_merged( $first, $second, $expected ) {
		$this->assertSame( $expected, Scans::merged_type( $first, $second ) );
	}

	public function merges() {
		return array(
			array( 'added', 'modified', 'added' ),
			array( 'added', 'deleted', '' ),
			array( 'modified', 'modified', 'modified' ),
			array( 'modified', 'deleted', 'deleted' ),
			array( 'deleted', 'added', 'modified' ),
		);
	}

	public function test_folders_with_code_come_first() {
		$groups = new ChangeGroups( 2 );
		for ( $i = 1; $i <= 9; $i++ ) {
			$groups->add( $i, "media/videos/lesson-$i.mp4", 'added' );
		}
		$groups->add( 20, 'wp-content/plugins/shop/readme.txt', 'modified' );
		$groups->add( 21, 'wp-content/plugins/shop/includes/cart.php', 'modified' );
		$groups->add( 22, 'wp-content/plugins/shop/old.css', 'deleted' );
		$all = $groups->all();
		$this->assertSame( array( 'wp-content/plugins/shop/', 'media/videos/' ), array_column( $all, 'folder' ) );
		$this->assertSame( 21, $all[0]['rows'][0], 'code files come first inside a folder' );
		$this->assertSame( array( 2, 1, 3 ), array( $all[0]['modified'], $all[0]['deleted'], $all[0]['total'] ) );
		$this->assertCount( 2, $all[1]['rows'] );
		$this->assertSame( 9, $all[1]['added'] );
	}

	/**
	 * @dataProvider folders
	 */
	public function test_folder_of_a_path( $path, $folder ) {
		$this->assertSame( $folder, ChangeGroups::folder( $path ) );
	}

	public function folders() {
		return array(
			array( 'index.php', '' ),
			array( 'wp-admin/css/colors/blue/colors.css', 'wp-admin/' ),
			array( 'wp-content/plugins/shop/a/b/c.php', 'wp-content/plugins/shop/' ),
			array( 'media/course-videos/lesson.mp4', 'media/course-videos/' ),
			array( '/srv/content/plugins/shop/a.php', '/srv/content/plugins/shop/' ),
		);
	}

	public function test_origin_of_a_file() {
		$plugins = array( 'shop' => 'My Shop' );
		$themes  = array( 'green' => 'Green' );
		$this->assertSame( array( 'type' => 'plugin', 'name' => 'My Shop' ), Origin::guess( 'wp-content/plugins/shop/x/y.php', $plugins, $themes ) );
		$this->assertSame( array( 'type' => 'theme', 'name' => 'Green' ), Origin::guess( 'wp-content/themes/green/f.php', $plugins, $themes ) );
		$this->assertSame( array( 'type' => 'data', 'name' => 'WP Staging' ), Origin::guess( 'wp-content/uploads/wp-staging/a.php', $plugins, $themes ) );
		$this->assertNull( Origin::guess( 'wp-content/uploads/2026/12/a.php', $plugins, $themes ) );
		$this->assertNull( Origin::guess( 'wp-content/plugins/unknown/a.php', $plugins, $themes ) );
		$this->assertNull( Origin::guess( 'shop.php', $plugins, $themes ) );
	}

	public function test_finder_needs_every_word_and_prefers_titles() {
		$entry = function ( $title, $text, $words ) {
			return array( 'title' => $title, 'text' => $text, 'words' => $words );
		};
		$found = Finder::pick(
			array(
				$entry( 'Lockout duration', 'Firewall, Logins', 'minutes' ),
				$entry( 'Automatic scan', 'Settings, Scanning', 'cron' ),
				$entry( 'Login protection', 'Firewall, Logins', 'password' ),
			),
			'LOGIN'
		);
		$this->assertSame( array( 'Login protection', 'Lockout duration' ), array_column( $found, 'title' ) );
		$this->assertArrayNotHasKey( 'words', $found[0] );
		$this->assertCount( 1, Finder::pick( array( $entry( 'Login protection', '', 'password' ) ), 'password login' ) );
		$this->assertCount( 0, Finder::pick( array( $entry( 'Login protection', '', 'password' ) ), 'login zebra' ) );
	}
	/** The script copies the icon of a result from the page. One that is not there stops it, and the search finds nothing. */
	public function test_the_page_has_every_icon_of_the_search() {
		preg_match_all( "/'icon'\s*=> '([a-z]+)'/", file_get_contents( dirname( __DIR__, 2 ) . '/src/Admin/Finder.php' ), $used );
		$this->assertGreaterThan( 5, count( $used[1] ) );
		$this->assertSame( array(), array_diff( $used[1], Finder::ICONS ) );
		$this->assertSame( array(), array_diff( Finder::ICONS, array_keys( Ui::ICONS ) ) );
	}

}
