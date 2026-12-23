<?php
/**
 * Path tests.
 *
 * @package TowerHound
 */

use PHPUnit\Framework\TestCase;
use TowerHound\Scanner\ChangeGroups;
use TowerHound\Support\Paths;

/**
 * Stored paths are resolved on Linux and Windows.
 */
final class PathsTest extends TestCase {

	public function test_relative_paths_are_below_the_root() {
		foreach ( array( true, false ) as $windows ) {
			$this->assertSame( Paths::root() . 'wp-content/a.php', Paths::abs( 'wp-content/a.php', $windows ) );
			$this->assertSame( Paths::root(), Paths::abs( '', $windows ) );
			$this->assertSame( '/srv/content/a.php', Paths::abs( '/srv/content/a.php', $windows ) );
		}
	}

	public function test_drive_letter_is_absolute_on_windows() {
		$this->assertSame( 'D:/content/plugins/a.php', Paths::abs( 'D:/content/plugins/a.php', true ) );
		$this->assertSame( 'd:/content', Paths::abs( 'd:/content', true ) );
		$this->assertSame( '//server/share/content', Paths::abs( '//server/share/content', true ) );
		$this->assertFalse( Paths::is_absolute( 'wp-content/D:/a.php', true ) );
		$this->assertFalse( Paths::is_absolute( 'DD:/a.php', true ) );
	}

	public function test_external_windows_content_directory_survives_the_round_trip() {
		$stored = Paths::rel( 'D:\\sites\\content\\plugins\\a.php' );
		$this->assertSame( 'D:/sites/content/plugins/a.php', $stored );
		$this->assertSame( $stored, Paths::abs( $stored, true ) );
	}

	public function test_directory_named_like_a_drive_is_scanned_on_linux() {
		$this->assertSame( Paths::root() . 'C:/shell.php', Paths::abs( 'C:/shell.php', false ) );
	}

	public function test_changes_outside_the_root_are_grouped_by_full_folder() {
		$this->assertSame( '/srv/content/plugins/a/', ChangeGroups::folder( '/srv/content/plugins/a/a.php' ) );
		$this->assertSame( 'wp-content/plugins/a/', ChangeGroups::folder( 'wp-content/plugins/a/inc/a.php' ) );
	}
}
