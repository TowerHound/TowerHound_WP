<?php
/**
 * Quarantine, replacement by the original, and restoring.
 *
 * @package TowerHound
 */

namespace TowerHound\Repair;

use TowerHound\Scanner\Findings;
use TowerHound\Scanner\ScanRunner;
use TowerHound\Support\Paths;
use TowerHound\Support\Schema;

defined( 'ABSPATH' ) || exit;

// phpcs:disable WordPress.DB.DirectDatabaseQuery -- own table, no WordPress API exists for it.
// phpcs:disable WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- table names come from Schema::table().
// phpcs:disable WordPress.WP.AlternativeFunctions -- renaming is atomic, WP_Filesystem is not.
// phpcs:disable WordPress.PHP.NoSilencedErrors -- every result is checked.

/**
 * Changes files of the site. Only ever called for an action of a user who confirmed it with the password.
 *
 * Every change works the same way: a copy goes to the vault and is checked, the current file is renamed, the new one
 * takes its place, and the site is opened. If a page that worked before does not work any more, the renamed file gets
 * its name back. It is the same file, so content, permissions, times and owner are what they were.
 *
 * All methods answer with a notice code of Admin\Actions::messages().
 */
final class Repairs {

	const QUARANTINE = 'quarantine';
	const REPLACE    = 'replace';

	/**
	 * Seconds after which a change that has not finished counts as interrupted.
	 */
	const TIMEOUT = 600;

	/**
	 * How to take back the change that is being made: {path of the file, path of the renamed file or empty, path of the
	 * new file or empty}.
	 *
	 * @var string[]|null
	 */
	private static $undo = null;

	/**
	 * Why a file cannot be changed.
	 *
	 * @param string $path       Stored path.
	 * @param bool   $must_exist Whether there has to be a file.
	 * @return string Notice code, empty when it can be changed.
	 */
	public static function refusal( $path, $must_exist = true ) {
		if ( defined( 'DISALLOW_FILE_MODS' ) && DISALLOW_FILE_MODS ) {
			return 'file_mods';
		}
		if ( 'wp-config.php' === $path ) {
			return 'file_config'; // Without it, WordPress offers its setup to every visitor.
		}
		$abs = Paths::abs( $path );
		foreach ( array_filter( array( wp_normalize_path( TOWERHOUND_DIR ), Vault::dir() ) ) as $own ) {
			if ( 0 === strpos( $abs, trailingslashit( $own ) ) ) {
				return 'file_own';
			}
		}
		$problem = SafeFile::problem( $path, $must_exist );
		return '' === $problem ? '' : 'file_' . $problem;
	}

	/**
	 * Quarantines the file of a finding or replaces it with the original.
	 *
	 * @param array  $finding Finding.
	 * @param string $kind    QUARANTINE or REPLACE.
	 * @param int    $user_id User who asked for it.
	 * @return string Notice code.
	 */
	public static function fix( array $finding, $kind, $user_id ) {
		$path = $finding['path'];
		$code = self::refusal( $path );
		if ( '' !== $code ) {
			return $code;
		}
		$original = null;
		$content  = '';
		if ( self::REPLACE === $kind ) {
			$original = Originals::find( $path );
			if ( ! is_array( $original ) ) {
				return 'original_' . $original;
			}
			$content = Originals::download( $original );
			if ( null === $content ) {
				return 'original_failed';
			}
		}
		$before = Probe::run();
		if ( null === $before ) {
			return 'fix_unchecked';
		}

		$abs   = Paths::abs( $path );
		$aside = SafeFile::beside( $abs );
		$new   = '';
		$copy  = Vault::store( $abs );
		if ( ! $copy ) {
			return 'vault_failed';
		}
		if ( $original ) {
			$new  = SafeFile::beside( $abs );
			$code = ! SafeFile::write( $new, $content ) || ! @chmod( $new, $copy['mode'] ) ? 'file_readonly' : ( Originals::is_original( $original, $new ) ? '' : 'original_failed' );
		}
		$id = '' === $code ? self::insert( $finding, $kind, $user_id, $copy, '' === $new ? '' : SafeFile::sha256( $new ), basename( $aside ) ) : 0;
		if ( ! $id ) {
			self::remove( $new );
			Vault::delete( $copy['vault_file'] );
			return '' === $code ? 'vault_failed' : $code;
		}

		$code = self::change( $abs, $aside, $new, $copy['sha256'], $before );
		if ( '' !== $code ) {
			if ( 'undo_failed' !== $code ) {
				self::forget( $id, $copy['vault_file'] );
			}
			return $code;
		}
		self::remove( $aside );
		self::finished( $id );
		if ( self::REPLACE === $kind ) {
			ScanRunner::recheck( $finding );
			return 'file_replaced';
		}
		Findings::resolve_deleted_path( $finding['path_hash'] );
		return 'file_quarantined';
	}

	/**
	 * Puts a file back as it was.
	 *
	 * This also works when the site cannot be checked, because it may be the way to repair it.
	 *
	 * @param int $id Row ID.
	 * @return string Notice code.
	 */
	public static function restore( $id ) {
		$row = self::get( $id );
		if ( ! $row ) {
			return 'restore_missing';
		}
		if ( '' !== $row['aside'] ) {
			return 'fix_busy';
		}
		$code = self::refusal( $row['path'], false );
		if ( '' !== $code ) {
			return 'file_missing' === $code ? 'restore_no_dir' : $code;
		}
		$abs     = Paths::abs( $row['path'] );
		$current = SafeFile::sha256( $abs );
		if ( file_exists( $abs ) && ( '' === $row['new_sha256'] || $current !== $row['new_sha256'] ) ) {
			return 'restore_conflict'; // Someone put another file there, for example an update of the plugin.
		}
		$new = SafeFile::beside( $abs );
		if ( ! Vault::extract( $row['vault_file'], $row['sha256'], $new ) ) {
			return 'restore_damaged';
		}
		if ( ! @chmod( $new, (int) $row['mode'] ) || ! @touch( $new, (int) $row['mtime'] ) ) {
			self::remove( $new );
			return 'file_readonly';
		}

		$before = Probe::run();
		$aside  = SafeFile::beside( $abs );
		$code   = self::change( $abs, $aside, $new, $current, $before );
		if ( '' !== $code ) {
			return $code;
		}
		self::remove( $aside );
		self::forget( $id, $row['vault_file'] );

		$finding = Findings::get( (int) $row['finding_id'] );
		if ( $finding && $finding['path'] === $row['path'] ) {
			Findings::set_status( (int) $finding['id'], 'open' );
			ScanRunner::recheck( $finding );
		}
		return null === $before ? 'restored_unchecked' : 'file_restored';
	}

	/**
	 * Puts a new file in the place of the current one and takes that back when the site suffers from it.
	 *
	 * @param string     $abs     Absolute path of the file.
	 * @param string     $aside   New name of the current file.
	 * @param string     $fresh   Absolute path of the new file, empty for none.
	 * @param string     $current SHA-256 of the current file, empty when there is none.
	 * @param int[]|null $before  State of the site, see Probe::run(). Null to not check it.
	 * @return string Notice code, empty when the change was made.
	 */
	private static function change( $abs, $aside, $fresh, $current, $before ) {
		ignore_user_abort( true );
		if ( function_exists( 'set_time_limit' ) ) {
			@set_time_limit( 300 ); // phpcs:ignore Squiz.PHP.DiscouragedFunctions.Discouraged -- being stopped half way would be worse.
		}
		register_shutdown_function( array( __CLASS__, 'undo' ) ); // Does nothing unless PHP stops before the end.
		self::$undo = array( $abs, '' === $current ? '' : $aside, $fresh );

		$code = '';
		if ( '' !== $current && ( ! @rename( $abs, $aside ) || SafeFile::sha256( $aside ) !== $current ) ) {
			$code = 'file_changed';
		} elseif ( '' !== $fresh && ! @rename( $fresh, $abs ) ) {
			$code = 'file_readonly';
		} else {
			SafeFile::refresh( $abs );
			if ( null !== $before && ! Probe::still_works( $before ) ) {
				$code = 'fix_undone';
			}
		}
		if ( '' === $code ) {
			self::$undo = null;
			return '';
		}
		return self::undo() ? $code : 'undo_failed';
	}

	/**
	 * Takes back the change that is being made.
	 *
	 * @return bool False when the file could not be put back.
	 */
	public static function undo() {
		if ( null === self::$undo ) {
			return true;
		}
		list( $abs, $aside, $fresh ) = self::$undo;
		self::$undo                  = null;
		clearstatcache();
		if ( '' === $aside ) {
			self::remove( $abs );
			$done = ! file_exists( $abs );
		} else {
			$done = ! file_exists( $aside ) || @rename( $aside, $abs );
		}
		self::remove( $fresh );
		SafeFile::refresh( $abs );
		return $done;
	}

	/**
	 * Clears up after changes that were interrupted so hard that PHP could not take them back itself. The site was not
	 * checked then, so the file gets its place back, unless something else is there now.
	 */
	public static function settle() {
		global $wpdb;
		$table = esc_sql( Schema::table( 'quarantine' ) );
		foreach ( (array) $wpdb->get_results( $wpdb->prepare( "SELECT * FROM {$table} WHERE aside <> '' AND created_at < %d", time() - self::TIMEOUT ), ARRAY_A ) as $row ) {
			if ( ! preg_match( '/^\.towerhound-[a-f0-9]{32}\.tmp$/D', $row['aside'] ) || '' !== self::refusal( $row['path'], false ) ) {
				continue;
			}
			$abs     = Paths::abs( $row['path'] );
			$aside   = dirname( $abs ) . '/' . $row['aside'];
			$current = SafeFile::sha256( $abs );
			if ( SafeFile::sha256( $aside ) === $row['sha256'] && $current === $row['new_sha256'] && @rename( $aside, $abs ) ) {
				SafeFile::refresh( $abs );
				$current = $row['sha256'];
			}
			self::remove( $aside );
			if ( $current === $row['sha256'] ) {
				self::forget( (int) $row['id'], $row['vault_file'] );
			} else {
				self::finished( (int) $row['id'] );
			}
		}
	}

	/**
	 * Deletes a temporary file, if there is one.
	 *
	 * @param string $abs Absolute path, may be empty.
	 */
	private static function remove( $abs ) {
		if ( '' !== $abs && ( is_file( $abs ) || is_link( $abs ) ) ) {
			@unlink( $abs );
		}
	}

	/**
	 * Files that can be put back, the latest first.
	 *
	 * @param int $limit Number of rows.
	 * @return array[]
	 */
	public static function all( $limit ) {
		global $wpdb;
		$table = esc_sql( Schema::table( 'quarantine' ) );
		return (array) $wpdb->get_results( $wpdb->prepare( "SELECT * FROM {$table} ORDER BY id DESC LIMIT %d", $limit ), ARRAY_A );
	}

	/**
	 * Number of files that can be put back.
	 *
	 * @return int
	 */
	public static function count() {
		global $wpdb;
		$table = esc_sql( Schema::table( 'quarantine' ) );
		return (int) $wpdb->get_var( "SELECT COUNT(*) FROM {$table}" );
	}

	/**
	 * Returns a row, or null.
	 *
	 * @param int $id Row ID.
	 * @return array|null
	 */
	public static function get( $id ) {
		global $wpdb;
		$table = esc_sql( Schema::table( 'quarantine' ) );
		$row   = $wpdb->get_row( $wpdb->prepare( "SELECT * FROM {$table} WHERE id = %d", $id ), ARRAY_A );
		return $row ? $row : null;
	}

	/**
	 * Notes down a change before it is made.
	 *
	 * @param array  $finding    Finding.
	 * @param string $kind       QUARANTINE or REPLACE.
	 * @param int    $user_id    User.
	 * @param array  $copy       See Vault::store().
	 * @param string $new_sha256 SHA-256 of the new file, empty for none.
	 * @param string $aside      Name that the current file gets until the change is finished.
	 * @return int Row ID, 0 when the database did not accept it.
	 */
	private static function insert( array $finding, $kind, $user_id, array $copy, $new_sha256, $aside ) {
		global $wpdb;
		$done = $wpdb->insert(
			Schema::table( 'quarantine' ),
			$copy + array(
				'kind'       => $kind,
				'path'       => $finding['path'],
				'new_sha256' => $new_sha256,
				'rule_id'    => $finding['rule_id'],
				'finding_id' => (int) $finding['id'],
				'user_id'    => (int) $user_id,
				'created_at' => time(),
				'aside'      => $aside,
			)
		);
		return $done ? (int) $wpdb->insert_id : 0;
	}

	/**
	 * Marks a change as finished.
	 *
	 * @param int $id Row ID.
	 */
	private static function finished( $id ) {
		global $wpdb;
		$wpdb->update( Schema::table( 'quarantine' ), array( 'aside' => '' ), array( 'id' => $id ) );
	}

	/**
	 * Deletes a row and its copy in the vault.
	 *
	 * @param int    $id         Row ID.
	 * @param string $vault_file Name in the vault.
	 */
	private static function forget( $id, $vault_file ) {
		global $wpdb;
		$wpdb->delete( Schema::table( 'quarantine' ), array( 'id' => $id ) );
		Vault::delete( $vault_file );
	}
}
