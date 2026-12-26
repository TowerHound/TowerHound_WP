<?php
/**
 * Quarantine, replacement by the original, and restoring.
 *
 * @package TowerHound
 */

namespace TowerHound\Repair;

use TowerHound\Early\Server;
use TowerHound\Early\Setup;
use TowerHound\Scanner\Findings;
use TowerHound\Scanner\ScanRunner;
use TowerHound\Support\Lock;
use TowerHound\Support\Paths;
use TowerHound\Support\Schema;

defined( 'ABSPATH' ) || exit;

// phpcs:disable WordPress.DB.DirectDatabaseQuery -- own table, no WordPress API exists for it.
// phpcs:disable WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- table names come from Schema::table().
// phpcs:disable WordPress.WP.AlternativeFunctions -- renaming is atomic, WP_Filesystem is not.
// phpcs:disable WordPress.PHP.NoSilencedErrors -- every result is checked.

/**
 * Changes files of the site. Only ever called for an action of a user who confirmed it with the password, or for a
 * signed command from the panel, see Connect\Commands.
 *
 * Every change works the same way: a copy goes to the vault and is checked, the current file is renamed, the new one
 * takes its place, and the site is opened. If a page that worked before does not work any more, the renamed file gets
 * its name back. It is the same file, so content, permissions, times and owner are what they were.
 *
 * Only one change is made at a time. A second one would judge the site while the first one may have broken it.
 *
 * A copy in the vault is deleted only after the file in its place was compared with it.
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
	 * new file or empty, SHA-256 of the current file, SHA-256 of the new file}. The hash of a file that is not there is empty.
	 *
	 * @var string[]|null
	 */
	private static $undo = null;

	/**
	 * The lock, while this request changes a file.
	 *
	 * @var Lock|null
	 */
	private static $lock = null;

	/**
	 * Does something while no other request changes a file.
	 *
	 * @param callable $job Returns a notice code.
	 * @return string Notice code.
	 */
	public static function alone( $job ) {
		$lock = new Lock( 'files', self::TIMEOUT );
		if ( ! $lock->take() ) {
			return 'fix_busy';
		}
		self::$lock = $lock;
		register_shutdown_function( array( __CLASS__, 'end' ) ); // Does nothing unless PHP stops before the end.
		try {
			return $job();
		} finally {
			self::end();
		}
	}

	/**
	 * Takes back a change that did not get to its end and lets other requests go on.
	 */
	public static function end() {
		self::undo();
		if ( self::$lock ) {
			self::$lock->release();
			self::$lock = null;
		}
	}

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
		if ( Server::LOADER === $path && Setup::needs_loader() ) {
			return 'file_loader'; // Without it no PHP file of the site would run.
		}
		$abs = Paths::abs( $path );
		foreach ( array_filter( array( wp_normalize_path( TOWERHOUND_DIR ), Vault::dir() ) ) as $own ) {
			if ( 0 === strpos( $abs, trailingslashit( $own ) ) ) {
				return 'file_own';
			}
		}
		$problem = SafeFile::problem( $path, $must_exist );
		if ( '' !== $problem ) {
			return 'file_' . $problem;
		}
		return null === SafeFile::delay() ? 'fix_cached' : '';
	}

	/**
	 * Quarantines the file of a finding or replaces it with the original.
	 *
	 * @param int    $finding_id ID of the finding.
	 * @param string $kind       QUARANTINE or REPLACE.
	 * @param int    $user_id    User who asked for it, 0 for a command from the panel.
	 * @param string $expected   SHA-256 that the file must have, empty for any.
	 * @return string Notice code.
	 */
	public static function fix( $finding_id, $kind, $user_id, $expected = '' ) {
		return self::alone(
			function () use ( $finding_id, $kind, $user_id, $expected ) {
				$finding = Findings::get( $finding_id ); // Another request may have solved it in the meantime.
				return $finding && 'resolved' !== $finding['status'] ? self::fix_now( $finding, $kind, $user_id, $expected ) : 'finding_missing';
			}
		);
	}

	/**
	 * See fix().
	 *
	 * @param array  $finding  Finding.
	 * @param string $kind     QUARANTINE or REPLACE.
	 * @param int    $user_id  User who asked for it.
	 * @param string $expected See fix().
	 * @return string Notice code.
	 */
	private static function fix_now( array $finding, $kind, $user_id, $expected ) {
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
		$before = Probe::run( $user_id > 0 );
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
		// The download and the check of the site take a while. change() moves the file only if it is the one in the vault.
		if ( '' !== $expected && ! hash_equals( $expected, $copy['sha256'] ) ) {
			Vault::delete( $copy['vault_file'] );
			return 'file_changed';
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
			// While the renamed file is still there, settle() tries again later.
			if ( 'undo_failed' !== $code || ! file_exists( $aside ) ) {
				self::forget( $id, $abs, $copy );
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
	 * @param int  $id       Row ID.
	 * @param bool $has_user Whether a user is logged in, see Probe::run().
	 * @return string Notice code.
	 */
	public static function restore( $id, $has_user = true ) {
		return self::alone(
			function () use ( $id, $has_user ) {
				return self::restore_now( $id, $has_user );
			}
		);
	}

	/**
	 * See restore().
	 *
	 * @param int  $id       Row ID.
	 * @param bool $has_user See restore().
	 * @return string Notice code.
	 */
	private static function restore_now( $id, $has_user ) {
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
		if ( ! Setup::allows( $row['path'], $new ) || ! @chmod( $new, (int) $row['mode'] ) || ! @touch( $new, (int) $row['mtime'] ) ) {
			self::remove( $new );
			return 'file_readonly';
		}

		$before = Probe::run( $has_user );
		$aside  = SafeFile::beside( $abs );
		$code   = self::change( $abs, $aside, $new, $current, $before );
		if ( '' !== $code ) {
			return $code;
		}
		$is_there = self::forget( $id, $abs, $row );
		self::remove( $aside );
		if ( ! $is_there ) {
			return 'file_gone';
		}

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
		if ( ! self::$lock->renew() ) {
			self::remove( $fresh );
			return 'fix_busy';
		}
		ignore_user_abort( true );
		if ( function_exists( 'set_time_limit' ) ) {
			@set_time_limit( 300 ); // phpcs:ignore Squiz.PHP.DiscouragedFunctions.Discouraged -- being stopped half way would be worse.
		}
		self::$undo = array( $abs, '' === $current ? '' : $aside, $fresh, $current, SafeFile::sha256( $fresh ) );

		$code = '';
		clearstatcache();
		if ( '' === $current ? file_exists( $abs ) : ! @rename( $abs, $aside ) || SafeFile::sha256( $aside ) !== $current ) {
			$code = 'file_changed';
		} elseif ( '' !== $fresh && ! @rename( $fresh, $abs ) ) {
			$code = 'file_readonly';
		} else {
			$delay = SafeFile::refresh( $abs );
			if ( null === $delay ) {
				$code = 'fix_cached';
			} else {
				sleep( $delay ); // Otherwise the pages could still come from the old version.
				clearstatcache();
				if ( null !== $before && ! Probe::still_works( $before ) ) {
					$code = 'fix_undone';
				} elseif ( '' !== $fresh && ! file_exists( $abs ) ) {
					$code = 'file_gone';
				}
			}
		}
		if ( '' === $code ) {
			self::$undo = null;
			return '';
		}
		return self::undo() ? $code : 'undo_failed';
	}

	/**
	 * Takes back the change that is being made. A file that something else put there in the meantime stays.
	 *
	 * @return bool False when the file could not be put back.
	 */
	private static function undo() {
		if ( null === self::$undo ) {
			return true;
		}
		list( $abs, $aside, $fresh, $old, $new ) = self::$undo;
		self::$undo                              = null;
		clearstatcache();
		$there   = SafeFile::sha256( $abs );
		$is_ours = '' !== $new && $there === $new;
		if ( '' === $aside ) {
			if ( $is_ours ) {
				self::remove( $abs );
			}
			$done = ! $is_ours || ! file_exists( $abs );
		} elseif ( file_exists( $aside ) ) {
			$done = ( $is_ours || ! file_exists( $abs ) ) && @rename( $aside, $abs );
		} else {
			$done = $there === $old || ( ! $is_ours && file_exists( $abs ) ); // The first step did not work.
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
		if ( self::unfinished() ) {
			self::alone( array( __CLASS__, 'settle_now' ) );
		}
	}

	/**
	 * Rows of changes that were interrupted.
	 *
	 * @return array[]
	 */
	private static function unfinished() {
		global $wpdb;
		$table = esc_sql( Schema::table( 'quarantine' ) );
		return (array) $wpdb->get_results( $wpdb->prepare( "SELECT * FROM {$table} WHERE aside <> '' AND created_at < %d", time() - self::TIMEOUT ), ARRAY_A );
	}

	/**
	 * See settle().
	 *
	 * @return string Empty.
	 */
	private static function settle_now() {
		foreach ( self::unfinished() as $row ) {
			if ( ! preg_match( '/^\.towerhound-[a-f0-9]{32}\.tmp$/D', $row['aside'] ) || '' !== self::refusal( $row['path'], false ) ) {
				continue;
			}
			$abs     = Paths::abs( $row['path'] );
			$aside   = dirname( $abs ) . '/' . $row['aside'];
			$is_ours = '' !== $row['new_sha256'] && SafeFile::sha256( $abs ) === $row['new_sha256'];
			if ( is_file( $aside ) && ( $is_ours || ! file_exists( $abs ) ) && @rename( $aside, $abs ) ) {
				SafeFile::refresh( $abs );
			}
			if ( SafeFile::sha256( $aside ) === $row['sha256'] ) {
				self::remove( $aside ); // The vault has the same.
			}
			self::forget( (int) $row['id'], $abs, $row );
		}
		return '';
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
	 * Files that were moved to quarantine, the oldest first.
	 *
	 * @return array[]
	 */
	public static function quarantined() {
		global $wpdb;
		$table = esc_sql( Schema::table( 'quarantine' ) );
		return (array) $wpdb->get_results( $wpdb->prepare( "SELECT id, path, sha256, size, mtime, finding_id FROM {$table} WHERE kind = %s AND aside = '' ORDER BY id", self::QUARANTINE ), ARRAY_A );
	}

	/**
	 * The file of a path that was moved to quarantine last, or null.
	 *
	 * @param string $path Stored path.
	 * @return array|null See quarantined().
	 */
	public static function latest_of( $path ) {
		$latest = null;
		foreach ( self::quarantined() as $row ) {
			$latest = $row['path'] === $path ? $row : $latest;
		}
		return $latest;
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
	 * Deletes a row and its copy in the vault, if the file is in its place again. Otherwise the copy may be the last one
	 * and can be put back.
	 *
	 * @param int    $id   Row ID.
	 * @param string $abs  Absolute path of the file.
	 * @param array  $copy {vault_file, sha256}.
	 * @return bool Whether the file is in its place.
	 */
	private static function forget( $id, $abs, array $copy ) {
		global $wpdb;
		clearstatcache();
		if ( SafeFile::sha256( $abs ) !== $copy['sha256'] ) {
			self::finished( $id );
			return false;
		}
		$wpdb->delete( Schema::table( 'quarantine' ), array( 'id' => $id ) );
		Vault::delete( $copy['vault_file'] );
		return true;
	}
}
