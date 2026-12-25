<?php
/**
 * The signature package that the site uses.
 *
 * @package TowerHound
 */

namespace TowerHound\Rules;

use TowerHound\Connect\Trust;
use TowerHound\Repair\SafeFile;
use TowerHound\Support\Paths;
use TowerHound\Support\PrivateDir;
use TowerHound\Support\Store;

defined( 'ABSPATH' ) || exit;

// phpcs:disable WordPress.WP.AlternativeFunctions -- WP_Filesystem may ask for FTP credentials and has no atomic replacement.
// phpcs:disable WordPress.PHP.NoSilencedErrors -- every result is checked.

/**
 * Keeps the last package that was found to be good.
 *
 * It is stored as it came, with its signature, and checked again whenever it is read: other code on the site can write to
 * the uploads directory. The highest version that was ever installed is stored apart from it, so that an older package
 * is refused even if somebody deletes the current one first.
 */
final class RuleStore {

	const OPTION  = 'towerhound_rules_dir';
	const FILE    = 'signatures.json';
	const LICENSE = 'license.txt';

	/** Name in Store. */
	const HIGHEST = 'rules_highest';

	/**
	 * Package read by this request, false before that and null when there is none.
	 *
	 * @var array|null|false
	 */
	private static $current = false;

	/**
	 * Takes over a package in place of the one before. When anything is wrong with it, the one before stays.
	 *
	 * @param mixed    $envelope {key_id, sig, package}.
	 * @param string[] $keys     Public keys that may sign packages.
	 * @return string Error code, empty when it worked.
	 */
	public static function install( $envelope, array $keys = Trust::RULE_KEYS ) {
		list( $package, $code ) = Package::open( $envelope, $keys, self::lowest() );
		if ( '' !== $code ) {
			return $code;
		}
		$dir = self::place()->path( true );
		if ( '' === $dir ) {
			return 'not_stored';
		}
		$license = isset( $package['license'] ) && is_string( $package['license'] ) ? $package['license'] : '';
		// The licence belongs to the signatures, so it is there first.
		if ( '' !== $license && ! self::write( $dir . '/' . self::LICENSE, $license ) ) {
			return 'not_stored';
		}
		$text = (string) wp_json_encode( array_intersect_key( $envelope, array_flip( array( 'key_id', 'sig', 'package' ) ) ), JSON_UNESCAPED_SLASHES );
		if ( ! self::write( $dir . '/' . self::FILE, $text ) ) {
			return 'not_stored';
		}
		if ( '' === $license ) {
			@unlink( $dir . '/' . self::LICENSE );
		}
		self::$current = $package;
		return self::remember( $package['version'] ) ? '' : 'not_stored';
	}

	/**
	 * Returns the package.
	 *
	 * @param string[] $keys Public keys that may sign packages.
	 * @return array|null Null when there is none that can be used.
	 */
	public static function current( array $keys = Trust::RULE_KEYS ) {
		if ( false === self::$current ) {
			$dir           = self::place()->path();
			$file          = $dir . '/' . self::FILE;
			$text          = '' !== $dir && is_file( $file ) && ! is_link( $file ) && filesize( $file ) < 2 * Package::MAX_PACKED ? @file_get_contents( $file ) : false;
			$package       = is_string( $text ) ? Package::open( json_decode( $text, true ), $keys, self::lowest() )[0] : array();
			self::$current = $package ? $package : null;
		}
		return self::$current;
	}

	/**
	 * Stored paths of the files. They change with every package, so the scanner does not report that. Neither of them can be
	 * run, and the package proves its content itself.
	 *
	 * @return string[]
	 */
	public static function paths() {
		$dir = self::place()->path();
		return '' === $dir ? array() : array( Paths::rel( $dir . '/' . self::FILE ), Paths::rel( $dir . '/' . self::LICENSE ) );
	}

	/**
	 * Forgets what this request has read.
	 */
	public static function forget() {
		self::$current = false;
	}

	/**
	 * Whether the site had a package that is gone or damaged. The built-in signatures are used then, but they know less:
	 * what they do not find is not gone.
	 *
	 * @return bool
	 */
	public static function is_lost() {
		return null === self::current() && self::highest() > 0;
	}

	/**
	 * Lowest version that may be used: neither older than any that was installed here nor than the plugin itself.
	 *
	 * @return int
	 */
	private static function lowest() {
		return max( Trust::RULES_LOWEST, self::highest() );
	}

	/**
	 * Highest version that was ever installed.
	 *
	 * @return int 0 for none.
	 */
	public static function highest() {
		return (int) Store::get( self::HIGHEST );
	}

	/**
	 * Raises the highest version. It never goes down, whatever other requests do at the same moment.
	 *
	 * @param int $version Version.
	 * @return bool
	 */
	private static function remember( $version ) {
		for ( $try = 0; $try < 5; $try++ ) {
			$stored = Store::get( self::HIGHEST );
			if ( (int) $stored >= $version || Store::swap( self::HIGHEST, $stored, (string) $version ) ) {
				return true;
			}
		}
		return false;
	}

	/**
	 * Replaces a file in one step.
	 *
	 * @param string $file    Absolute path.
	 * @param string $content Content.
	 * @return bool Whether the file has the content now.
	 */
	private static function write( $file, $content ) {
		$new = SafeFile::beside( $file );
		if ( ! SafeFile::write( $new, $content ) ) {
			return false;
		}
		if ( SafeFile::sha256( $new ) !== hash( 'sha256', $content ) || ! @rename( $new, $file ) ) {
			@unlink( $new );
			return false;
		}
		clearstatcache( true, $file );
		return true;
	}

	/**
	 * The directory.
	 *
	 * @return PrivateDir
	 */
	private static function place() {
		return new PrivateDir( self::OPTION, 'signatures' );
	}

	/**
	 * Deletes the package (uninstall only).
	 */
	public static function destroy() {
		self::place()->destroy( 'signatures\.json|license\.txt|\.towerhound-[a-f0-9]{32}\.tmp' );
		self::forget();
	}
}
