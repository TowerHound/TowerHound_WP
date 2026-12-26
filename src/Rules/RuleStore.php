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
 * the uploads directory. The file has one line for each of FIELDS, so nothing has to be parsed before the signature is
 * known to be right. The highest version that was ever installed is stored apart from it, so that an older package
 * is refused even if somebody deletes the current one first.
 */
final class RuleStore {

	const OPTION  = 'towerhound_rules_dir';
	const FILE    = 'signatures.txt';
	const LICENSE = 'license.txt';

	const FIELDS = array( 'key_id', 'sig', 'package' );

	/** Name in Store. */
	const HIGHEST = 'rules_highest';

	/**
	 * Package read by this request, false before that and null when there is none.
	 *
	 * @var array|null|false
	 */
	private static $current = false;

	/**
	 * Result of paths(), null before it is needed.
	 *
	 * @var string[]|null
	 */
	private static $paths = null;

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
		$license = isset( $package['license'] ) && is_string( $package['license'] ) ? $package['license'] : '';
		// It is written to a file as it is, so it has to be plain text.
		if ( 1 !== preg_match( '/^[^\x00-\x08\x0B\x0E-\x1F\x7F]*\z/u', $license ) || false !== strpos( $license, '<?' ) ) {
			return 'unreadable';
		}
		$dir = self::place()->path( true );
		if ( '' === $dir ) {
			return 'not_stored';
		}
		// The licence belongs to the signatures, so it is there first.
		if ( '' !== $license && ! self::write( $dir . '/' . self::LICENSE, $license ) ) {
			return 'not_stored';
		}
		if ( ! self::write( $dir . '/' . self::FILE, implode( "\n", array( $envelope['key_id'], $envelope['sig'], $envelope['package'] ) ) ) ) {
			return 'not_stored';
		}
		if ( '' === $license ) {
			@unlink( $dir . '/' . self::LICENSE );
		}
		self::$current = $package;
		self::$paths   = null;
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
			$lines         = is_string( $text ) ? explode( "\n", $text, count( self::FIELDS ) + 1 ) : array();
			$package       = count( self::FIELDS ) === count( $lines ) ? Package::open( array_combine( self::FIELDS, $lines ), $keys, self::lowest() )[0] : array();
			self::$current = $package ? $package : null;
		}
		return self::$current;
	}

	/**
	 * Stored paths of the files. They change with every package, so the scanner does not report that. A file is only on this
	 * list if it holds what TowerHound signed: the package that is in use, and the license text from it.
	 *
	 * @return string[]
	 */
	public static function paths() {
		if ( null === self::$paths ) {
			$package     = self::current();
			$dir         = $package ? self::place()->path() : '';
			$license     = $dir . '/' . self::LICENSE;
			self::$paths = '' === $dir ? array() : array( Paths::rel( $dir . '/' . self::FILE ) );
			if ( self::$paths && isset( $package['license'] ) && is_file( $license ) && @file_get_contents( $license, false, null, 0, Package::MAX_JSON ) === $package['license'] ) {
				self::$paths[] = Paths::rel( $license );
			}
		}
		return self::$paths;
	}

	/**
	 * Forgets what this request has read.
	 */
	public static function forget() {
		self::$current = false;
		self::$paths   = null;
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
		self::place()->destroy( 'signatures\.txt|license\.txt|\.towerhound-[a-f0-9]{32}\.tmp' );
		self::forget();
	}
}
