<?php
/**
 * The list of known vulnerabilities that the site has.
 *
 * @package TowerHound
 */

namespace TowerHound\Vulnerabilities;

use TowerHound\Repair\SafeFile;
use TowerHound\Support\Paths;
use TowerHound\Support\PrivateDir;
use TowerHound\Support\Store;

defined( 'ABSPATH' ) || exit;

// phpcs:disable WordPress.WP.AlternativeFunctions -- WP_Filesystem may ask for FTP credentials and cannot read a file line by line.
// phpcs:disable WordPress.PHP.NoSilencedErrors -- every result is checked.

/**
 * Stores the list and looks things up in it.
 *
 * The list is compressed text: a line of JSON about the list, then a line for each plugin, theme and WordPress itself. It
 * is read line by line, so that tens of thousands of entries fit into the memory of a small site. What it says is only
 * ever shown. Nothing on the site changes because of it.
 */
final class KnownList {

	const OPTION = 'towerhound_known_dir';
	const FILE   = 'vulnerabilities.gz';

	/** Largest list in bytes, compressed and as text. */
	const MAX_PACKED = 8388608;
	const MAX_TEXT   = 33554432;

	/** Bytes of the longest line. */
	const MAX_LINE = 2097152;

	/** Name in Store: SHA-256 of the file. */
	const DIGEST = 'known_digest';

	/**
	 * Takes over a list in place of the one before. When anything is wrong with it, the one before stays.
	 *
	 * @param mixed $sent Base64 of the compressed list.
	 * @return string Error code, empty when it worked.
	 */
	public static function install( $sent ) {
		if ( ! is_string( $sent ) || strlen( $sent ) > 4 * ceil( self::MAX_PACKED / 3 ) ) {
			return 'unreadable';
		}
		$packed = base64_decode( $sent, true ); // phpcs:ignore WordPress.PHP.DiscouragedPHPFunctions.obfuscation_base64_decode -- compressed data in JSON.
		$dir    = self::place()->path( true );
		if ( ! is_string( $packed ) || '' === $packed ) {
			return 'unreadable';
		}
		if ( '' === $dir ) {
			return 'not_stored';
		}
		$digest = hash( 'sha256', $packed );
		$new    = SafeFile::beside( $dir . '/' . self::FILE );
		if ( ! SafeFile::write( $new, $packed ) || SafeFile::sha256( $new ) !== $digest ) {
			@unlink( $new );
			return 'not_stored';
		}
		if ( ! self::is_complete( $new ) ) {
			@unlink( $new );
			return 'unreadable';
		}
		if ( ! @rename( $new, $dir . '/' . self::FILE ) ) {
			@unlink( $new );
			return 'not_stored';
		}
		clearstatcache( true, $dir . '/' . self::FILE );
		Store::set( self::DIGEST, $digest );
		return '';
	}

	/**
	 * What the list says about itself.
	 *
	 * @return array|null {version, issued_at, record_url, copyright, license, license_url}. Null when there is no list.
	 */
	public static function head() {
		$file = self::file();
		return '' === $file ? null : self::read_head( $file );
	}

	/**
	 * Entries for what is installed.
	 *
	 * @param array $keys "type, tab, slug in lower case" => anything.
	 * @return array[] Key => list of {ID, title, affected ranges, versions with the fix}.
	 */
	public static function find( array $keys ) {
		$found  = array();
		$file   = self::file();
		$handle = '' === $file ? false : @gzopen( $file, 'rb' );
		if ( ! $handle ) {
			return $found;
		}
		gzgets( $handle, self::MAX_LINE ); // The first line is about the list itself.
		while ( is_string( $line = gzgets( $handle, self::MAX_LINE ) ) ) { // phpcs:ignore Generic.CodeAnalysis.AssignmentInCondition, WordPress.CodeAnalysis.AssignmentInCondition -- reads line by line.
			$end = strrpos( substr( $line, 0, 260 ), "\t[" );
			$key = false === $end ? '' : substr( $line, 0, $end );
			if ( isset( $keys[ $key ] ) ) {
				$entries       = json_decode( substr( $line, $end + 1 ), true, 8 );
				$found[ $key ] = is_array( $entries ) ? array_filter( $entries, array( __CLASS__, 'is_entry' ) ) : array();
			}
		}
		gzclose( $handle );
		return $found;
	}

	/**
	 * Stored path of the file. It changes with every list, so the scanner does not report that. A file is only named here
	 * if it is the one that TowerHound sent.
	 *
	 * @return string[]
	 */
	public static function paths() {
		$file = self::file();
		return '' !== $file && SafeFile::sha256( $file ) === Store::get( self::DIGEST ) ? array( Paths::rel( $file ) ) : array();
	}

	/**
	 * Whether an entry has everything that is shown.
	 *
	 * @param mixed $entry Entry.
	 * @return bool
	 */
	private static function is_entry( $entry ) {
		return is_array( $entry ) && isset( $entry[0], $entry[1], $entry[2], $entry[3] ) && is_string( $entry[0] ) && is_string( $entry[1] )
			&& 1 === preg_match( '/^[0-9a-f-]{36}$/D', $entry[0] );
	}

	/**
	 * Reads the first line.
	 *
	 * @param string $file Absolute path.
	 * @return array|null Null when it is not one.
	 */
	private static function read_head( $file ) {
		$handle = @gzopen( $file, 'rb' );
		$line   = $handle ? gzgets( $handle, 65536 ) : false;
		if ( $handle ) {
			gzclose( $handle );
		}
		$head = is_string( $line ) ? json_decode( $line, true, 4 ) : null;
		if ( ! is_array( $head ) || ! isset( $head['v'], $head['version'], $head['issued_at'] ) || 1 !== $head['v'] || ! is_int( $head['version'] ) || ! is_int( $head['issued_at'] ) ) {
			return null;
		}
		foreach ( array( 'record_url', 'copyright', 'license', 'license_url' ) as $name ) {
			// Without these the list must not be shown, see the licence.
			if ( ! isset( $head[ $name ] ) || ! is_string( $head[ $name ] ) || '' === $head[ $name ] ) {
				return null;
			}
		}
		return 0 === strpos( $head['record_url'], 'https://' ) && 0 === strpos( $head['license_url'], 'https://' ) ? $head : null;
	}

	/**
	 * Whether a file can be unpacked to its end and is not larger than a list can be.
	 *
	 * @param string $file Absolute path.
	 * @return bool
	 */
	private static function is_complete( $file ) {
		$handle = self::read_head( $file ) ? @gzopen( $file, 'rb' ) : false;
		if ( ! $handle ) {
			return false;
		}
		$bytes = 0;
		$last  = '';
		while ( ! gzeof( $handle ) && $bytes <= self::MAX_TEXT ) {
			$part = @gzread( $handle, 262144 );
			if ( ! is_string( $part ) || '' === $part ) {
				break;
			}
			$bytes += strlen( $part );
			$last   = substr( $part, -1 );
		}
		gzclose( $handle );
		// The last four bytes of a compressed file are the length of its content.
		$size = unpack( 'V', (string) @file_get_contents( $file, false, null, max( 0, filesize( $file ) - 4 ) ) );
		return "\n" === $last && $bytes <= self::MAX_TEXT && $size[1] === $bytes;
	}

	/**
	 * Absolute path of the list.
	 *
	 * @return string Empty when there is none.
	 */
	private static function file() {
		$dir  = self::place()->path();
		$file = $dir . '/' . self::FILE;
		return '' !== $dir && is_file( $file ) && ! is_link( $file ) && filesize( $file ) <= self::MAX_PACKED ? $file : '';
	}

	/**
	 * The directory.
	 *
	 * @return PrivateDir
	 */
	private static function place() {
		return new PrivateDir( self::OPTION, 'known' );
	}

	/**
	 * Deletes the list (uninstall only).
	 */
	public static function destroy() {
		self::place()->destroy( 'vulnerabilities\.gz|\.towerhound-[a-f0-9]{32}\.tmp' );
	}
}
