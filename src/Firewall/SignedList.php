<?php
/**
 * Lists of addresses that TowerHound signed.
 *
 * @package TowerHound
 */

namespace TowerHound\Firewall;

use TowerHound\Connect\KeyPair;
use TowerHound\Connect\Trust;
use TowerHound\Repair\SafeFile;
use TowerHound\Support\Paths;
use TowerHound\Support\PrivateDir;
use TowerHound\Support\Store;

if ( ! defined( 'TOWERHOUND_EARLY' ) ) {
	defined( 'ABSPATH' ) || exit;
}

// phpcs:disable WordPress.WP.AlternativeFunctions -- WP_Filesystem may ask for FTP credentials and cannot read a part of a file; half of this also runs without WordPress.
// phpcs:disable WordPress.PHP.NoSilencedErrors -- every result is checked.

/**
 * Checks, stores and opens a list. What it says about an address is up to the classes that extend this one.
 *
 * The file is a line of JSON about the list, followed by sorted entries in binary. An address is found by halving, so a request
 * reads a few dozen bytes of it and nothing from the database. Addresses are compared with strcmp(), because "<" takes some of
 * them for numbers.
 */
abstract class SignedList {

	/** Option with the name of the directory, autoloaded, the start of that name, and the name of the file, see PrivateDir. */
	const OPTION = '';
	const DIR    = '';
	const FILE   = '';

	/** Start of the signed text. It keeps apart what else the same key signs, see Rules\Package. */
	const PREFIX = '';

	/** Largest list in bytes, compressed and unpacked, and its longest first line. */
	const MAX_PACKED = 0;
	const MAX_BYTES  = 0;
	const MAX_HEAD   = 16384;

	/** Days after which a list is no longer used. Addresses change hands. */
	const DAYS = 30;

	/** Names in Store: highest version ever installed, SHA-256 of the file, and start of the name of a daily counter. */
	const HIGHEST = '';
	const DIGEST  = '';
	const COUNTER = '';

	/**
	 * Takes over a list in place of the one before. When anything is wrong with it, the one before stays.
	 *
	 * @param mixed    $envelope {key_id, sig, list}.
	 * @param string[] $keys     Public keys that may sign lists.
	 * @return string Error code, empty when it worked.
	 */
	public static function install( $envelope, array $keys = Trust::RULE_KEYS ) {
		foreach ( array( 'key_id', 'sig', 'list' ) as $field ) {
			if ( ! is_array( $envelope ) || ! isset( $envelope[ $field ] ) || ! is_string( $envelope[ $field ] ) ) {
				return 'incomplete';
			}
		}
		if ( ! isset( $keys[ $envelope['key_id'] ] ) ) {
			return 'unknown_key';
		}
		if ( strlen( $envelope['list'] ) > 4 * ceil( static::MAX_PACKED / 3 ) ) {
			return 'too_large';
		}
		$packed = base64_decode( $envelope['list'], true ); // phpcs:ignore WordPress.PHP.DiscouragedPHPFunctions.obfuscation_base64_decode -- compressed data in JSON.
		if ( ! is_string( $packed ) || ! KeyPair::verify( $envelope['sig'], static::PREFIX . $packed, $keys[ $envelope['key_id'] ] ) ) {
			return 'bad_signature';
		}
		$text = @gzdecode( $packed, static::MAX_BYTES );
		$head = is_string( $text ) && strlen( $text ) <= static::MAX_BYTES ? self::parse( substr( $text, 0, self::MAX_HEAD ), strlen( $text ) ) : null;
		if ( ! $head ) {
			return 'unreadable';
		}
		if ( $head['version'] < (int) Store::get( static::HIGHEST ) ) {
			return 'old_version';
		}
		$dir = self::place()->path( true );
		if ( '' === $dir ) {
			return 'not_stored';
		}
		$digest = hash( 'sha256', $text );
		$new    = SafeFile::beside( $dir . '/' . static::FILE );
		if ( ! SafeFile::write( $new, $text ) || SafeFile::sha256( $new ) !== $digest || ! @rename( $new, $dir . '/' . static::FILE ) ) {
			@unlink( $new );
			return 'not_stored';
		}
		clearstatcache( true, $dir . '/' . static::FILE );
		Store::set( static::DIGEST, $digest );
		return Store::raise( static::HIGHEST, $head['version'] ) ? '' : 'not_stored';
	}

	/**
	 * What the list says about itself.
	 *
	 * @param string $file Path of the list, empty for that of this site.
	 * @return array|null {version, issued_at, ipv4, ipv6, sources, start} and what size() needs. Null when there is no list.
	 */
	public static function head( $file = '' ) {
		$handle = self::open( '' === $file ? self::file() : $file );
		if ( ! $handle ) {
			return null;
		}
		$head = self::read_head( $handle );
		fclose( $handle );
		return $head;
	}

	/**
	 * Whether a list is recent enough to be used.
	 *
	 * @param array $head See head().
	 * @return bool
	 */
	public static function is_recent( array $head ) {
		return $head['issued_at'] > time() - self::DAYS * 86400;
	}

	/**
	 * Bytes of the entries, by what the first line says.
	 *
	 * @param array $head First line; version, issued_at, ipv4, ipv6 and sources are checked.
	 * @return int -1 when something else in it is wrong.
	 */
	abstract protected static function size( array $head );

	/**
	 * Looks for the last entry that starts at or before an address.
	 *
	 * @param resource $handle  List.
	 * @param int      $start   Where the first entry of this kind is.
	 * @param int      $count   Number of these entries.
	 * @param int      $size    Bytes of an entry.
	 * @param string   $address Start of an entry: an address in binary, or the part of it that the entries have.
	 * @return string Entry, empty when there is none.
	 */
	protected static function last_from( $handle, $start, $count, $size, $address ) {
		$found = '';
		$low   = 0;
		$high  = $count - 1;
		while ( $low <= $high ) {
			$middle = ( $low + $high ) >> 1;
			$entry  = 0 === fseek( $handle, $start + $middle * $size ) ? fread( $handle, $size ) : '';
			if ( ! is_string( $entry ) || strlen( $entry ) !== $size ) {
				return '';
			}
			if ( strcmp( $address, substr( $entry, 0, strlen( $address ) ) ) < 0 ) {
				$high = $middle - 1;
			} else {
				$found = $entry;
				$low   = $middle + 1;
			}
		}
		return $found;
	}

	/**
	 * Opens the list.
	 *
	 * @param string $file Path.
	 * @return resource|false
	 */
	protected static function open( $file ) {
		return '' !== $file && is_file( $file ) && ! is_link( $file ) ? @fopen( $file, 'rb' ) : false;
	}

	/**
	 * Reads the first line.
	 *
	 * @param resource $handle List.
	 * @return array|null See head().
	 */
	protected static function read_head( $handle ) {
		$line = fgets( $handle, self::MAX_HEAD );
		return is_string( $line ) ? self::parse( $line, fstat( $handle )['size'] ) : null;
	}

	/**
	 * Reads the first line of a list and compares it with the size of the whole.
	 *
	 * @param string $text Start of the list.
	 * @param int    $size Bytes of the whole list.
	 * @return array|null See head().
	 */
	private static function parse( $text, $size ) {
		$end  = strpos( $text, "\n" );
		$head = false === $end ? null : json_decode( substr( $text, 0, $end ), true, 5 );
		if ( ! is_array( $head ) || ! isset( $head['v'], $head['sources'] ) || 1 !== $head['v'] || ! is_array( $head['sources'] ) ) {
			return null;
		}
		foreach ( array( 'version', 'issued_at', 'ipv4', 'ipv6' ) as $name ) {
			if ( ! isset( $head[ $name ] ) || ! is_int( $head[ $name ] ) || $head[ $name ] < 0 ) {
				return null;
			}
		}
		foreach ( $head['sources'] as $source ) {
			// The licences of the sources want that they are named, so without that the list is not used.
			if ( ! isset( $source['name'], $source['url'], $source['notice'] ) || ! is_string( $source['name'] ) || ! is_string( $source['url'] ) || ! is_string( $source['notice'] ) || 0 !== strpos( $source['url'], 'https://' ) ) {
				return null;
			}
		}
		$head['start'] = $end + 1;
		$bytes         = static::size( $head );
		return $bytes >= 0 && $size === $head['start'] + $bytes ? $head : null;
	}

	/**
	 * Path of the list.
	 *
	 * @return string Empty when there is no directory.
	 */
	public static function file() {
		$dir = self::place()->path();
		return '' === $dir ? '' : $dir . '/' . static::FILE;
	}

	/**
	 * Stored path of the file. It changes with every list, so the scanner does not report that. A file is only named here
	 * if it is the one that TowerHound signed.
	 *
	 * @return string[]
	 */
	public static function paths() {
		$file = self::file();
		return '' !== $file && is_file( $file ) && ! is_link( $file ) && SafeFile::sha256( $file ) === Store::get( static::DIGEST ) ? array( Paths::rel( $file ) ) : array();
	}

	/**
	 * Notes that requests were refused.
	 *
	 * @param int $requests Number.
	 * @param int $time     When, 0 for now.
	 */
	public static function count( $requests = 1, $time = 0 ) {
		$time = $time > 0 ? $time : time();
		Store::increase( static::COUNTER . gmdate( 'Ymd', $time ), $requests, $time + self::DAYS * DAY_IN_SECONDS );
	}

	/**
	 * Number of requests that were refused in the last 30 days.
	 *
	 * @return int
	 */
	public static function counted() {
		return Store::sum( static::COUNTER );
	}

	/**
	 * The directory.
	 *
	 * @return PrivateDir
	 */
	private static function place() {
		return new PrivateDir( static::OPTION, static::DIR, true );
	}

	/**
	 * Deletes the list (uninstall only).
	 */
	public static function destroy() {
		self::place()->destroy( preg_quote( static::FILE, '/' ) . '|\.towerhound-[a-f0-9]{32}\.tmp' );
	}
}
