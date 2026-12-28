<?php
/**
 * Addresses that are known to attack websites.
 *
 * @package TowerHound
 */

namespace TowerHound\Firewall;

use TowerHound\Connect\KeyPair;
use TowerHound\Connect\Trust;
use TowerHound\Repair\SafeFile;
use TowerHound\Support\Ip;
use TowerHound\Support\Paths;
use TowerHound\Support\PrivateDir;
use TowerHound\Support\Settings;
use TowerHound\Support\Store;

defined( 'ABSPATH' ) || defined( 'TOWERHOUND_EARLY' ) || exit;

// phpcs:disable WordPress.WP.AlternativeFunctions -- WP_Filesystem may ask for FTP credentials and cannot read a part of a file; find() also runs without WordPress.
// phpcs:disable WordPress.PHP.NoSilencedErrors -- every result is checked.

/**
 * Stores the list that TowerHound signed and looks addresses up in it.
 *
 * The file is a line of JSON about the list, followed by sorted ranges in binary: first and last address, 8 bytes for IPv4 and
 * 32 for IPv6. An address is found by halving, so a request reads a few dozen bytes of it and nothing from the database.
 * Addresses are compared with strcmp(), because "<" takes some of them for numbers.
 */
final class IpList {

	/** Option with the name of the directory, autoloaded, see PrivateDir. */
	const OPTION = 'towerhound_ip_list_dir';
	const FILE   = 'addresses.bin';

	/** Start of the signed text. It keeps apart what else the same key signs, see Rules\Package. */
	const PREFIX = "towerhound-site-ips-v1\n";

	/** Largest list in bytes, compressed and unpacked, and its longest first line. */
	const MAX_PACKED = 3145728;
	const MAX_BYTES  = 4194304;
	const MAX_HEAD   = 16384;

	/** Days after which a list is no longer used. Addresses change hands. */
	const DAYS = 30;

	/** Names in Store: highest version ever installed, SHA-256 of the file, and start of the name of a daily counter. */
	const HIGHEST = 'ip_list_highest';
	const DIGEST  = 'ip_list_digest';
	const COUNTER = 'ip_listed_';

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
		if ( strlen( $envelope['list'] ) > 4 * ceil( self::MAX_PACKED / 3 ) ) {
			return 'too_large';
		}
		$packed = base64_decode( $envelope['list'], true ); // phpcs:ignore WordPress.PHP.DiscouragedPHPFunctions.obfuscation_base64_decode -- compressed data in JSON.
		if ( ! is_string( $packed ) || ! KeyPair::verify( $envelope['sig'], self::PREFIX . $packed, $keys[ $envelope['key_id'] ] ) ) {
			return 'bad_signature';
		}
		$text = @gzdecode( $packed, self::MAX_BYTES );
		$head = is_string( $text ) && strlen( $text ) <= self::MAX_BYTES ? self::parse( substr( $text, 0, self::MAX_HEAD ), strlen( $text ) ) : null;
		if ( ! $head ) {
			return 'unreadable';
		}
		if ( $head['version'] < (int) Store::get( self::HIGHEST ) ) {
			return 'old_version';
		}
		$dir = self::place()->path( true );
		if ( '' === $dir ) {
			return 'not_stored';
		}
		$digest = hash( 'sha256', $text );
		$new    = SafeFile::beside( $dir . '/' . self::FILE );
		if ( ! SafeFile::write( $new, $text ) || SafeFile::sha256( $new ) !== $digest || ! @rename( $new, $dir . '/' . self::FILE ) ) {
			@unlink( $new );
			return 'not_stored';
		}
		clearstatcache( true, $dir . '/' . self::FILE );
		Store::set( self::DIGEST, $digest );
		return Store::raise( self::HIGHEST, $head['version'] ) ? '' : 'not_stored';
	}

	/**
	 * What the list says about itself.
	 *
	 * @return array|null {version, issued_at, ipv4, ipv6, sources, start}. Null when there is no list.
	 */
	public static function head() {
		$handle = self::open( self::file() );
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
	 * Whether an address is on the list. Runs on every request, also without WordPress.
	 *
	 * @param string $file Path of the list, see file(). It may be empty or missing.
	 * @param string $ip   IP address.
	 * @return bool
	 */
	public static function has( $file, $ip ) {
		$address = '' === $ip ? false : @inet_pton( Ip::unmap( $ip ) );
		$handle  = false === $address ? false : self::open( $file );
		if ( ! $handle ) {
			return false;
		}
		$head  = self::read_head( $handle );
		$found = $head && self::is_recent( $head ) && self::find( $handle, $head, $address );
		fclose( $handle );
		return $found;
	}

	/**
	 * Looks for the last range that starts at or before an address.
	 *
	 * @param resource $handle  List.
	 * @param array    $head    See head().
	 * @param string   $address Address in binary.
	 * @return bool Whether the address is in that range.
	 */
	private static function find( $handle, array $head, $address ) {
		$bytes = strlen( $address );
		$size  = 2 * $bytes;
		$start = $head['start'] + ( 4 === $bytes ? 0 : 8 * $head['ipv4'] );
		$low   = 0;
		$high  = ( 4 === $bytes ? $head['ipv4'] : $head['ipv6'] ) - 1;
		while ( $low <= $high ) {
			$middle = ( $low + $high ) >> 1;
			$range  = 0 === fseek( $handle, $start + $middle * $size ) ? fread( $handle, $size ) : '';
			if ( ! is_string( $range ) || strlen( $range ) !== $size ) {
				return false;
			}
			if ( strcmp( $address, substr( $range, 0, $bytes ) ) < 0 ) {
				$high = $middle - 1;
			} elseif ( strcmp( $address, substr( $range, $bytes ) ) > 0 ) {
				$low = $middle + 1;
			} else {
				return true;
			}
		}
		return false;
	}

	/**
	 * Opens the list.
	 *
	 * @param string $file Path.
	 * @return resource|false
	 */
	private static function open( $file ) {
		$handle = '' !== $file && is_file( $file ) && ! is_link( $file ) ? @fopen( $file, 'rb' ) : false;
		return $handle;
	}

	/**
	 * Reads the first line.
	 *
	 * @param resource $handle List.
	 * @return array|null See head().
	 */
	private static function read_head( $handle ) {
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
		return $size === $head['start'] + 8 * $head['ipv4'] + 32 * $head['ipv6'] ? $head : null;
	}

	/**
	 * Path of the list.
	 *
	 * @return string Empty when there is no directory.
	 */
	public static function file() {
		$dir = self::place()->path();
		return '' === $dir ? '' : $dir . '/' . self::FILE;
	}

	/**
	 * Path of the list if the owner of the site wants it to be used.
	 *
	 * @return string Empty when not.
	 */
	public static function file_in_use() {
		return Settings::get( 'ip_list_enabled' ) ? self::file() : '';
	}

	/**
	 * Stored path of the file. It changes with every list, so the scanner does not report that. A file is only named here
	 * if it is the one that TowerHound signed.
	 *
	 * @return string[]
	 */
	public static function paths() {
		$file = self::file();
		return '' !== $file && is_file( $file ) && ! is_link( $file ) && SafeFile::sha256( $file ) === Store::get( self::DIGEST ) ? array( Paths::rel( $file ) ) : array();
	}

	/**
	 * Notes that requests were refused.
	 *
	 * @param int $requests Number.
	 * @param int $time     When, 0 for now.
	 */
	public static function count( $requests = 1, $time = 0 ) {
		$time = $time > 0 ? $time : time();
		Store::increase( self::COUNTER . gmdate( 'Ymd', $time ), $requests, $time + self::DAYS * DAY_IN_SECONDS );
	}

	/**
	 * Number of requests that were refused in the last 30 days.
	 *
	 * @return int
	 */
	public static function counted() {
		return Store::sum( self::COUNTER );
	}

	/**
	 * The directory.
	 *
	 * @return PrivateDir
	 */
	private static function place() {
		return new PrivateDir( self::OPTION, 'addresses', true );
	}

	/**
	 * Deletes the list (uninstall only).
	 */
	public static function destroy() {
		self::place()->destroy( 'addresses\.bin|\.towerhound-[a-f0-9]{32}\.tmp' );
	}
}
