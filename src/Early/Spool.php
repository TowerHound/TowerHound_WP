<?php
/**
 * Log entries of requests that did not load WordPress.
 *
 * @package TowerHound
 */

namespace TowerHound\Early;

use TowerHound\Firewall\CountryList;
use TowerHound\Firewall\IpList;
use TowerHound\Firewall\Log;
use TowerHound\Firewall\Request;

if ( ! defined( 'TOWERHOUND_EARLY' ) ) {
	defined( 'ABSPATH' ) || exit;
}

// phpcs:disable WordPress.WP.AlternativeFunctions -- WordPress is not loaded when entries are written.
// phpcs:disable WordPress.PHP.NoSilencedErrors -- every result is checked; a warning would end up in the page.

/**
 * Keeps log entries in files until WordPress runs and can move them to the database.
 *
 * An entry is a line of base64, so that nothing a visitor sends can turn the file into code. There are two files. What
 * ordinary requests or an address that is blocked anyway cause has its own, so that it cannot push out attacks. When a file
 * is full it takes the place of the one before, so the latest entries are kept.
 */
final class Spool {

	/** What happened to a request, and the numbers in the files. */
	const REFUSED       = 0;
	const LOG_ONLY      = 1;
	const RECORDED      = 2;
	const UNCHECKED     = 3;
	const ONCE          = 4;
	const ONCE_LOG_ONLY = 5;

	/** Names of the files, without what is added to a full one or to one that is being read. */
	const ATTACKS = 'attacks.txt';
	const OTHERS  = 'others.txt';

	/** Regular expression for the names of all files. */
	const NAMES = '(?:attacks|others)\.txt(?:\.full|\.[a-f0-9]{16})?';

	/** Bytes after which a file is full. */
	const MAX_BYTES = 524288;

	/**
	 * Values of an entry, and how many bytes of each are kept. That is what the log keeps, see Log::sanitize(). With more, a few
	 * requests with long values would fill the file and push out what is in it.
	 */
	const SIZES = array(
		'ip'         => 45,
		'rule_id'    => 64,
		'category'   => 20,
		'method'     => 10,
		'uri'        => Request::MAX_URI,
		'target'     => Request::MAX_TARGET,
		'location'   => 191,
		'excerpt'    => 500,
		'user_agent' => 255,
	);

	/**
	 * Adds an entry.
	 *
	 * @param string $dir   Directory.
	 * @param int    $what  One of the constants.
	 * @param array  $entry See Log::add().
	 */
	public static function add( $dir, $what, array $entry ) {
		$file = $dir . '/' . ( $what <= self::LOG_ONLY ? self::ATTACKS : self::OTHERS );
		foreach ( $entry as $key => $value ) {
			$entry[ $key ] = 'uri' === $key ? self::cut_uri( $value ) : self::cut_text( $value, self::SIZES[ $key ] );
		}
		$text = json_encode( array( time(), $what, $entry ), JSON_INVALID_UTF8_SUBSTITUTE | JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES ); // phpcs:ignore WordPress.WP.AlternativeFunctions.json_encode_json_encode -- WordPress is not there.
		if ( is_link( $file ) ) {
			return;
		}
		if ( (int) @filesize( $file ) >= self::MAX_BYTES ) {
			@rename( $file, $file . '.full' );
		}
		// While this waits for the lock, move() can take the file away. The entry then goes to the next one.
		for ( $i = 0; $i < 3; $i++ ) {
			$handle = @fopen( $file, 'ab' );
			if ( ! $handle ) {
				return;
			}
			$is_there = flock( $handle, LOCK_EX );
			clearstatcache( true, $file );
			$is_there = $is_there && @fileinode( $file ) === fstat( $handle )['ino'];
			if ( $is_there ) {
				fwrite( $handle, base64_encode( $text ) . "\n" ); // phpcs:ignore WordPress.PHP.DiscouragedPHPFunctions.obfuscation_base64_encode -- makes what the visitor sent harmless.
			}
			fclose( $handle );
			if ( $is_there ) {
				return;
			}
		}
	}

	/**
	 * Cuts an address like the log does, see Log::uri(). What WordPress removes from it goes first, so that a cut address still
	 * has the length by which Log::is_cut() knows it.
	 *
	 * @param string $uri Address.
	 * @return string
	 */
	private static function cut_uri( $uri ) {
		return Request::cut( Request::drop_breaks( Request::encode( $uri ) ), self::SIZES['uri'] );
	}

	/**
	 * Cuts a text. Control characters, which take six bytes each in the file, become spaces.
	 *
	 * @param string $text   Text.
	 * @param int    $length Maximum number of bytes.
	 * @return string
	 */
	private static function cut_text( $text, $length ) {
		$text = (string) preg_replace( '/[\x00-\x1F\x7F]+/', ' ', $text );
		// Not in the middle of a character.
		return strlen( $text ) <= $length ? $text : (string) preg_replace( '/[\xC0-\xFF][\x80-\xBF]*$/D', '', substr( $text, 0, $length ) );
	}

	/**
	 * Moves the entries to the log, the oldest first.
	 *
	 * @param string $dir Directory.
	 */
	public static function move( $dir ) {
		if ( '' === $dir ) {
			return;
		}
		$entries = array();
		foreach ( array( self::ATTACKS, self::OTHERS ) as $name ) {
			foreach ( array( $name . '.full', $name ) as $file ) {
				$entries = array_merge( $entries, self::take( $dir . '/' . $file, $dir . '/' . $name ) );
			}
		}
		usort(
			$entries,
			function ( $a, $b ) {
				return $a[0] - $b[0];
			}
		);
		if ( ! $entries ) {
			return;
		}
		$lists   = array( // Category => class that counts.
			'list'    => IpList::class,
			'country' => CountryList::class,
		);
		$refused = array(); // Category => start of a day => requests.
		global $wpdb;
		$wpdb->query( 'START TRANSACTION' ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery -- writing a thousand entries one by one takes seconds.
		foreach ( $entries as $item ) {
			list( $time, $what, $entry ) = $item;
			if ( $what >= self::ONCE ) {
				$category  = $entry['category'];
				$is_listed = isset( $lists[ $category ] );
				Log::add_once( $entry, $is_listed ? HOUR_IN_SECONDS : MINUTE_IN_SECONDS, self::ONCE === $what ? Log::REFUSED : Log::LOG_ONLY, $time, 'country' === $category ? Log::MAX_COUNTRY : 0 );
				if ( $is_listed && self::ONCE === $what ) {
					$day                          = $time - $time % DAY_IN_SECONDS;
					$refused[ $category ][ $day ] = isset( $refused[ $category ][ $day ] ) ? $refused[ $category ][ $day ] + 1 : 1;
				}
			} elseif ( $what >= self::RECORDED ) {
				Log::add_for_each_target( $entry, MINUTE_IN_SECONDS, self::RECORDED === $what ? Log::RECORDED : Log::REFUSED, $time );
			} else {
				Log::add( $entry, self::LOG_ONLY === $what ? Log::LOG_ONLY : Log::REFUSED, $time );
			}
		}
		foreach ( $refused as $category => $days ) {
			$list = $lists[ $category ];
			foreach ( $days as $day => $count ) {
				$list::count( $count, $day );
			}
		}
		$wpdb->query( 'COMMIT' ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery -- see above.
	}

	/**
	 * Reads a file and deletes it. It gets another name first, so that no other request reads it as well.
	 *
	 * @param string $file File.
	 * @param string $name Start of the new name.
	 * @return array[] List of {time, what, entry}.
	 */
	private static function take( $file, $name ) {
		$mine = $name . '.' . bin2hex( random_bytes( 8 ) );
		if ( ! is_file( $file ) || is_link( $file ) || ! @rename( $file, $mine ) ) {
			return array();
		}
		$list   = array();
		$handle = @fopen( $mine, 'rb' );
		if ( $handle ) {
			flock( $handle, LOCK_EX ); // Waits for a request that is still writing.
			$lines = explode( "\n", (string) stream_get_contents( $handle, 2 * self::MAX_BYTES ) );
			fclose( $handle );
			$list = array_filter( array_map( array( __CLASS__, 'unpack' ), $lines ) );
		}
		@unlink( $mine );
		return $list;
	}

	/**
	 * Reads a line. Other code on the site can write to the directory as well, so nothing about it is taken for granted.
	 *
	 * @param string $line Line.
	 * @return array|null {time, what, entry}
	 */
	private static function unpack( $line ) {
		$item = json_decode( (string) base64_decode( $line, true ), true ); // phpcs:ignore WordPress.PHP.DiscouragedPHPFunctions.obfuscation_base64_decode -- see add().
		if ( ! is_array( $item ) || ! isset( $item[0], $item[1], $item[2] ) || ! is_int( $item[0] ) || $item[0] < 0 || $item[0] > time() || ! in_array( $item[1], range( self::REFUSED, self::ONCE_LOG_ONLY ), true ) || ! is_array( $item[2] ) ) {
			return null;
		}
		$entry = array_filter( array_intersect_key( $item[2], self::SIZES ), 'is_string' );
		if ( count( $entry ) !== count( self::SIZES ) ) {
			return null;
		}
		return array( $item[0], $item[1], $entry );
	}
}
