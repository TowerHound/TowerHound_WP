<?php
/**
 * Exceptions from the request rules.
 *
 * @package TowerHound
 */

namespace TowerHound\Firewall;

use TowerHound\Rules\Package;
use TowerHound\Support\Options;

if ( ! defined( 'TOWERHOUND_EARLY' ) ) {
	defined( 'ABSPATH' ) || exit;
}

/**
 * Keeps what an administrator allowed after the firewall stopped, or would have stopped, a harmless request.
 *
 * An exception covers one rule in one part of the requests to one path and target, see Request::TARGETS. The rule goes
 * on everywhere else, and all other rules still look at this part. Paths and parts are compared in the form in which the log shows them, because
 * exceptions are made from log entries.
 *
 * The option is not autoloaded: it is only read after a rule matched, so a clean request costs nothing.
 */
final class Exceptions {

	const OPTION = 'towerhound_exceptions'; // Key => {rule_id, category, path, target, location, created_at}.
	const MAX    = 200;

	/**
	 * Exceptions, newest first.
	 *
	 * @return array[] Key => exception.
	 */
	public static function all() {
		$stored = Options::get( self::OPTION, array() );
		$list   = array();
		foreach ( is_array( $stored ) ? $stored : array() as $key => $item ) {
			if ( is_array( $item ) && isset( $item['rule_id'], $item['category'], $item['path'], $item['target'], $item['location'], $item['created_at'] ) ) {
				$list[ $key ] = $item;
			}
		}
		return array_reverse( $list, true );
	}

	/**
	 * Exceptions for a request, sorted for a quick look at each match.
	 *
	 * @param string $uri    Address as it was sent.
	 * @param string $target Target of the request.
	 * @return array[] Rule => {location => true}.
	 */
	public static function for_request( $uri, $target ) {
		return self::select( self::all(), self::path( $uri ), $uri, $target );
	}

	/**
	 * Exceptions of a list that are for a request. This has no WordPress dependency.
	 *
	 * @param array[] $items  Exceptions.
	 * @param string  $path   Path of the request in the form of the log.
	 * @param string  $uri    Address as it was sent.
	 * @param string  $target Target of the request.
	 * @return array[] See for_request().
	 */
	public static function select( array $items, $path, $uri, $target ) {
		$list = array();
		// Sanitizing removes encoded line breaks. "/a%0Db" is not "/ab".
		if ( preg_match( '/^[^?]*%0[ad]/i', $uri ) || Request::is_cut( $target ) ) {
			return $list;
		}
		foreach ( $items as $item ) {
			if ( $item['path'] === $path && $item['target'] === $target ) {
				$list[ $item['rule_id'] ][ $item['location'] ] = true;
			}
		}
		return $list;
	}

	/**
	 * Whether an exception covers a match. The name of the part has nothing left that the log would remove, see
	 * Inspection::name(). Only angle brackets look different there, see Log::text().
	 *
	 * @param array[] $exceptions Result of for_request().
	 * @param string  $rule       Rule ID.
	 * @param string  $location   Part of the request as Firewall names it.
	 * @return bool
	 */
	public static function cover( array $exceptions, $rule, $location ) {
		return isset( $exceptions[ $rule ] ) && strlen( $location ) < Inspection::MAX_NAME && isset( $exceptions[ $rule ][ strtr( $location, '<>', '[]' ) ] );
	}

	/**
	 * Exception that a log entry stands for.
	 *
	 * @param array $entry Log entry.
	 * @return array|null Null when there is nothing to except, or when the entry does not name one path, target and part
	 *                    of the request: it was cut, or it is from a version that did not record the target.
	 */
	public static function from_entry( array $entry ) {
		$is_rule = ! in_array( $entry['category'], Package::RESERVED, true );
		// A name that was cut inside a character is up to three bytes shorter.
		$is_cut = ! isset( $entry['target'] ) || Request::is_cut( $entry['target'] ) || strlen( $entry['location'] ) >= Inspection::MAX_NAME - 3 || ( Log::is_cut( $entry['uri'] ) && false === strpos( $entry['uri'], '?' ) );
		$path   = self::path( $entry['uri'] );
		if ( ! $is_rule || $is_cut || '' === $path || '' === $entry['location'] ) {
			return null;
		}
		return array(
			'rule_id'  => $entry['rule_id'],
			'category' => $entry['category'],
			'path'     => $path,
			'target'   => $entry['target'],
			'location' => $entry['location'],
		);
	}

	/**
	 * Key of an exception in the list.
	 *
	 * @param array $item Exception.
	 * @return string
	 */
	public static function key( array $item ) {
		return md5( $item['rule_id'] . "\n" . $item['path'] . "\n" . $item['target'] . "\n" . $item['location'] );
	}

	/**
	 * Adds an exception.
	 *
	 * @param array $item Result of from_entry().
	 * @return string Notice code: exception_added, exception_full or exception_failed.
	 */
	public static function add( array $item ) {
		$list = array_reverse( self::all(), true );
		$key  = self::key( $item );
		if ( isset( $list[ $key ] ) ) {
			return 'exception_added';
		}
		if ( count( $list ) >= self::MAX ) {
			return 'exception_full';
		}
		$list[ $key ] = $item + array( 'created_at' => time() );
		return Options::update( self::OPTION, $list, false ) ? 'exception_added' : 'exception_failed';
	}

	/**
	 * Removes an exception.
	 *
	 * @param string $key Key.
	 * @return string Notice code: exception_removed, exception_missing or exception_failed.
	 */
	public static function remove( $key ) {
		$list = array_reverse( self::all(), true );
		if ( ! isset( $list[ $key ] ) ) {
			return 'exception_missing';
		}
		unset( $list[ $key ] );
		return Options::update( self::OPTION, $list, false ) ? 'exception_removed' : 'exception_failed';
	}

	/**
	 * Path of an address in the form of the log. The address is not parsed as a URL: for "//xmlrpc.php/contact/" that
	 * would give "/contact/", while the server runs xmlrpc.php.
	 *
	 * @param string $uri Address.
	 * @return string
	 */
	private static function path( $uri ) {
		$path = explode( '?', $uri, 2 )[0];
		return Log::uri( $path, Request::MAX_URI );
	}
}
