<?php
/**
 * Request limit.
 *
 * @package TowerHound
 */

namespace TowerHound\Firewall;

use TowerHound\Support\Ip;
use TowerHound\Support\Network;
use TowerHound\Support\Schema;

defined( 'ABSPATH' ) || exit;

// phpcs:disable WordPress.DB.DirectDatabaseQuery -- own table, no WordPress API exists for it.
// phpcs:disable WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- table names come from Schema::table().

/**
 * Counts the requests of an address and tells when there are too many.
 *
 * A count starts with the first request and lasts a minute. When it goes over the limit, the address stays limited for
 * the time that was set, however many requests follow, and then starts from zero.
 *
 * The counts are in the persistent object cache if the site has one. Otherwise they are in a table with one row for each
 * address, and a request costs one statement. That statement changes nothing for an address that is limited already, so
 * a flood of refused requests does not make the database write.
 */
final class RateLimit {

	/** Seconds in which requests are counted. */
	const WINDOW = 60;

	/** Group in the object cache. */
	const GROUP = 'towerhound_rate';

	/** One of this many counted requests deletes old rows, and how many it deletes at most. */
	const PRUNE_EVERY = 200;
	const PRUNE_ROWS  = 2000;

	/**
	 * Counts the current request.
	 *
	 * Addresses of internal networks are not counted. Visitors do not have them, but a proxy next to the web server does,
	 * and when the site does not know that proxy they stand for every visitor.
	 *
	 * @param string $ip      Client IP.
	 * @param int    $limit   Requests per minute, 0 for no limit.
	 * @param int    $seconds How long an address stays limited.
	 * @return bool Whether the address is limited. False when nothing can be counted.
	 */
	public static function is_exceeded( $ip, $limit, $seconds ) {
		if ( $limit < 1 || '' === $ip || Ip::in_ranges( $ip, Ip::INTERNAL ) ) {
			return false;
		}
		$address = self::counted_as( $ip );
		$count   = wp_using_ext_object_cache() ? self::count_in_cache( $address, $limit, $seconds ) : 0;
		if ( 0 === $count ) {
			$count = self::count_in_table( $address, $limit, $seconds );
		}
		return $count > $limit;
	}

	/**
	 * Whether requests can be counted on this site. Without an object cache that takes a database that knows the statement;
	 * SQLite, for example, does not.
	 *
	 * @return bool
	 */
	public static function works() {
		return wp_using_ext_object_cache() || self::count_in_table( 'test', 1, self::WINDOW ) > 0;
	}

	/**
	 * What an address is counted as. An IPv6 connection has a network of at least 64 bits to itself and can send every
	 * request from another address of it, so the network is what counts.
	 *
	 * @param string $ip IP address.
	 * @return string
	 */
	public static function counted_as( $ip ) {
		return Ip::normalize_range( Ip::in_ranges( $ip, array( Ip::PUBLIC_IPV6 ) ) ? $ip . '/64' : $ip );
	}

	/**
	 * Counts in the object cache.
	 *
	 * @param string $address Address or network.
	 * @param int    $limit   Requests per minute.
	 * @param int    $seconds How long an address stays limited.
	 * @return int Requests so far, more than the limit while the address is limited, 0 when the cache cannot count.
	 */
	private static function count_in_cache( $address, $limit, $seconds ) {
		if ( Network::is_on() ) {
			wp_cache_add_global_groups( self::GROUP ); // Otherwise each site of the network would have a count of its own.
		}
		$name = md5( $address );
		if ( wp_cache_get( 'limited_' . $name, self::GROUP ) ) {
			return $limit + 1;
		}
		$key = 'count_' . $name . '_' . intdiv( time(), self::WINDOW );
		if ( wp_cache_add( $key, 1, self::GROUP, 2 * self::WINDOW ) ) {
			return 1;
		}
		$count = (int) wp_cache_incr( $key, 1, self::GROUP );
		if ( $count > $limit ) {
			wp_cache_set( 'limited_' . $name, 1, self::GROUP, $seconds );
		}
		return $count;
	}

	/**
	 * Counts in the table.
	 *
	 * "ends_at" is the end of the minute, and the end of the limit once there were too many. The database sets the columns
	 * from left to right, so the second one sees the new count. The count stops one above the first refused request:
	 * from then on the row stays the same until its time is over. LAST_INSERT_ID() hands the count to the client without
	 * a second query.
	 *
	 * @param string $address Address or network.
	 * @param int    $limit   Requests per minute.
	 * @param int    $seconds How long an address stays limited.
	 * @return int Requests so far, more than the limit while the address is limited, 0 when the database failed.
	 */
	private static function count_in_table( $address, $limit, $seconds ) {
		global $wpdb;
		if ( 1 === random_int( 1, self::PRUNE_EVERY ) ) {
			self::prune( self::PRUNE_ROWS );
		}
		$table = esc_sql( Schema::table( 'rates' ) );
		$now   = time();
		// Where the statement does not work, each request would add an entry to the error log. The settings say it instead.
		$was_quiet = $wpdb->suppress_errors( true );
		$done      = $wpdb->query(
			$wpdb->prepare(
				"INSERT INTO {$table} (address, hits, ends_at) VALUES (%s, LAST_INSERT_ID(1), %d) ON DUPLICATE KEY UPDATE hits = LAST_INSERT_ID(IF(ends_at <= %d, 1, LEAST(hits + 1, %d))), ends_at = CASE hits WHEN 1 THEN %d WHEN %d THEN %d ELSE ends_at END",
				$address,
				$now + self::WINDOW,
				$now,
				$limit + 2,
				$now + self::WINDOW,
				$limit + 1,
				$now + $seconds
			)
		);
		$wpdb->suppress_errors( $was_quiet );
		return false === $done ? 0 : (int) $wpdb->insert_id;
	}

	/**
	 * Deletes counts whose time is over.
	 *
	 * @param int $rows Maximum number of rows.
	 */
	public static function prune( $rows ) {
		global $wpdb;
		$table = esc_sql( Schema::table( 'rates' ) );
		$wpdb->query( $wpdb->prepare( "DELETE FROM {$table} WHERE ends_at <= %d LIMIT %d", time(), $rows ) );
	}

	/**
	 * Deletes all counts in the table. Those in the object cache expire.
	 */
	public static function clear() {
		global $wpdb;
		$table = esc_sql( Schema::table( 'rates' ) );
		$wpdb->query( "DELETE FROM {$table}" );
	}
}
