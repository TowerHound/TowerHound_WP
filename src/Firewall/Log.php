<?php
/**
 * Firewall log storage.
 *
 * @package TowerHound
 */

namespace TowerHound\Firewall;

use TowerHound\Support\Schema;

defined( 'ABSPATH' ) || exit;

// phpcs:disable WordPress.DB.DirectDatabaseQuery -- own tables, no WordPress API exists for them.
// phpcs:disable WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- table names come from Schema::table().

/**
 * Stores blocked requests and login lockouts.
 */
final class Log {

	const MAX_ROWS = 20000;

	/**
	 * Adds an entry.
	 *
	 * @param array $entry {ip, rule_id, category, method, uri, location, excerpt, user_agent}.
	 */
	public static function add( array $entry ) {
		global $wpdb;
		$wpdb->insert(
			Schema::table( 'firewall_log' ),
			array(
				'created_at' => time(),
				'ip'         => substr( (string) $entry['ip'], 0, 45 ),
				'rule_id'    => substr( (string) $entry['rule_id'], 0, 64 ),
				'category'   => substr( (string) $entry['category'], 0, 20 ),
				'method'     => substr( (string) $entry['method'], 0, 10 ),
				'uri'        => substr( (string) $entry['uri'], 0, 1000 ),
				'location'   => substr( (string) $entry['location'], 0, 191 ),
				'excerpt'    => substr( (string) $entry['excerpt'], 0, 500 ),
				'user_agent' => substr( (string) $entry['user_agent'], 0, 255 ),
			),
			array( '%d', '%s', '%s', '%s', '%s', '%s', '%s', '%s', '%s' )
		);
	}

	/**
	 * Lists blocked requests, newest first. Login lockouts are not included.
	 *
	 * @param int    $limit  Page size.
	 * @param string $search Part of the IP address or request address, empty for all.
	 * @return array[]
	 */
	public static function requests( $limit, $search = '' ) {
		global $wpdb;
		$table = esc_sql( Schema::table( 'firewall_log' ) );
		$like  = '%' . $wpdb->esc_like( $search ) . '%';
		return (array) $wpdb->get_results( $wpdb->prepare( "SELECT * FROM {$table} WHERE category <> 'login' AND (ip LIKE %s OR uri LIKE %s) ORDER BY id DESC LIMIT %d", $like, $like, $limit ), ARRAY_A );
	}

	/**
	 * Number of blocked requests that match a search.
	 *
	 * @param string $search Part of the IP address or request address, empty for all.
	 * @return int
	 */
	public static function count_requests( $search = '' ) {
		global $wpdb;
		$table = esc_sql( Schema::table( 'firewall_log' ) );
		$like  = '%' . $wpdb->esc_like( $search ) . '%';
		return (int) $wpdb->get_var( $wpdb->prepare( "SELECT COUNT(*) FROM {$table} WHERE category <> 'login' AND (ip LIKE %s OR uri LIKE %s)", $like, $like ) );
	}

	/**
	 * Addresses that match a search, most recent first.
	 *
	 * @param string $search Start of an IP address.
	 * @param int    $limit  Maximum rows.
	 * @return array[] {ip, n, last}
	 */
	public static function find_ips( $search, $limit ) {
		global $wpdb;
		$table = esc_sql( Schema::table( 'firewall_log' ) );
		return (array) $wpdb->get_results( $wpdb->prepare( "SELECT ip, COUNT(*) AS n, MAX(created_at) AS last FROM {$table} WHERE ip LIKE %s AND category <> 'login' GROUP BY ip ORDER BY last DESC LIMIT %d", $wpdb->esc_like( $search ) . '%', $limit ), ARRAY_A );
	}

	/**
	 * Blocked requests per hour. Login lockouts are not included.
	 *
	 * @param int $since Unix time of the start of the first hour.
	 * @param int $hours Number of hours.
	 * @return int[] One number per hour, oldest first.
	 */
	public static function hourly( $since, $hours ) {
		global $wpdb;
		$table = esc_sql( Schema::table( 'firewall_log' ) );
		$bars  = array_fill( 0, $hours, 0 );
		$rows  = (array) $wpdb->get_results( $wpdb->prepare( "SELECT FLOOR((created_at - %d) / 3600) AS slot, COUNT(*) AS n FROM {$table} WHERE created_at >= %d AND category <> 'login' GROUP BY slot", $since, $since ), ARRAY_A );
		foreach ( $rows as $row ) {
			$slot = min( $hours - 1, (int) $row['slot'] );
			if ( isset( $bars[ $slot ] ) ) {
				$bars[ $slot ] += (int) $row['n'];
			}
		}
		return $bars;
	}

	/**
	 * Blocked requests per attack type, most frequent first. Login lockouts are not included.
	 *
	 * @param int $since Unix time.
	 * @return int[] Category => count.
	 */
	public static function by_category( $since ) {
		global $wpdb;
		$table  = esc_sql( Schema::table( 'firewall_log' ) );
		$counts = array();
		foreach ( (array) $wpdb->get_results( $wpdb->prepare( "SELECT category, COUNT(*) AS n FROM {$table} WHERE created_at >= %d AND category <> 'login' GROUP BY category ORDER BY n DESC, category", $since ), ARRAY_A ) as $row ) {
			$counts[ $row['category'] ] = (int) $row['n'];
		}
		return $counts;
	}

	/**
	 * Number of entries since a time, including login lockouts.
	 *
	 * @param int $since Unix time, 0 for all.
	 * @return int
	 */
	public static function count( $since = 0 ) {
		global $wpdb;
		$table = esc_sql( Schema::table( 'firewall_log' ) );
		return (int) $wpdb->get_var( $wpdb->prepare( "SELECT COUNT(*) FROM {$table} WHERE created_at >= %d", $since ) );
	}

	/**
	 * Deletes all entries.
	 */
	public static function clear() {
		global $wpdb;
		$table = esc_sql( Schema::table( 'firewall_log' ) );
		$wpdb->query( "DELETE FROM {$table}" );
	}

	/**
	 * Deletes entries older than the given time and keeps at most MAX_ROWS entries.
	 *
	 * @param int $before Unix time.
	 */
	public static function prune( $before ) {
		global $wpdb;
		$table = esc_sql( Schema::table( 'firewall_log' ) );
		$wpdb->query( $wpdb->prepare( "DELETE FROM {$table} WHERE created_at < %d", $before ) );
		$cutoff = $wpdb->get_var( $wpdb->prepare( "SELECT id FROM {$table} ORDER BY id DESC LIMIT 1 OFFSET %d", self::MAX_ROWS ) );
		if ( null !== $cutoff ) {
			$wpdb->query( $wpdb->prepare( "DELETE FROM {$table} WHERE id <= %d", (int) $cutoff ) );
		}
	}
}
