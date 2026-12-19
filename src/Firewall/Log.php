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
	 * Lists entries, newest first.
	 *
	 * @param int $limit  Page size.
	 * @param int $offset Offset.
	 * @return array[]
	 */
	public static function query( $limit, $offset ) {
		global $wpdb;
		$table = esc_sql( Schema::table( 'firewall_log' ) );
		return (array) $wpdb->get_results( $wpdb->prepare( "SELECT * FROM {$table} ORDER BY id DESC LIMIT %d OFFSET %d", $limit, $offset ), ARRAY_A );
	}

	/**
	 * Number of entries, optionally since a time and in a category.
	 *
	 * @param int    $since    Unix time, 0 for all.
	 * @param string $category Category, empty for all.
	 * @return int
	 */
	public static function count( $since = 0, $category = '' ) {
		global $wpdb;
		$table = esc_sql( Schema::table( 'firewall_log' ) );
		if ( '' === $category ) {
			return (int) $wpdb->get_var( $wpdb->prepare( "SELECT COUNT(*) FROM {$table} WHERE created_at >= %d", $since ) );
		}
		return (int) $wpdb->get_var( $wpdb->prepare( "SELECT COUNT(*) FROM {$table} WHERE created_at >= %d AND category = %s", $since, $category ) );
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
