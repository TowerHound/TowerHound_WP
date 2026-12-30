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
 * Stores blocked requests, login lockouts, requests that the firewall could not check completely ("limit"), requests
 * that matched a rule that only records and, in log only mode, requests that it would have blocked.
 */
final class Log {

	const MAX_ROWS = 20000;

	/** Entries that add_for_each_target() makes for one address and rule. */
	const MAX_TARGETS = 10;

	/** Entries per hour because of the country. A site can have many visitors from there, who must not push everything else out. */
	const MAX_COUNTRY = 20;

	/** What happened to a request: it was refused, let through because of the log only mode, or matched a rule that only records. */
	const REFUSED  = 0;
	const LOG_ONLY = 1;
	const RECORDED = 2;

	/** Requests that can be listed on their own: name => condition. */
	const KINDS = array(
		''         => "category <> 'login'",
		'blocked'  => "category NOT IN ('login', 'limit') AND log_only = 0",
		'log_only' => 'log_only = 1',
		'recorded' => 'log_only = 2',
	);

	/**
	 * Adds an entry. Every value is sanitized here, whoever the caller is.
	 *
	 * @param array $entry {ip, rule_id, category, method, uri, target, location, excerpt, user_agent}, target is optional.
	 * @param int   $what  REFUSED, LOG_ONLY or RECORDED.
	 * @param int   $time  When it happened, 0 for now.
	 */
	public static function add( array $entry, $what = self::REFUSED, $time = 0 ) {
		global $wpdb;
		$wpdb->insert(
			Schema::table( 'firewall_log' ),
			array(
				'created_at' => $time > 0 ? $time : time(),
				'log_only'   => $what,
			) + self::sanitize( $entry ),
			array( '%d', '%d', '%s', '%s', '%s', '%s', '%s', '%s', '%s', '%s', '%s' )
		);
	}

	/**
	 * Adds an entry unless there is one for the same address and rule already.
	 *
	 * @param array $entry   See add().
	 * @param int   $seconds How far to look back.
	 * @param int   $what    See add().
	 * @param int   $time    See add().
	 * @param int   $max     Entries for the same rule in this time, whatever the address, 0 for any number.
	 */
	public static function add_once( array $entry, $seconds, $what = self::REFUSED, $time = 0, $max = 0 ) {
		global $wpdb;
		$time  = $time > 0 ? $time : time();
		$table = esc_sql( Schema::table( 'firewall_log' ) );
		$known = $wpdb->get_var( $wpdb->prepare( "SELECT id FROM {$table} WHERE ip = %s AND rule_id = %s AND created_at > %d LIMIT 1", $entry['ip'], $entry['rule_id'], $time - $seconds ) );
		if ( null !== $known ) {
			return;
		}
		if ( $max > 0 && (int) $wpdb->get_var( $wpdb->prepare( "SELECT COUNT(*) FROM {$table} WHERE rule_id = %s AND created_at > %d", $entry['rule_id'], $time - $seconds ) ) >= $max ) {
			return;
		}
		self::add( $entry, $what, $time );
	}

	/**
	 * Adds an entry unless there is one for the same address, rule and target already, or there are many for the address and
	 * rule. A harmless request must not keep the next one, to another path or with other parameters, out of the log.
	 *
	 * @param array $entry   See add().
	 * @param int   $seconds How far to look back.
	 * @param int   $what    See add().
	 * @param int   $time    See add().
	 */
	public static function add_for_each_target( array $entry, $seconds, $what = self::REFUSED, $time = 0 ) {
		global $wpdb;
		$time  = $time > 0 ? $time : time();
		$table = esc_sql( Schema::table( 'firewall_log' ) );
		$known = $wpdb->get_results( $wpdb->prepare( "SELECT uri, target FROM {$table} WHERE ip = %s AND rule_id = %s AND created_at > %d LIMIT %d", $entry['ip'], $entry['rule_id'], $time - $seconds, self::MAX_TARGETS ), ARRAY_A );
		if ( count( $known ) >= self::MAX_TARGETS ) {
			return;
		}
		$row = self::sanitize( $entry );
		foreach ( $known as $other ) {
			if ( self::outline( $other['uri'] ) === self::outline( $row['uri'] ) && (string) $other['target'] === $row['target'] ) {
				return;
			}
		}
		self::add( $entry, $what, $time );
	}

	/**
	 * What two stored addresses have in common when they lead to the same code: the path and the names of the parameters. A
	 * plugin can act on a parameter of any name. An address that was cut is compared as a whole, see Request::cut().
	 *
	 * @param string $uri Address.
	 * @return string[]
	 */
	private static function outline( $uri ) {
		if ( self::is_cut( $uri ) ) {
			return array( $uri );
		}
		$parts = explode( '?', $uri, 2 );
		$names = array();
		foreach ( explode( '&', isset( $parts[1] ) ? $parts[1] : '' ) as $field ) {
			$names[] = explode( '[', urldecode( explode( '=', $field, 2 )[0] ), 2 )[0];
		}
		$names = array_unique( $names );
		sort( $names, SORT_STRING );
		return array_merge( array( $parts[0] ), $names );
	}

	/**
	 * Whether a stored address was cut. Cutting can take an encoded character with it, so it is up to two bytes shorter.
	 *
	 * @param string $uri Address.
	 * @return bool
	 */
	public static function is_cut( $uri ) {
		return strlen( $uri ) >= Request::MAX_URI - 2;
	}

	/**
	 * Sanitizes an entry and cuts the values to the size of their columns.
	 *
	 * @param array $entry Entry, see add().
	 * @return string[]
	 */
	public static function sanitize( array $entry ) {
		return array(
			'ip'         => self::text( $entry['ip'], 45 ),
			'rule_id'    => self::text( $entry['rule_id'], 64 ),
			'category'   => self::text( $entry['category'], 20 ),
			'method'     => self::text( $entry['method'], 10 ),
			'uri'        => Request::cut( self::uri( $entry['uri'], PHP_INT_MAX ), Request::MAX_URI ),
			'target'     => isset( $entry['target'] ) ? substr( (string) preg_replace( '/[^\w.~%=&+\-]/', '', $entry['target'] ), 0, Request::MAX_TARGET ) : '', // URL-encoded.
			'location'   => self::text( $entry['location'], 191 ),
			'excerpt'    => self::text( $entry['excerpt'], 500 ),
			'user_agent' => self::text( $entry['user_agent'], 255 ),
		);
	}

	/**
	 * Sanitizes a line of text.
	 *
	 * Angle brackets become square brackets first. sanitize_text_field() would otherwise remove a tag with all of its
	 * content, and the log would no longer show why a request was blocked.
	 *
	 * @param mixed $value  Raw value.
	 * @param int   $length Maximum number of characters.
	 * @return string
	 */
	public static function text( $value, $length ) {
		$value = str_replace( array( '<', '>' ), array( '[', ']' ), wp_check_invalid_utf8( (string) $value, true ) );
		return mb_substr( sanitize_text_field( $value ), 0, $length );
	}

	/**
	 * Sanitizes a request address.
	 *
	 * Characters that do not belong in an address are percent-encoded first, because esc_url_raw() would drop them.
	 *
	 * @param mixed $value  Raw value.
	 * @param int   $length Maximum number of characters.
	 * @return string
	 */
	public static function uri( $value, $length ) {
		return substr( esc_url_raw( Request::drop_breaks( Request::encode( (string) $value ) ) ), 0, $length );
	}

	/**
	 * One entry.
	 *
	 * @param int $id Entry ID.
	 * @return array|null
	 */
	public static function get( $id ) {
		global $wpdb;
		$table = esc_sql( Schema::table( 'firewall_log' ) );
		return $wpdb->get_row( $wpdb->prepare( "SELECT * FROM {$table} WHERE id = %d", $id ), ARRAY_A );
	}

	/**
	 * Lists requests, newest first. Login lockouts are not included.
	 *
	 * @param int    $limit  Page size.
	 * @param string $search Part of the IP address or request address, empty for all.
	 * @param string $kind   Key of KINDS.
	 * @return array[]
	 */
	public static function requests( $limit, $search = '', $kind = '' ) {
		global $wpdb;
		$table = esc_sql( Schema::table( 'firewall_log' ) );
		$which = self::KINDS[ $kind ];
		$like  = '%' . $wpdb->esc_like( $search ) . '%';
		return (array) $wpdb->get_results( $wpdb->prepare( "SELECT * FROM {$table} WHERE {$which} AND (ip LIKE %s OR uri LIKE %s) ORDER BY created_at DESC, id DESC LIMIT %d", $like, $like, $limit ), ARRAY_A ); // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter -- KINDS is a constant.
	}

	/**
	 * Number of requests in the list, see requests().
	 *
	 * @param string $search Part of the IP address or request address, empty for all.
	 * @param string $kind   Key of KINDS.
	 * @return int
	 */
	public static function count_requests( $search = '', $kind = '' ) {
		global $wpdb;
		$table = esc_sql( Schema::table( 'firewall_log' ) );
		$which = self::KINDS[ $kind ];
		$like  = '%' . $wpdb->esc_like( $search ) . '%';
		return (int) $wpdb->get_var( $wpdb->prepare( "SELECT COUNT(*) FROM {$table} WHERE {$which} AND (ip LIKE %s OR uri LIKE %s)", $like, $like ) ); // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter -- KINDS is a constant.
	}

	/**
	 * Number of requests that would have been blocked.
	 *
	 * @param int $since Unix time.
	 * @return int
	 */
	public static function count_log_only( $since ) {
		global $wpdb;
		$table = esc_sql( Schema::table( 'firewall_log' ) );
		return (int) $wpdb->get_var( $wpdb->prepare( "SELECT COUNT(*) FROM {$table} WHERE created_at >= %d AND log_only = 1", $since ) );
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
		return (array) $wpdb->get_results( $wpdb->prepare( "SELECT ip, COUNT(*) AS n, MAX(created_at) AS last FROM {$table} WHERE ip LIKE %s AND category NOT IN ('login', 'limit') AND log_only = 0 GROUP BY ip ORDER BY last DESC LIMIT %d", $wpdb->esc_like( $search ) . '%', $limit ), ARRAY_A );
	}

	/**
	 * Blocked requests per hour, without login lockouts and requests that were let through.
	 *
	 * @param int $since Unix time of the start of the first hour.
	 * @param int $hours Number of hours.
	 * @return int[] One number per hour, oldest first.
	 */
	public static function hourly( $since, $hours ) {
		global $wpdb;
		$table = esc_sql( Schema::table( 'firewall_log' ) );
		$bars  = array_fill( 0, $hours, 0 );
		$rows  = (array) $wpdb->get_results( $wpdb->prepare( "SELECT FLOOR((created_at - %d) / 3600) AS slot, COUNT(*) AS n FROM {$table} WHERE created_at >= %d AND category NOT IN ('login', 'limit') AND log_only = 0 GROUP BY slot", $since, $since ), ARRAY_A );
		foreach ( $rows as $row ) {
			$slot = min( $hours - 1, (int) $row['slot'] );
			if ( isset( $bars[ $slot ] ) ) {
				$bars[ $slot ] += (int) $row['n'];
			}
		}
		return $bars;
	}

	/**
	 * Blocked requests per attack type, most frequent first, without login lockouts and requests that were let through.
	 *
	 * @param int $since Unix time.
	 * @return int[] Category => count.
	 */
	public static function by_category( $since ) {
		global $wpdb;
		$table  = esc_sql( Schema::table( 'firewall_log' ) );
		$counts = array();
		foreach ( (array) $wpdb->get_results( $wpdb->prepare( "SELECT category, COUNT(*) AS n FROM {$table} WHERE created_at >= %d AND category NOT IN ('login', 'limit') AND log_only = 0 GROUP BY category ORDER BY n DESC, category", $since ), ARRAY_A ) as $row ) {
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
