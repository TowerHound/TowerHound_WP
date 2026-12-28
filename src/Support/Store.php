<?php
/**
 * Small values that must not be WordPress options.
 *
 * @package TowerHound
 */

namespace TowerHound\Support;

defined( 'ABSPATH' ) || exit;

// phpcs:disable WordPress.DB.DirectDatabaseQuery -- own table, no WordPress API exists for it.
// phpcs:disable WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- table names come from Schema::table().

/**
 * Keeps what decides who may change files: the connection to TowerHound and the password confirmation.
 *
 * An administrator can write every option, and so every transient, on wp-admin/options.php without a password. A filter
 * on the name of an option does not prevent that, because the database finds the same row under other names (upper case,
 * accents). WordPress has no screen that writes to this table.
 */
final class Store {

	/**
	 * Reads a value.
	 *
	 * @param string $name Name.
	 * @return string Empty when there is none or it expired.
	 */
	public static function get( $name ) {
		global $wpdb;
		$table = esc_sql( Schema::table( 'store' ) );
		return (string) $wpdb->get_var( $wpdb->prepare( "SELECT value FROM {$table} WHERE name = %s AND (expires_at = 0 OR expires_at > %d)", $name, time() ) );
	}

	/**
	 * Writes a value.
	 *
	 * @param string $name       Name.
	 * @param string $value      Value.
	 * @param int    $expires_at Unix time, 0 for never.
	 * @return bool Whether it is stored.
	 */
	public static function set( $name, $value, $expires_at = 0 ) {
		global $wpdb;
		self::prune();
		$row = array(
			'name'       => $name,
			'value'      => $value,
			'expires_at' => $expires_at,
		);
		return (bool) $wpdb->replace( Schema::table( 'store' ), $row, array( '%s', '%s', '%d' ) );
	}

	/**
	 * Replaces a value if it is still the one that was read. The database does this in one step, so a value that another
	 * request changed or deleted in the meantime is not overwritten or brought back.
	 *
	 * @param string $name      Name.
	 * @param string $old       Value that was read, empty for none.
	 * @param string $new_value New value, not empty. It never expires.
	 * @return bool False when it is another one now or nothing can be stored.
	 */
	public static function swap( $name, $old, $new_value ) {
		global $wpdb;
		if ( $old === $new_value ) {
			return self::get( $name ) === $old; // The database does not count a row that stays the same.
		}
		$table = esc_sql( Schema::table( 'store' ) );
		$sql   = '' === $old
			? $wpdb->prepare( "INSERT IGNORE INTO {$table} (name, value, expires_at) VALUES (%s, %s, 0)", $name, $new_value )
			: $wpdb->prepare( "UPDATE {$table} SET value = %s WHERE name = %s AND MD5(value) = %s", $new_value, $name, md5( $old ) ); // The column ignores upper and lower case, key pairs do not.
		// When a query fails, WordPress writes all of it to the error log. This one can contain the private key of the site.
		$was_quiet = $wpdb->suppress_errors( true );
		$changed   = $wpdb->query( $sql ); // phpcs:ignore WordPress.DB.PreparedSQL.NotPrepared,PluginCheck.Security.DirectDB.UnescapedDBParameter -- prepared above.
		$wpdb->suppress_errors( $was_quiet );
		return 1 === (int) $changed;
	}

	/**
	 * Deletes a value.
	 *
	 * @param string $name Name.
	 */
	public static function delete( $name ) {
		global $wpdb;
		$wpdb->delete( Schema::table( 'store' ), array( 'name' => $name ) );
	}

	/**
	 * Adds one to a counter, unless it reached its limit. The database does this in one step, so requests at the same
	 * moment do not get more than the limit.
	 *
	 * @param string $name       Name.
	 * @param int    $limit      Highest number.
	 * @param int    $expires_at Unix time at which the counter starts again, moved on by each count.
	 * @return bool False when the limit is reached or nothing can be stored.
	 */
	public static function count( $name, $limit, $expires_at ) {
		global $wpdb;
		$table = esc_sql( Schema::table( 'store' ) );
		self::prune();
		$wpdb->query( $wpdb->prepare( "INSERT IGNORE INTO {$table} (name, value, expires_at) VALUES (%s, '0', %d)", $name, $expires_at ) );
		return 1 === (int) $wpdb->query( $wpdb->prepare( "UPDATE {$table} SET value = value + 1, expires_at = %d WHERE name = %s AND value + 0 < %d", $expires_at, $name, $limit ) );
	}

	/**
	 * Adds to a counter without a limit.
	 *
	 * @param string $name       Name.
	 * @param int    $by         Number to add.
	 * @param int    $expires_at Unix time at which the counter is deleted.
	 */
	public static function increase( $name, $by, $expires_at ) {
		global $wpdb;
		$table = esc_sql( Schema::table( 'store' ) );
		if ( ! $wpdb->query( $wpdb->prepare( "UPDATE {$table} SET value = value + %d WHERE name = %s", $by, $name ) ) ) {
			// Once a day for a daily counter. Of two requests at the same moment one may not be counted.
			self::prune();
			$wpdb->query( $wpdb->prepare( "INSERT IGNORE INTO {$table} (name, value, expires_at) VALUES (%s, %s, %d)", $name, (string) $by, $expires_at ) );
		}
	}

	/**
	 * Sum of the counters whose names start with a text.
	 *
	 * @param string $start Start of the names.
	 * @return int
	 */
	public static function sum( $start ) {
		global $wpdb;
		$table = esc_sql( Schema::table( 'store' ) );
		return (int) $wpdb->get_var( $wpdb->prepare( "SELECT SUM(value + 0) FROM {$table} WHERE name LIKE %s AND expires_at > %d", $wpdb->esc_like( $start ) . '%', time() ) );
	}

	/**
	 * Raises a number. It never goes down, whatever other requests do at the same moment.
	 *
	 * @param string $name   Name.
	 * @param int    $number Number.
	 * @return bool Whether the stored one is at least as high now.
	 */
	public static function raise( $name, $number ) {
		for ( $try = 0; $try < 5; $try++ ) {
			$stored = self::get( $name );
			if ( (int) $stored >= $number || self::swap( $name, $stored, (string) $number ) ) {
				return true;
			}
		}
		return false;
	}

	/**
	 * Deletes what expired.
	 */
	private static function prune() {
		global $wpdb;
		$table = esc_sql( Schema::table( 'store' ) );
		$wpdb->query( $wpdb->prepare( "DELETE FROM {$table} WHERE expires_at > 0 AND expires_at <= %d", time() ) );
	}
}
