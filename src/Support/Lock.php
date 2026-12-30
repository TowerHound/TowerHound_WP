<?php
/**
 * A lock that only one request can hold.
 *
 * @package TowerHound
 */

namespace TowerHound\Support;

defined( 'ABSPATH' ) || exit;

// phpcs:disable WordPress.DB.DirectDatabaseQuery -- the options API reads from caches and cannot tell who came first.
// phpcs:disable WordPress.DB.PreparedSQL.InterpolatedNotPrepared,PluginCheck.Security.DirectDB.UnescapedDBParameter -- name of a WordPress table.

/**
 * A row in the options table. The database decides who gets it: every step is a single statement that affects the row
 * for one request only. A lock whose owner was killed expires.
 */
final class Lock {

	/** Start of the option names. */
	const PREFIX = 'towerhound_lock_';

	/**
	 * Option name.
	 *
	 * @var string
	 */
	private $name;

	/**
	 * Seconds until the lock expires.
	 *
	 * @var int
	 */
	private $seconds;

	/**
	 * Stored value while this object holds the lock, otherwise empty.
	 *
	 * @var string
	 */
	private $value = '';

	/**
	 * Constructor.
	 *
	 * @param string $name    Name.
	 * @param int    $seconds Seconds until the lock expires, longer than the work can take.
	 */
	public function __construct( $name, $seconds ) {
		$this->name    = self::PREFIX . $name;
		$this->seconds = $seconds;
	}

	/**
	 * Takes the lock.
	 *
	 * @return bool False when someone else has it.
	 */
	public function take() {
		global $wpdb;
		$table = self::table();
		$value = $this->value();
		if ( 1 === (int) $wpdb->query( $wpdb->prepare( "INSERT IGNORE INTO {$table} (option_name, option_value, autoload) VALUES (%s, %s, 'no')", $this->name, $value ) ) ) {
			$this->value = $value;
			return true;
		}
		$old = (string) $wpdb->get_var( $wpdb->prepare( "SELECT option_value FROM {$table} WHERE option_name = %s", $this->name ) );
		return '' !== $old && (int) $old < time() && $this->swap( $old, $value );
	}

	/**
	 * Starts the time again.
	 *
	 * @return bool False when the lock expired and someone else took it.
	 */
	public function renew() {
		return '' !== $this->value && $this->swap( $this->value, $this->value() );
	}

	/**
	 * Gives the lock back. Does nothing when this object does not hold it.
	 */
	public function release() {
		global $wpdb;
		if ( '' !== $this->value ) {
			$table = self::table();
			$wpdb->query( $wpdb->prepare( "DELETE FROM {$table} WHERE option_name = %s AND option_value = %s", $this->name, $this->value ) );
			$this->value = '';
		}
	}

	/**
	 * Replaces the stored value if it is still the expected one.
	 *
	 * @param string $old       Expected value.
	 * @param string $new_value New value.
	 * @return bool
	 */
	private function swap( $old, $new_value ) {
		global $wpdb;
		$table       = self::table();
		$done        = 1 === (int) $wpdb->query( $wpdb->prepare( "UPDATE {$table} SET option_value = %s WHERE option_name = %s AND option_value = %s", $new_value, $this->name, $old ) );
		$this->value = $done ? $new_value : '';
		return $done;
	}

	/**
	 * Options table. A network has one per site, and all sites must see the same lock.
	 *
	 * @return string
	 */
	private static function table() {
		return Network::prefix() . 'options';
	}

	/**
	 * A value that starts with the time of expiry and belongs to one request.
	 *
	 * @return string
	 */
	private function value() {
		return ( time() + $this->seconds ) . '|' . bin2hex( random_bytes( 16 ) );
	}
}
