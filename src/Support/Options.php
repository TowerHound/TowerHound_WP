<?php
/**
 * Options of the plugin.
 *
 * @package TowerHound
 */

namespace TowerHound\Support;

defined( 'ABSPATH' ) || exit;

// phpcs:disable WordPress.DB.DirectDatabaseQuery -- the options API cannot find options by the start of their names.

/**
 * The options API of WordPress, for the whole network where there is one. Nobody but a network administrator can write network
 * options, also not on wp-admin/options.php of the main site.
 */
final class Options {

	/** Start of the names of all options. */
	const PREFIX = 'towerhound_';

	/**
	 * What every request needs. WordPress loads the autoloaded options of a site at once, but network options one by one.
	 */
	const EVERY_REQUEST = array( 'towerhound_db_version', 'towerhound_boot', 'towerhound_blocks', 'towerhound_live', 'towerhound_live_panel', 'towerhound_early', 'towerhound_firewall_rules' );

	/**
	 * Whether they were loaded.
	 *
	 * @var bool
	 */
	private static $is_primed = false;

	/**
	 * Reads an option.
	 *
	 * @param string $name     Name.
	 * @param mixed  $fallback What to return when it does not exist.
	 * @return mixed
	 */
	public static function get( $name, $fallback = false ) {
		if ( ! Network::is_on() ) {
			return get_option( $name, $fallback );
		}
		if ( ! self::$is_primed ) {
			self::$is_primed = true;
			if ( function_exists( 'wp_prime_network_option_caches' ) ) { // Since WordPress 6.6.
				wp_prime_network_option_caches( null, self::EVERY_REQUEST );
			}
		}
		return get_network_option( null, $name, $fallback );
	}

	/**
	 * Creates an option unless it exists.
	 *
	 * @param string $name     Name.
	 * @param mixed  $value    Value.
	 * @param bool   $autoload Whether every request needs it.
	 */
	public static function add( $name, $value, $autoload ) {
		if ( Network::is_on() ) {
			add_network_option( null, $name, $value );
		} else {
			add_option( $name, $value, '', $autoload );
		}
	}

	/**
	 * Writes an option.
	 *
	 * @param string $name     Name.
	 * @param mixed  $value    Value.
	 * @param bool   $autoload Whether every request needs it.
	 * @return bool False when nothing changed or it could not be stored.
	 */
	public static function update( $name, $value, $autoload ) {
		return Network::is_on() ? update_network_option( null, $name, $value ) : update_option( $name, $value, $autoload );
	}

	/**
	 * Deletes an option.
	 *
	 * @param string $name Name.
	 */
	public static function delete( $name ) {
		if ( Network::is_on() ) {
			delete_network_option( null, $name );
		} else {
			delete_option( $name );
		}
	}

	/**
	 * Has options read from the database again, because another request may have changed them.
	 *
	 * @param string[] $names Names.
	 */
	public static function forget( array $names ) {
		$start = '';
		$group = 'options';
		if ( Network::is_on() ) {
			$start = get_current_network_id() . ':';
			$group = 'site-options';
		} else {
			$names[] = 'alloptions';
		}
		$names[] = 'notoptions';
		foreach ( $names as $name ) {
			wp_cache_delete( $start . $name, $group );
		}
	}

	/**
	 * Calls a function with the name of every option that was changed.
	 *
	 * @param callable $callback Function.
	 */
	public static function on_change( callable $callback ) {
		foreach ( Network::is_on() ? array( 'add_site_option', 'update_site_option', 'delete_site_option' ) : array( 'added_option', 'updated_option', 'deleted_option' ) as $hook ) {
			add_action( $hook, $callback );
		}
	}

	/**
	 * Reads a value that is kept for some time.
	 *
	 * @param string $name Name.
	 * @return mixed False when there is none.
	 */
	public static function get_cached( $name ) {
		return Network::is_on() ? get_site_transient( $name ) : get_transient( $name );
	}

	/**
	 * Keeps a value for some time.
	 *
	 * @param string $name    Name.
	 * @param mixed  $value   Value.
	 * @param int    $seconds Seconds.
	 */
	public static function set_cached( $name, $value, $seconds ) {
		if ( Network::is_on() ) {
			set_site_transient( $name, $value, $seconds );
		} else {
			set_transient( $name, $value, $seconds );
		}
	}

	/**
	 * Deletes a value that was kept.
	 *
	 * @param string $name Name.
	 */
	public static function delete_cached( $name ) {
		if ( Network::is_on() ) {
			delete_site_transient( $name );
		} else {
			delete_transient( $name );
		}
	}

	/**
	 * Network options whose names start with a text.
	 *
	 * @param string $start Start of the names.
	 * @return array Name => value.
	 */
	public static function starting_with( $start ) {
		global $wpdb;
		$names = $wpdb->get_col( $wpdb->prepare( "SELECT meta_key FROM {$wpdb->sitemeta} WHERE site_id = %d AND meta_key LIKE %s", get_current_network_id(), $wpdb->esc_like( $start ) . '%' ) );
		$found = array();
		foreach ( $names as $name ) {
			$found[ $name ] = self::get( $name );
		}
		return $found;
	}

	/**
	 * Takes over the options from the time before the site became a network. They belong to the main site then. What the network
	 * has already stays as it is.
	 */
	public static function adopt() {
		if ( ! Network::is_on() ) {
			return;
		}
		Network::on_main_site(
			function () {
				global $wpdb;
				$names = $wpdb->get_col( $wpdb->prepare( "SELECT option_name FROM {$wpdb->options} WHERE option_name LIKE %s AND option_name NOT LIKE %s", $wpdb->esc_like( self::PREFIX ) . '%', $wpdb->esc_like( Lock::PREFIX ) . '%' ) );
				foreach ( $names as $name ) {
					add_network_option( null, $name, get_option( $name ) );
					delete_option( $name );
				}
				self::delete_cached_of_site();
			}
		);
	}

	/**
	 * Deletes everything that is kept for some time and all locks (uninstall only).
	 */
	public static function clean_up() {
		foreach ( Network::is_on() ? array_keys( self::starting_with( '_site_transient_' . self::PREFIX ) ) : array() as $name ) {
			delete_site_transient( substr( $name, strlen( '_site_transient_' ) ) );
		}
		Network::on_main_site(
			function () {
				global $wpdb;
				$wpdb->query( $wpdb->prepare( "DELETE FROM {$wpdb->options} WHERE option_name LIKE %s", $wpdb->esc_like( Lock::PREFIX ) . '%' ) );
				self::delete_cached_of_site();
			}
		);
	}

	/**
	 * Deletes what the current site keeps for some time.
	 */
	private static function delete_cached_of_site() {
		global $wpdb;
		$wpdb->query( $wpdb->prepare( "DELETE FROM {$wpdb->options} WHERE option_name LIKE %s OR option_name LIKE %s", $wpdb->esc_like( '_transient_' . self::PREFIX ) . '%', $wpdb->esc_like( '_transient_timeout_' . self::PREFIX ) . '%' ) );
	}
}
