<?php
/**
 * Scheduled events of the plugin.
 *
 * @package TowerHound
 */

namespace TowerHound\Support;

defined( 'ABSPATH' ) || exit;

/**
 * WP-Cron keeps the events of each site of a network apart. Those of TowerHound are for the whole network, so all of them
 * belong to the main site, whatever site the request that plans them is for.
 */
final class Schedule {

	/**
	 * Time of the next event.
	 *
	 * @param string $hook Hook.
	 * @return int|false Unix time, false when none is planned.
	 */
	public static function next( $hook ) {
		return Network::on_main_site(
			function () use ( $hook ) {
				return wp_next_scheduled( $hook );
			}
		);
	}

	/**
	 * Plans an event.
	 *
	 * @param int    $time Unix time.
	 * @param string $hook Hook.
	 */
	public static function once( $time, $hook ) {
		Network::on_main_site(
			function () use ( $time, $hook ) {
				wp_schedule_single_event( $time, $hook );
			}
		);
	}

	/**
	 * Plans an event that repeats.
	 *
	 * @param int    $time       Unix time of the first one.
	 * @param string $recurrence Name of the interval, see wp_get_schedules().
	 * @param string $hook       Hook.
	 */
	public static function repeat( $time, $recurrence, $hook ) {
		Network::on_main_site(
			function () use ( $time, $recurrence, $hook ) {
				wp_schedule_event( $time, $recurrence, $hook );
			}
		);
	}

	/**
	 * Removes all events of a hook.
	 *
	 * @param string $hook Hook.
	 */
	public static function clear( $hook ) {
		Network::on_main_site(
			function () use ( $hook ) {
				wp_clear_scheduled_hook( $hook );
			}
		);
	}
}
