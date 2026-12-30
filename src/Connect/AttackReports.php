<?php
/**
 * Numbers of blocked attacks for the public statistics on towerhound.com.
 *
 * @package TowerHound
 */

namespace TowerHound\Connect;

use TowerHound\Early\Setup;
use TowerHound\Support\Ip;
use TowerHound\Support\Schema;
use TowerHound\Support\Settings;
use TowerHound\Support\Store;

defined( 'ABSPATH' ) || exit;

/**
 * Reports, hour by hour, which addresses the firewall blocked, for what type of attack and how often.
 *
 * Nothing is sent before an administrator agreed, nothing that was blocked before that, and nothing while TowerHound does not
 * collect the numbers. What TowerHound says is not signed, so it can stop the reports but never start them.
 *
 * Never in a report: paths, query strings, contents, user names, browsers, and anything about visitors who were not blocked.
 */
final class AttackReports {

	/** Name in Store. */
	const NAME = 'attack_reports';

	/** Setting that holds the choice: ON, OFF, or empty as long as nobody made one. */
	const SETTING = 'attack_statistics';
	const ON      = 'on';
	const OFF     = 'off';

	/** What counts: categories of firewall rules, and lockouts after failed logins. Not blocked addresses or countries, not the request limit. */
	const CATEGORIES = array( 'sqli', 'xss', 'lfi', 'rce', 'scanner', 'probe', 'exploit', 'login' );

	/** Full hours that TowerHound still takes. */
	const MAX_HOURS = 24;

	/** Hours in one sync; the next one goes on. */
	const MAX_REQUESTS = 6;

	/** Addresses and types of one hour, those with the most requests first. */
	const MAX_ITEMS = 1000;

	const DEFAULTS = array(
		'since'  => 0,     // When an administrator agreed.
		'done'   => 0,     // End of the last hour that was reported.
		'wanted' => false, // Whether TowerHound collects the numbers, as far as is known.
	);

	/**
	 * Returns the state.
	 *
	 * @return array See DEFAULTS.
	 */
	public static function state() {
		$state = json_decode( Store::get( self::NAME ), true );
		return array_merge( self::DEFAULTS, is_array( $state ) ? array_intersect_key( $state, self::DEFAULTS ) : array() );
	}

	/**
	 * Whether an administrator agreed.
	 *
	 * @return bool
	 */
	public static function is_on() {
		return self::ON === Settings::get( self::SETTING );
	}

	/**
	 * Whether to ask an administrator: the site is connected, TowerHound collects the numbers and nobody decided yet.
	 *
	 * @return bool
	 */
	public static function is_open_question() {
		return '' === Settings::get( self::SETTING ) && Connection::is_active() && self::state()['wanted'];
	}

	/**
	 * Settings callback: the choice changed.
	 *
	 * @param string $choice ON, OFF or empty.
	 */
	public static function chosen( $choice ) {
		self::save(
			array(
				'since' => self::ON === $choice ? time() : 0,
				'done'  => 0,
			)
		);
	}

	/**
	 * Forgets the choice. Whoever connects the site the next time is asked again.
	 */
	public static function forget() {
		if ( '' !== Settings::get( self::SETTING ) ) {
			Settings::update( array( self::SETTING => '' ) );
		}
		Store::delete( self::NAME );
	}

	/**
	 * Sends the hours that are over and not reported yet.
	 *
	 * @param mixed $wanted Whether TowerHound collects the numbers, from the answer to a report.
	 */
	public static function run( $wanted ) {
		$wanted = true === $wanted;
		if ( self::state()['wanted'] !== $wanted ) {
			self::save( array( 'wanted' => $wanted ) );
		}
		$connection = Connection::get();
		$client     = $wanted && self::is_on() && Connection::is_active() && ! Connection::is_elsewhere() ? Connection::client( 15 ) : null;
		if ( ! $client ) {
			return;
		}
		$state = self::state();
		$now   = time();
		$end   = $now - $now % HOUR_IN_SECONDS;
		$hour  = max( $state['done'], $state['since'] - $state['since'] % HOUR_IN_SECONDS, $end - self::MAX_HOURS * HOUR_IN_SECONDS );
		if ( $state['since'] <= 0 || $hour >= $end ) {
			return;
		}
		Setup::collect(); // The early firewall keeps its entries in a file at first.

		$requests = 0;
		while ( $hour < $end && $requests < self::MAX_REQUESTS ) {
			$items = self::items( max( $hour, $state['since'] ), $hour + HOUR_IN_SECONDS );
			if ( $items ) {
				++$requests;
				$answer = $client->send(
					'POST',
					'/attacks',
					array(
						'v'     => 1,
						'site'  => array( 'url' => $connection['url'] ),
						'hour'  => $hour,
						'items' => $items,
					)
				);
				if ( ! $answer['ok'] && 'validation_failed' !== $answer['code'] ) {
					return; // The next sync tries again. An hour that is not accepted as it is would not be accepted then either.
				}
				if ( $answer['ok'] && empty( $answer['data']['attack_statistics'] ) ) {
					self::save( array( 'wanted' => false ) );
					return;
				}
			}
			$hour += HOUR_IN_SECONDS;
			// The choice may have changed while the request was on its way.
			if ( self::state()['since'] !== $state['since'] ) {
				return;
			}
			self::save( array( 'done' => $hour ) );
		}
	}

	/**
	 * What the firewall blocked in a period, for TowerHound.
	 *
	 * @param int $from  First second.
	 * @param int $until Second after the last one.
	 * @return array[] {ip, category, requests, cve}, cve only for a rule that is for one published vulnerability.
	 */
	public static function items( $from, $until ) {
		global $wpdb;
		$table = esc_sql( Schema::table( 'firewall_log' ) );
		$types = "'" . implode( "','", self::CATEGORIES ) . "'";
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery, WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- own table, constants.
		$rows  = $wpdb->get_results( $wpdb->prepare( "SELECT ip, category, rule_id, COUNT(*) AS requests FROM {$table} WHERE created_at >= %d AND created_at < %d AND log_only = 0 AND category IN ({$types}) GROUP BY ip, category, rule_id", $from, $until ), ARRAY_A );
		$items = array();
		$own   = array_merge( Ip::own(), (array) Settings::get( 'allowlist_ips' ) );
		foreach ( (array) $rows as $row ) {
			$ip = self::network( $row['ip'], $own );
			if ( '' === $ip ) {
				continue;
			}
			$cve = self::cve( $row['rule_id'] );
			$key = $ip . ' ' . $row['category'] . ' ' . $cve;
			if ( ! isset( $items[ $key ] ) ) {
				$items[ $key ] = array(
					'ip'       => $ip,
					'category' => $row['category'],
					'requests' => 0,
				) + ( '' === $cve ? array() : array( 'cve' => $cve ) );
			}
			$items[ $key ]['requests'] += (int) $row['requests'];
		}
		usort(
			$items,
			function ( $a, $b ) {
				return $b['requests'] - $a['requests'];
			}
		);
		return array_slice( $items, 0, self::MAX_ITEMS );
	}

	/**
	 * What TowerHound gets to know of an address: the address itself, or the /64 network of an IPv6 address.
	 *
	 * @param string   $ip  Address.
	 * @param string[] $own Addresses and ranges that are never reported.
	 * @return string Empty when it is not reported.
	 */
	private static function network( $ip, array $own ) {
		$ip = Ip::unmap( (string) $ip );
		if ( ! Ip::is_public( $ip ) || Ip::in_ranges( $ip, $own ) ) {
			return '';
		}
		return false === strpos( $ip, ':' ) ? $ip : Ip::normalize_range( $ip . '/64' );
	}

	/**
	 * CVE number in the ID of a rule, for example "exploit.cve-2026-12345".
	 *
	 * @param string $rule_id Rule ID.
	 * @return string Empty for a general rule.
	 */
	private static function cve( $rule_id ) {
		return preg_match( '/(?:^|\.)cve-(\d{4}-\d{4,19})(?:\.|$)/D', (string) $rule_id, $m ) ? 'CVE-' . $m[1] : '';
	}

	/**
	 * Changes parts of the state.
	 *
	 * @param array $changes See DEFAULTS.
	 */
	private static function save( array $changes ) {
		Store::set( self::NAME, (string) wp_json_encode( $changes + self::state() ) );
	}
}
