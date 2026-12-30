<?php
/**
 * Regular exchange with TowerHound.
 *
 * @package TowerHound
 */

namespace TowerHound\Connect;

use TowerHound\Scanner\Findings;
use TowerHound\Support\Ip;
use TowerHound\Support\Lock;
use TowerHound\Support\Schedule;

defined( 'ABSPATH' ) || exit;

/**
 * Reports the state of the site and carries out the commands that come back.
 *
 * The answer is not signed. Therefore nothing in it can change the protection of the site: the plan and the live traffic
 * only decide what is sent, and everything that changes something is a signed command, see Commands.
 */
final class Sync {

	const HOOK     = 'towerhound_sync';
	const INTERVAL = 900;

	/** Requests of one sync, so that it ends even if there is always something new. */
	const MAX_ROUNDS = 8;

	/** Seconds after which a sync that was cut off no longer keeps others out. Longer than one command takes. */
	const TIMEOUT = 600;

	/**
	 * WP-Cron callback.
	 */
	public static function cron() {
		$state = Connection::get();
		if ( Connection::PENDING === $state['state'] ) {
			self::schedule( HOUR_IN_SECONDS );
			Registration::check();
		} elseif ( Connection::ACTIVE === $state['state'] ) {
			self::schedule( self::INTERVAL ); // First, in case this request does not get to its end.
			self::run();
		}
	}

	/**
	 * Plans the next exchange, instead of the one that was planned.
	 *
	 * @param int $delay Seconds.
	 */
	public static function schedule( $delay ) {
		Schedule::clear( self::HOOK );
		Schedule::once( time() + $delay, self::HOOK );
	}

	/**
	 * Plans an exchange within seconds, because something changed, or as soon as TowerHound allows it.
	 */
	public static function soon() {
		$next  = Schedule::next( self::HOOK );
		$delay = max( 10, Connection::wait() );
		if ( Connection::is_active() && ( ! $next || $next > time() + $delay + 10 ) ) {
			self::schedule( $delay );
		}
	}

	/**
	 * Plans an exchange if none is planned, for example after the plugin was deactivated for a while.
	 */
	public static function maintain() {
		if ( Connection::NONE !== Connection::get()['state'] && ! Schedule::next( self::HOOK ) ) {
			self::schedule( 60 );
		}
	}

	/**
	 * Exchanges everything there is with TowerHound. Only one request at a time does this.
	 *
	 * @return bool Whether TowerHound was reached.
	 */
	public static function run() {
		if ( ! Connection::is_active() || Connection::wait() > 0 ) {
			return false;
		}
		Ip::remember_own();
		$lock = new Lock( 'sync', self::TIMEOUT );
		if ( ! $lock->take() ) {
			self::soon();
			return false;
		}
		$is_reached = false;
		$complete   = false;
		$hint       = null;
		$known      = null;
		$ip_list    = null;
		$countries  = null;
		$attacks    = false;
		try {
			for ( $round = 0; $round < self::MAX_ROUNDS; $round++ ) {
				$answer = self::exchange( $complete );
				if ( null === $answer ) {
					break;
				}
				$is_reached = true;
				$hint       = $answer['rules'];
				$known      = $answer['vulnerabilities'];
				$ip_list    = $answer['ip_list'];
				$countries  = $answer['countries'];
				$attacks    = $answer['attack_statistics'];
				foreach ( $answer['commands'] as $envelope ) {
					Commands::handle( $envelope );
					if ( ! $lock->renew() ) {
						return true;
					}
				}
				$complete = $answer['snapshot_wanted'];
				if ( Connection::wait() > 0 ) {
					break; // A result was not accepted.
				}
				if ( ! $answer['commands'] && ! $complete && ! $answer['has_new_plan'] ) {
					break;
				}
			}
			if ( $is_reached && $lock->renew() ) {
				RuleUpdates::run( $hint );
				KnownUpdates::run( $known );
				IpUpdates::run( $ip_list );
				CountryUpdates::run( $countries );
				AttackReports::run( $attacks );
			}
		} finally {
			$lock->release();
		}
		PanelTraffic::send( false );
		return $is_reached;
	}

	/**
	 * Sends the report, in several requests when there are many findings.
	 *
	 * @param bool $complete Whether TowerHound asked for the complete list of findings.
	 * @return array|null {commands, snapshot_wanted, has_new_plan, rules, vulnerabilities, ip_list, countries, attack_statistics}, or
	 *                    null when a request did not work or the site is not at its registered address.
	 */
	private static function exchange( $complete ) {
		$state  = Connection::fresh();
		$client = Connection::ACTIVE === $state['state'] ? Connection::client( 20 ) : null;
		$url    = Address::current();
		if ( ! $client || '' === $url ) {
			return null;
		}
		Commands::send_results( $state['site_id'] );
		if ( Connection::wait() > 0 ) {
			return null;
		}

		$result   = array(
			'commands'          => array(),
			'snapshot_wanted'   => false,
			'has_new_plan'      => false,
			'rules'             => null, // Newest signature package for this site.
			'vulnerabilities'   => null, // Newest list of known vulnerabilities.
			'ip_list'           => null, // Newest list of known bad addresses.
			'countries'         => null, // Newest country data.
			'attack_statistics' => false, // Whether TowerHound collects numbers of blocked attacks.
		);
		$base     = Report::base( $url );
		$snapshot = bin2hex( random_bytes( 16 ) );
		// From another address nothing is stored, so there is no use in sending what the site found.
		$is_known_address = Address::same( $url, $state['url'] );
		$with_findings    = $state['findings'] && $is_known_address;
		$vulnerable       = $is_known_address ? Report::vulnerable() : null;
		if ( $vulnerable ) {
			$base['vulnerable'] = $vulnerable;
		}
		foreach ( $with_findings ? Report::pages( $complete ) : array( null ) as $page ) {
			$body = $base;
			if ( $page ) {
				$body['findings'] = array( 'items' => $page['items'] );
				if ( $complete ) {
					$body['findings']['snapshot'] = array(
						'id'   => $snapshot,
						'last' => $page['last'],
					);
				}
			}
			$answer = $client->send( 'POST', '/sync', $body );
			if ( ! $answer['ok'] ) {
				Connection::failed( $state['site_id'], $answer['code'] );
				$wait = 'organization_suspended' === $answer['code'] ? HOUR_IN_SECONDS : $answer['wait'];
				if ( Connection::is_active() ) {
					Connection::hold( $state['site_id'], $wait );
					if ( $wait > 0 ) {
						self::schedule( Connection::wait() );
					}
				}
				return null;
			}
			$data    = $answer['data'];
			$changes = Registration::plan( $data );
			if ( ! isset( $data['address']['state'] ) || 'confirmed' !== $data['address']['state'] ) {
				Connection::reached( $state['site_id'], $changes );
				PanelTraffic::watch( 0, $state['site_id'] );
				return null; // The question whether the site moved is still open.
			}
			$known = isset( $data['address']['registered_url'] ) && is_string( $data['address']['registered_url'] ) ? Address::clean( $data['address']['registered_url'] ) : '';
			if ( Address::same( $known, $url ) ) {
				$changes['url'] = $known;
			}
			Connection::reached( $state['site_id'], $changes );
			PanelTraffic::watch( isset( $data['settings']['live_traffic'] ) ? $data['settings']['live_traffic'] : 0, $state['site_id'] );
			if ( $page && isset( $data['findings'] ) ) {
				Findings::set_sent( $page['sent'] );
			}
			if ( isset( $data['commands'] ) && is_array( $data['commands'] ) ) {
				$result['commands'] = array_merge( $result['commands'], array_values( $data['commands'] ) );
			}
			$result['rules']             = isset( $data['rules'] ) ? $data['rules'] : null;
			$result['vulnerabilities']   = isset( $data['vulnerabilities'] ) ? $data['vulnerabilities'] : null;
			$result['ip_list']           = isset( $data['ip_list'] ) ? $data['ip_list'] : null;
			$result['countries']         = isset( $data['countries'] ) ? $data['countries'] : null;
			$result['attack_statistics'] = isset( $data['settings']['attack_statistics'] ) && true === $data['settings']['attack_statistics'];
			$result['snapshot_wanted']   = ! empty( $data['findings']['snapshot_wanted'] );
			$result['has_new_plan']      = ! empty( $changes['findings'] ) && ! $with_findings;
			if ( $with_findings && empty( $changes['findings'] ) ) {
				break; // The plan no longer includes findings, so the rest is not sent either.
			}
		}
		return $result;
	}
}
