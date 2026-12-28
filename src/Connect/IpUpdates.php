<?php
/**
 * New lists of known bad addresses from TowerHound.
 *
 * @package TowerHound
 */

namespace TowerHound\Connect;

use TowerHound\Firewall\IpList;
use TowerHound\Support\Lock;
use TowerHound\Support\Settings;
use TowerHound\Support\Store;

defined( 'ABSPATH' ) || exit;

/**
 * Asks for a newer list when the answer to a report names one, and once a day in any case.
 *
 * Only a connected site that uses the list asks, and all it says is which list it has. The addresses of visitors are compared
 * here and are not sent for this. An answer without a list changes nothing: it is not signed, so it must not switch anything off.
 */
final class IpUpdates {

	/** Name in Store. */
	const NAME = 'ip_list_state';

	/** Bytes of the largest answer: a list in base64, in which every slash may be escaped, and a few fields. */
	const MAX_ANSWER = 5000000;

	/** Seconds between two requests: after one that worked, and one that did not. */
	const WAIT        = 300;
	const WAIT_FAILED = 3600;

	const DEFAULTS = array(
		'asked_at' => 0,    // Last answer.
		'retry_at' => 0,    // Nothing is asked before that.
		'problem'  => '',   // unreachable, not_stored or what else IpList::install() returns; empty when it worked.
		'included' => true, // Whether the plan has the list, as far as is known.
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
	 * Asks for a new list if it is time to.
	 *
	 * @param mixed    $hint {version} from the answer to a report, null without one.
	 * @param string[] $keys Public keys that may sign lists.
	 * @return bool Whether there is a new list.
	 */
	public static function run( $hint = null, array $keys = Trust::RULE_KEYS ) {
		if ( ! Settings::get( 'ip_list_enabled' ) ) {
			if ( false !== get_option( IpList::OPTION ) ) {
				self::forget(); // It arrived while the setting was switched off.
			}
			return false;
		}
		if ( ! Connection::is_active() ) {
			return false;
		}
		$head    = IpList::head();
		$version = $head ? $head['version'] : 0;
		$newest  = is_array( $hint ) && isset( $hint['version'] ) && is_int( $hint['version'] ) ? $hint['version'] : 0;
		if ( ! KnownUpdates::is_due( self::state(), $version, $newest, time() ) ) {
			return false;
		}
		$lock   = new Lock( 'ip_list', 60 );
		$client = Connection::client( 15 );
		if ( ! $client || ! $lock->take() ) {
			return false;
		}
		try {
			$answer = $client->send( 'GET', '/ip-list' . ( $version ? '?version=' . $version : '' ), array(), self::MAX_ANSWER );
			if ( ! $answer['ok'] ) {
				self::save( array( 'problem' => 'unreachable' ), max( self::WAIT_FAILED, $answer['wait'] ) );
				return false;
			}
			$state   = isset( $answer['data']['state'] ) ? $answer['data']['state'] : '';
			$is_new  = 'update' === $state;
			$problem = $is_new ? IpList::install( $answer['data'], $keys ) : '';
			$news    = array(
				'problem'  => $problem,
				'included' => 'not_included' !== $state,
				'asked_at' => time(),
			);
			self::save( $news, '' === $problem ? self::WAIT : self::WAIT_FAILED );
		} finally {
			$lock->release();
		}
		return $is_new && '' === $problem;
	}

	/**
	 * Deletes the list of the site, and asks for it at once when it is switched on again. The highest version stays known.
	 */
	public static function forget() {
		IpList::destroy();
		Store::delete( self::NAME );
	}

	/**
	 * Stores how a request went.
	 *
	 * @param array $news What changed, see DEFAULTS.
	 * @param int   $wait Seconds until the next one.
	 */
	private static function save( array $news, $wait ) {
		$state             = $news + self::state();
		$state['retry_at'] = time() + $wait;
		Store::set( self::NAME, (string) wp_json_encode( $state ) );
	}
}
