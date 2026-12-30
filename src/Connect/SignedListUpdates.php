<?php
/**
 * New lists of addresses from TowerHound.
 *
 * @package TowerHound
 */

namespace TowerHound\Connect;

use TowerHound\Support\Lock;
use TowerHound\Support\Options;
use TowerHound\Support\Store;

defined( 'ABSPATH' ) || exit;

/**
 * Asks for a newer list when the answer to a report names one, and once a day in any case.
 *
 * Only a connected site that uses the list asks, and all it says is which list it has. The addresses of visitors are compared
 * here and are not sent for this. An answer without a list changes nothing: it is not signed, so it must not switch anything off.
 */
abstract class SignedListUpdates {

	/** Class of the list, see Firewall\SignedList. */
	const SOURCE = '';

	/** Name in Store, and of the lock. */
	const NAME = '';
	const LOCK = '';

	/** Path of the request. */
	const PATH = '';

	/** Bytes of the largest answer: a list in base64, in which every slash may be escaped, and a few fields. */
	const MAX_ANSWER = 0;

	/** Seconds for a request. */
	const TIMEOUT = 15;

	/** Seconds between two requests: after one that worked, and one that did not. */
	const WAIT        = 300;
	const WAIT_FAILED = 3600;

	const DEFAULTS = array(
		'asked_at' => 0,    // Last answer.
		'retry_at' => 0,    // Nothing is asked before that.
		'problem'  => '',   // unreachable, not_stored or what else SignedList::install() returns; empty when it worked.
		'included' => true, // Whether the plan has the list, as far as is known.
	);

	/**
	 * Whether the owner of the site uses the list.
	 *
	 * @return bool
	 */
	abstract protected static function is_wanted();

	/**
	 * Returns the state.
	 *
	 * @return array See DEFAULTS.
	 */
	public static function state() {
		$state = json_decode( Store::get( static::NAME ), true );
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
		$list = static::SOURCE;
		if ( ! static::is_wanted() ) {
			if ( false !== Options::get( $list::OPTION ) ) {
				self::forget(); // It arrived while the setting was switched off.
			}
			return false;
		}
		if ( ! Connection::is_active() ) {
			return false;
		}
		$head    = $list::head();
		$version = $head ? $head['version'] : 0;
		$newest  = is_array( $hint ) && isset( $hint['version'] ) && is_int( $hint['version'] ) ? $hint['version'] : 0;
		if ( ! KnownUpdates::is_due( self::state(), $version, $newest, time() ) ) {
			return false;
		}
		$lock   = new Lock( static::LOCK, 4 * static::TIMEOUT );
		$client = Connection::client( static::TIMEOUT );
		if ( ! $client || ! $lock->take() ) {
			return false;
		}
		try {
			$answer = $client->send( 'GET', static::PATH . ( $version ? '?version=' . $version : '' ), array(), static::MAX_ANSWER );
			if ( ! $answer['ok'] ) {
				self::save( array( 'problem' => 'unreachable' ), max( self::WAIT_FAILED, $answer['wait'] ) );
				return false;
			}
			$state   = isset( $answer['data']['state'] ) ? $answer['data']['state'] : '';
			$is_new  = 'update' === $state;
			$problem = $is_new ? $list::install( $answer['data'], $keys ) : '';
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
		$list = static::SOURCE;
		$list::destroy();
		Store::delete( static::NAME );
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
		Store::set( static::NAME, (string) wp_json_encode( $state ) );
	}
}
