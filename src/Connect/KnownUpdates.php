<?php
/**
 * New lists of known vulnerabilities from TowerHound.
 *
 * @package TowerHound
 */

namespace TowerHound\Connect;

use TowerHound\Support\Lock;
use TowerHound\Support\Store;
use TowerHound\Vulnerabilities\KnownList;
use TowerHound\Vulnerabilities\Warnings;

defined( 'ABSPATH' ) || exit;

/**
 * Asks for a newer list when the answer to a report names one, and once a day in any case.
 *
 * Only a connected site asks, and all it says is which list it has. It gets the complete list and compares it here, so
 * TowerHound does not learn which plugins and themes are installed. Only those with a warning are reported, see Report.
 */
final class KnownUpdates {

	/** Name in Store. */
	const NAME = 'known_state';

	/** Bytes of the largest answer: a list in base64, in which every slash may be escaped, and a few fields. */
	const MAX_ANSWER = 12000000;

	/** Seconds between two requests: after one that worked, and one that did not. */
	const WAIT        = 3600;
	const WAIT_FAILED = 21600;

	const DEFAULTS = array(
		'asked_at' => 0,  // Last answer.
		'retry_at' => 0,  // Nothing is asked before that.
		'problem'  => '', // unreachable, unreadable or not_stored; empty when it worked.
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
	 * @param mixed $hint {version} from the answer to a report, null without one.
	 * @return bool Whether there is a new list.
	 */
	public static function run( $hint = null ) {
		if ( ! Connection::is_active() ) {
			return false;
		}
		$head    = KnownList::head();
		$version = $head ? $head['version'] : 0;
		$newest  = is_array( $hint ) && isset( $hint['version'] ) && is_int( $hint['version'] ) ? $hint['version'] : 0;
		if ( ! self::is_due( self::state(), $version, $newest, time() ) ) {
			return false;
		}
		$lock   = new Lock( 'known', 120 );
		$client = Connection::client( 30 );
		if ( ! $client || ! $lock->take() ) {
			return false;
		}
		try {
			$answer = $client->send( 'GET', '/vulnerabilities' . ( $version ? '?version=' . $version : '' ), array(), self::MAX_ANSWER );
			if ( ! $answer['ok'] ) {
				self::save( 'unreachable', max( self::WAIT_FAILED, $answer['wait'] ) );
				return false;
			}
			$is_new  = isset( $answer['data']['state'] ) && 'update' === $answer['data']['state'];
			$problem = $is_new ? KnownList::install( isset( $answer['data']['list'] ) ? $answer['data']['list'] : null ) : '';
			self::save( $problem, '' === $problem ? self::WAIT : self::WAIT_FAILED );
		} finally {
			$lock->release();
		}
		if ( ! $is_new || '' !== $problem ) {
			return false;
		}
		Warnings::refresh();
		Sync::soon(); // The panel shows the result.
		return true;
	}

	/**
	 * Whether to ask now.
	 *
	 * @param array $state   See DEFAULTS.
	 * @param int   $version Version the site has, 0 for none.
	 * @param int   $newest  Version that TowerHound named, 0 for none.
	 * @param int   $now     Unix time.
	 * @return bool
	 */
	public static function is_due( array $state, $version, $newest, $now ) {
		if ( $state['retry_at'] > $now && $state['retry_at'] <= $now + DAY_IN_SECONDS ) { // Later than that, the clock was wrong when it was stored.
			return false;
		}
		return $newest > $version || $state['asked_at'] > $now || $state['asked_at'] + DAY_IN_SECONDS - HOUR_IN_SECONDS <= $now; // A daily event may come a little early.
	}

	/**
	 * Stores how a request went.
	 *
	 * @param string $problem See DEFAULTS.
	 * @param int    $wait    Seconds until the next one.
	 */
	private static function save( $problem, $wait ) {
		$state             = self::state();
		$state['problem']  = $problem;
		$state['retry_at'] = time() + $wait;
		if ( 'unreachable' !== $problem ) {
			$state['asked_at'] = time();
		}
		Store::set( self::NAME, (string) wp_json_encode( $state ) );
	}
}
