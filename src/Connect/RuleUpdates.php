<?php
/**
 * New signatures and firewall rules from TowerHound.
 *
 * @package TowerHound
 */

namespace TowerHound\Connect;

use TowerHound\Firewall\RuleSet;
use TowerHound\Rules\Package;
use TowerHound\Rules\RuleStore;
use TowerHound\Scanner\ScanRunner;
use TowerHound\Support\Lock;
use TowerHound\Support\Store;

defined( 'ABSPATH' ) || exit;

/**
 * Asks for a newer signature package when the answer to a report names one, and once a day in any case.
 *
 * Only a connected site asks, and all it says is which package it has. The answer itself is not trusted: what counts is
 * the signature of the package, see Package. Whatever goes wrong, the site keeps the signatures and rules it has.
 */
final class RuleUpdates {

	/** Name in Store. */
	const NAME = 'rules_state';

	/** Bytes of the largest answer: a package in base64, in which every slash may be escaped, and a few fields. */
	const MAX_ANSWER = 6000000;

	/** Seconds between two requests: after one that worked, one that did not, and a package that was refused. */
	const WAIT         = 600;
	const WAIT_FAILED  = 3600;
	const WAIT_REFUSED = 21600;

	/** Seconds that comparing the known files with a new package may take. The next scan does the rest. */
	const COMPARE_SECONDS = 5;

	const DEFAULTS = array(
		'asked_at' => 0,  // Last answer.
		'retry_at' => 0,  // Nothing is asked before that.
		'problem'  => '', // unreachable, not_stored or the code of Package::open(); empty when it worked.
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
	 * Asks for a new package if it is time to.
	 *
	 * @param mixed    $hint    {version, channel} from the answer to a report, null without one.
	 * @param int      $timeout Seconds to wait for an answer.
	 * @param string[] $keys    Public keys that may sign packages.
	 * @return bool Whether there is a new package.
	 */
	public static function run( $hint = null, $timeout = 20, array $keys = Trust::RULE_KEYS ) {
		$package = $keys ? RuleStore::current( $keys ) : null;
		RuleSet::take( $package );
		if ( ! $keys || ! Connection::is_active() ) {
			return false;
		}
		$version = $package ? $package['version'] : 0;
		$channel = $package ? $package['channel'] : '';
		$state   = self::state();
		if ( RuleStore::is_lost() ) {
			$state['asked_at'] = 0;
		}
		if ( ! self::is_due( $state, $version, $channel, $hint, time() ) ) {
			return false;
		}
		$lock   = new Lock( 'rules', 120 );
		$client = Connection::client( $timeout );
		if ( ! $client || ! $lock->take() ) {
			return false;
		}
		try {
			$answer = $client->send( 'GET', '/rules' . ( $package ? '?version=' . $version . '&channel=' . $channel : '' ), array(), self::MAX_ANSWER );
			$is_new = $answer['ok'] && isset( $answer['data']['state'] ) && 'update' === $answer['data']['state'];
			if ( ! $answer['ok'] ) {
				self::save( 'unreachable', max( self::WAIT_FAILED, $answer['wait'] ) );
				return false;
			}
			$problem = $is_new ? RuleStore::install( $answer['data'], $keys ) : '';
			self::save( $problem, '' === $problem ? self::WAIT : self::WAIT_REFUSED );
		} finally {
			$lock->release();
		}
		if ( ! $is_new || '' !== $problem ) {
			return false;
		}
		RuleSet::take( RuleStore::current( $keys ) );
		ScanRunner::use_new_rules( self::COMPARE_SECONDS );
		return true;
	}

	/**
	 * Whether to ask now.
	 *
	 * @param array  $state   See DEFAULTS.
	 * @param int    $version Version the site has, 0 for none.
	 * @param string $channel Channel of that package.
	 * @param mixed  $hint    See run().
	 * @param int    $now     Unix time.
	 * @return bool
	 */
	public static function is_due( array $state, $version, $channel, $hint, $now ) {
		if ( $state['retry_at'] > $now && $state['retry_at'] <= $now + DAY_IN_SECONDS ) { // Later than that, the clock was wrong when it was stored.
			return false;
		}
		if ( is_array( $hint ) && isset( $hint['version'], $hint['channel'] ) && is_int( $hint['version'] ) && in_array( $hint['channel'], Package::CHANNELS, true )
			&& ( $hint['version'] > $version || ( $hint['version'] === $version && $hint['channel'] !== $channel ) )
		) {
			return true;
		}
		return $state['asked_at'] > $now || $state['asked_at'] + DAY_IN_SECONDS - HOUR_IN_SECONDS <= $now; // A daily event may come a little early.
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
