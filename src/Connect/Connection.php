<?php
/**
 * State of the connection to TowerHound.
 *
 * @package TowerHound
 */

namespace TowerHound\Connect;

use TowerHound\Scanner\Findings;
use TowerHound\Support\Network;
use TowerHound\Support\Schedule;
use TowerHound\Support\Schema;
use TowerHound\Support\Store;

defined( 'ABSPATH' ) || exit;

/**
 * Keeps who the site is for TowerHound. It is not an option (see Store) and never part of the settings, so that settings
 * can be copied from site to site without copying the identity.
 *
 * The license key is not kept: it is only needed to register. What identifies the site afterwards is its key pair.
 */
final class Connection {

	const NAME = 'connection';

	/** How often a change is tried when other requests change the state at the same moment. */
	const MAX_TRIES = 5;

	const NONE    = '';        // No key: the firewall and login protection work, scans do not start.
	const PENDING = 'pending'; // Registered by email, the owner of the address has not confirmed it yet.
	const ACTIVE  = 'active';  // Connected.

	/**
	 * Seconds for which TowerHound has to say that it does not know a connected site before the site believes it. A
	 * mistake on the other side must not stop the scans of every site at once.
	 */
	const DOUBT = 86400;

	/** Seconds without a report after a request that did not work. */
	const MIN_WAIT = 60;

	const DEFAULTS = array(
		'state'          => self::NONE,
		'seed'           => '',    // Seed of the key pair, base64.
		'site_id'        => '',
		'url'            => '',    // Address that TowerHound knows the site by.
		'email'          => '',    // Only while the confirmation is pending.
		'expires_at'     => 0,     // End of the pending registration.
		'checked_at'     => 0,     // Last time the state was asked for.
		'hint'           => '',    // First characters of the license key.
		'plan'           => '',
		'findings'       => false, // Whether the plan includes findings in the panel.
		'remote_actions' => false, // Whether the plan includes actions from the panel.
		'contact_at'     => 0,     // Last answer from TowerHound.
		'problem'        => '',    // Error code of the last request, empty when it worked.
		'problem_at'     => 0,     // Since when.
		'wait_until'     => 0,     // Nothing is reported before that, because TowerHound asked for it or did not answer.
		'lost'           => '',    // Why an earlier connection ended: removed, copied or expired.
	);

	/**
	 * States that this request has read, by table.
	 *
	 * @var array[]
	 */
	private static $states = array();

	/**
	 * Returns the state.
	 *
	 * @return array See DEFAULTS.
	 */
	public static function get() {
		$table = Schema::table( 'store' );
		if ( ! isset( self::$states[ $table ] ) ) {
			self::$states[ $table ] = self::parse( Store::get( self::NAME ) );
		}
		return self::$states[ $table ];
	}

	/**
	 * Turns the stored text into a state.
	 *
	 * @param string $stored JSON, empty when nothing is stored.
	 * @return array See DEFAULTS.
	 */
	private static function parse( $stored ) {
		$state = json_decode( $stored, true );
		return array_merge( self::DEFAULTS, is_array( $state ) ? array_intersect_key( $state, self::DEFAULTS ) : array() );
	}

	/**
	 * Returns the state as it is in the database now. Another request may have changed it since this one started.
	 *
	 * @return array
	 */
	public static function fresh() {
		unset( self::$states[ Schema::table( 'store' ) ] );
		return self::get();
	}

	/**
	 * Changes parts of the state. When another request changed it since it was read, it is read and checked again.
	 *
	 * @param array       $changes See DEFAULTS.
	 * @param string|null $site_id Only if this is still the ID of the site. A request that takes long must not bring back
	 *                             a connection that was ended in the meantime.
	 * @param string|null $seed    Only if this is still the seed of the key pair, for the same reason.
	 * @return bool Whether the state is stored.
	 */
	public static function save( array $changes, $site_id = null, $seed = null ) {
		$changes = array_intersect_key( $changes, self::DEFAULTS );
		$done    = false;
		for ( $try = 0; ! $done && $try < self::MAX_TRIES; $try++ ) {
			$stored = Store::get( self::NAME );
			$state  = self::parse( $stored );
			if ( ( null !== $site_id && $state['site_id'] !== $site_id ) || ( null !== $seed && $state['seed'] !== $seed ) ) {
				break;
			}
			$next = wp_json_encode( array_merge( $state, $changes ) );
			$done = is_string( $next ) && Store::swap( self::NAME, $stored, $next );
		}
		self::fresh();
		return $done;
	}

	/**
	 * Whether the site is connected.
	 *
	 * @return bool
	 */
	public static function is_active() {
		return self::ACTIVE === self::get()['state'];
	}

	/**
	 * Whether scans may start. This never asks TowerHound: a connected site keeps scanning when it cannot be reached.
	 *
	 * @return bool
	 */
	public static function can_scan() {
		return self::is_active();
	}

	/**
	 * Whether a connected site is used from another address than the one it is registered with. It is a copy then, or it
	 * was moved.
	 *
	 * @return bool
	 */
	public static function is_elsewhere() {
		$state = self::get();
		return self::ACTIVE === $state['state'] && ! Address::same( Address::current(), $state['url'] );
	}

	/**
	 * Whether commands may be carried out on this site and reported: it is connected and has the registered address.
	 *
	 * @param string $site_id ID of the site that the command is for.
	 * @return bool
	 */
	public static function is_home( $site_id ) {
		$state = self::fresh();
		Network::on_main_site(
			function () {
				wp_cache_delete( 'home', 'options' );
				wp_cache_delete( 'alloptions', 'options' ); // WordPress reads the address with all autoloaded options at once.
			}
		);
		return self::ACTIVE === $state['state'] && $state['site_id'] === $site_id && Address::same( Address::current(), $state['url'] );
	}

	/**
	 * Client that signs as this site.
	 *
	 * @param int $timeout Seconds to wait for an answer.
	 * @return Client|null Null when there is no usable key pair.
	 */
	public static function client( $timeout = 15 ) {
		$state = self::get();
		$keys  = '' === $state['site_id'] ? null : KeyPair::from_seed( $state['seed'] );
		return $keys ? new Client( $keys, $state['site_id'], $timeout ) : null;
	}

	/**
	 * Notes that TowerHound answered.
	 *
	 * @param string $site_id ID of the site that asked.
	 * @param array  $changes Other changes.
	 */
	public static function reached( $site_id, array $changes = array() ) {
		$changes += array(
			'contact_at' => time(),
			'problem'    => '',
			'problem_at' => 0,
			'wait_until' => 0,
		);
		self::save( $changes, $site_id );
	}

	/**
	 * Keeps the site from reporting for a while. Wake-up requests come from anyone, so they must not get around this.
	 *
	 * @param string $site_id ID of the site that asked.
	 * @param int    $seconds Seconds that TowerHound asked for, at least MIN_WAIT count.
	 */
	public static function hold( $site_id, $seconds ) {
		self::save( array( 'wait_until' => time() + max( self::MIN_WAIT, $seconds ) ), $site_id );
	}

	/**
	 * Seconds until the site may report again.
	 *
	 * @return int 0 when it may do so now.
	 */
	public static function wait() {
		$wait = self::get()['wait_until'] - time();
		return $wait > DAY_IN_SECONDS ? 0 : max( 0, $wait ); // Longer than any pause: the clock was wrong when it was stored.
	}

	/**
	 * Notes that a request did not work, and ends the connection when TowerHound says that there is none.
	 *
	 * @param string $site_id ID of the site that asked.
	 * @param string $code    Error code.
	 */
	public static function failed( $site_id, $code ) {
		$state = self::fresh();
		if ( $state['site_id'] !== $site_id ) {
			return;
		}
		$is_known = $code === $state['problem'] && $state['problem_at'] > 0;
		if ( 'site_revoked' === $code || 'site_copied' === $code ) {
			self::end( 'site_copied' === $code ? 'copied' : 'removed' );
		} elseif ( 'unknown_site' === $code && self::PENDING === $state['state'] ) {
			self::end( 'expired' );
		} elseif ( 'unknown_site' === $code && $is_known && time() - $state['problem_at'] >= self::DOUBT ) {
			self::end( 'removed' );
		} else {
			self::save(
				array(
					'problem'    => $code,
					'problem_at' => $is_known ? $state['problem_at'] : time(),
				),
				$site_id
			);
		}
	}

	/**
	 * Forgets the identity of the site. Settings, protection and results stay.
	 *
	 * @param string $reason See "lost" in DEFAULTS, empty when the user did it.
	 */
	public static function end( $reason = '' ) {
		Schedule::clear( Sync::HOOK );
		Store::delete( self::NAME );
		self::fresh();
		if ( '' !== $reason ) {
			self::save( array( 'lost' => $reason ) );
		}
		Commands::forget_all();
		Findings::forget_sent();
		PanelTraffic::stop();
		AttackReports::forget();
	}
}
