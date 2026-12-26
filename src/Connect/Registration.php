<?php
/**
 * Connecting the site and ending the connection.
 *
 * @package TowerHound
 */

namespace TowerHound\Connect;

use TowerHound\Scanner\ScanRunner;
use TowerHound\Scanner\Scans;
use TowerHound\Support\Ip;
use TowerHound\Support\Lock;
use TowerHound\Support\Settings;

defined( 'ABSPATH' ) || exit;

/**
 * Everything here is started by an administrator, except for check(), which goes on asking after a registration was
 * sent. No request goes to TowerHound before that.
 *
 * Methods that a form stands for answer with a notice code of Admin\Actions::messages().
 */
final class Registration {

	/** License keys. */
	const KEY = '/^th_lic_[0-9A-Za-z]{32}$/D';

	/** Email addresses that TowerHound accepts, on top of is_email(). */
	const EMAIL = '/^[a-z0-9.!#$%&\'*+\/=?^_`{|}~-]+@[a-z0-9-]+(?:\.[a-z0-9-]+)+$/iD';

	/** Site IDs. */
	const ID = '/^[0-9A-HJKMNP-TV-Z]{26}$/D';

	/** Seconds between two questions for the state, whatever asks. */
	const CHECK_EVERY = 6;

	/**
	 * Asks for a key by email. Sending it again replaces the address and the email.
	 *
	 * @param string $email Address.
	 * @return string Notice code.
	 */
	public static function with_email( $email ) {
		$email = trim( $email );
		if ( strlen( $email ) > 255 || ! is_email( $email ) || ! preg_match( self::EMAIL, $email ) ) {
			return 'connect_email_invalid';
		}
		return self::register(
			array(
				'email' => $email,
				'terms' => array(
					'accepted' => true,
					'version'  => Trust::TERMS_VERSION,
				),
			)
		);
	}

	/**
	 * Connects the site with a key that the user has.
	 *
	 * @param string $key License key.
	 * @return string Notice code.
	 */
	public static function with_key( $key ) {
		$key = trim( $key );
		return preg_match( self::KEY, $key ) ? self::register( array( 'license_key' => $key ) ) : 'connect_key_format';
	}

	/**
	 * Sends a registration.
	 *
	 * @param array $who {email, terms} or {license_key}.
	 * @return string Notice code.
	 */
	private static function register( array $who ) {
		if ( ! KeyPair::is_available() ) {
			return 'connect_no_crypto';
		}
		$url = Address::current();
		if ( '' === $url ) {
			return 'connect_address';
		}
		$lock = new Lock( 'connect', 120 );
		if ( ! $lock->take() ) {
			return 'connect_busy';
		}
		try {
			$state = Connection::fresh();
			if ( Connection::ACTIVE === $state['state'] ) {
				return 'connected';
			}
			$body   = array( 'v' => 1 ) + $who + array(
				'locale' => substr( get_locale(), 0, 20 ),
				'site'   => array(
					'kind' => 'wordpress',
					'url'  => $url,
				) + Report::versions(),
			);
			$seed   = $state['seed'];
			$answer = self::send_registration( $body, $seed );
			if ( in_array( $answer['code'], array( 'key_pair_in_use', 'site_revoked' ), true ) && Connection::fresh()['seed'] === $seed ) {
				$seed   = ''; // A key pair belongs to one site, ever.
				$answer = self::send_registration( $body, $seed );
			}
			if ( ! $answer['ok'] ) {
				return self::problem( $answer );
			}
			return self::accept( $answer['data'], $url, isset( $who['email'] ) ? $who['email'] : '', $seed );
		} finally {
			$lock->release();
		}
	}

	/**
	 * Sends a registration with a key pair. The pair is stored first: when the answer gets lost, the next attempt is
	 * recognized as the same site.
	 *
	 * @param array  $body Fields without the public key.
	 * @param string $seed Stored seed, empty for a new pair. Afterwards the seed of the pair that was used.
	 * @return array See Client::send().
	 */
	private static function send_registration( array $body, &$seed ) {
		$keys = '' === $seed ? null : KeyPair::from_seed( $seed );
		if ( ! $keys ) {
			$seed = KeyPair::new_seed();
			$keys = KeyPair::from_seed( $seed );
			Connection::end();
			if ( ! Connection::save( array( 'seed' => $seed ) ) ) {
				return array(
					'ok'   => false,
					'code' => 'not_stored',
					'data' => array(),
				);
			}
		}
		$client = new Client( $keys, '', 20 );
		return $client->send( 'POST', '/register', array( 'public_key' => $keys->public_key() ) + $body );
	}

	/**
	 * Stores what TowerHound answered to a registration or a question for the state.
	 *
	 * @param array  $data  Answer.
	 * @param string $url   Address that was registered.
	 * @param string $email Address that has to be confirmed.
	 * @param string $seed  Seed of the key pair that signed the request.
	 * @return string Notice code.
	 */
	private static function accept( array $data, $url, $email, $seed ) {
		$id = isset( $data['site_id'] ) && is_string( $data['site_id'] ) ? $data['site_id'] : '';
		if ( ! preg_match( self::ID, $id ) || ! isset( $data['state'] ) ) {
			return 'connect_failed';
		}
		if ( Connection::fresh()['seed'] !== $seed ) {
			return self::not_accepted( $id, $seed );
		}
		if ( 'pending_confirmation' === $data['state'] ) {
			$is_stored = Connection::save(
				array(
					'state'      => Connection::PENDING,
					'site_id'    => $id,
					'url'        => $url,
					'email'      => $email,
					'expires_at' => self::end_of_link( $data ),
					'contact_at' => time(),
					'problem'    => '',
					'problem_at' => 0,
					'wait_until' => 0,
					'lost'       => '',
				),
				null,
				$seed
			);
			if ( ! $is_stored ) {
				return self::not_accepted( $id, $seed );
			}
			Sync::schedule( HOUR_IN_SECONDS );
			return 'connect_sent';
		}
		if ( 'active' !== $data['state'] ) {
			return 'connect_failed';
		}
		$is_stored = Connection::save(
			array(
				'state'      => Connection::ACTIVE,
				'site_id'    => $id,
				'url'        => $url,
				'email'      => '',
				'expires_at' => 0,
				'contact_at' => time(),
				'problem'    => '',
				'problem_at' => 0,
				'wait_until' => 0,
				'lost'       => '',
			) + self::plan( $data ),
			null,
			$seed
		);
		if ( ! $is_stored ) {
			return self::not_accepted( $id, $seed );
		}
		Ip::remember_own();
		Sync::schedule( 30 );
		RuleUpdates::run( null, 10 ); // Before the first scan, which would have to be repeated otherwise.
		if ( self::starts_scan() ) {
			ScanRunner::start( 'connected' );
		}
		return 'connected';
	}

	/**
	 * Until when the link in the email works.
	 *
	 * @param array $data Answer.
	 * @return int Unix time. A week from now when the answer has none that can be right.
	 */
	private static function end_of_link( array $data ) {
		$end = isset( $data['expires_at'] ) && is_int( $data['expires_at'] ) ? $data['expires_at'] : 0;
		return abs( $end - time() ) <= YEAR_IN_SECONDS ? $end : time() + WEEK_IN_SECONDS;
	}

	/**
	 * Finds out why a registration is not stored. If the user cancelled it while TowerHound was answering, disconnect()
	 * did not know the site yet, so TowerHound is told here.
	 *
	 * @param string $id   ID of the site.
	 * @param string $seed Seed of the key pair that was registered.
	 * @return string Notice code.
	 */
	private static function not_accepted( $id, $seed ) {
		if ( Connection::fresh()['seed'] === $seed ) {
			return 'connect_failed'; // The next attempt uses the same key pair and is recognized as the same site.
		}
		$client = new Client( KeyPair::from_seed( $seed ), $id, 5 );
		$client->send( 'POST', '/deregister', self::farewell( 'reset' ) );
		return 'connect_cancelled';
	}

	/**
	 * Whether the site is scanned as soon as it is connected. Whoever turned the daily scan off starts scans on their own.
	 *
	 * @return bool
	 */
	public static function starts_scan() {
		return 'daily' === Settings::get( 'scan_schedule' ) || null === Scans::latest( 'completed' );
	}

	/**
	 * Plan and key as TowerHound describes them.
	 *
	 * @param array $data Answer with "license" or "entitlements".
	 * @return array Changes for Connection::save().
	 */
	public static function plan( array $data ) {
		$changes = array();
		if ( isset( $data['license']['hint'] ) && is_string( $data['license']['hint'] ) && preg_match( '/^[0-9A-Za-z_]{1,20}$/D', $data['license']['hint'] ) ) {
			$changes['hint'] = $data['license']['hint'];
		}
		if ( isset( $data['entitlements'] ) && is_array( $data['entitlements'] ) ) {
			$allowed                   = $data['entitlements'];
			$changes['findings']       = ! empty( $allowed['findings'] );
			$changes['remote_actions'] = ! empty( $allowed['remote_actions'] );
			$changes['plan']           = isset( $allowed['plan'] ) && 'paid' === $allowed['plan'] ? 'paid' : 'free';
		}
		return $changes;
	}

	/**
	 * Asks whether a pending registration was confirmed.
	 *
	 * @return string State after that, see Connection.
	 */
	public static function check() {
		$state = Connection::fresh();
		if ( Connection::PENDING !== $state['state'] || time() - $state['checked_at'] < self::CHECK_EVERY ) {
			return $state['state'];
		}
		$client = Connection::client();
		if ( ! $client || ! Connection::save( array( 'checked_at' => time() ), $state['site_id'] ) ) {
			return $state['state'];
		}
		$answer = $client->send( 'GET', '/status' );
		$lock   = new Lock( 'connect', 120 );
		if ( ! $lock->take() ) {
			return $state['state']; // Another request has just got the same answer, or a new registration is on its way.
		}
		try {
			$now = Connection::fresh();
			if ( $now['site_id'] !== $state['site_id'] || Connection::PENDING !== $now['state'] ) {
				return $now['state'];
			}
			if ( $answer['ok'] ) {
				self::accept( $answer['data'], $now['url'], $now['email'], $now['seed'] );
			} else {
				Connection::failed( $state['site_id'], $answer['code'] );
			}
		} finally {
			$lock->release();
		}
		return Connection::fresh()['state'];
	}

	/**
	 * Moves a connected site to another license key.
	 *
	 * @param string $key License key.
	 * @return string Notice code.
	 */
	public static function change_key( $key ) {
		$key = trim( $key );
		if ( ! preg_match( self::KEY, $key ) ) {
			return 'connect_key_format';
		}
		$state  = Connection::fresh();
		$client = Connection::ACTIVE === $state['state'] ? Connection::client( 20 ) : null;
		if ( ! $client ) {
			return 'connect_ended';
		}
		$answer = $client->send(
			'POST',
			'/license',
			array(
				'v'           => 1,
				'license_key' => $key,
				'site'        => array( 'url' => Address::current() ),
			)
		);
		if ( ! $answer['ok'] ) {
			if ( in_array( $answer['code'], array( 'site_revoked', 'unknown_site' ), true ) ) {
				Connection::failed( $state['site_id'], $answer['code'] );
				return 'connect_ended';
			}
			return self::problem( $answer );
		}
		Connection::reached( $state['site_id'], self::plan( $answer['data'] ) );
		Sync::soon();
		return 'key_changed';
	}

	/**
	 * Ends the connection. The site forgets its key pair in any case, also when TowerHound cannot be reached. From a copy
	 * of the site this leaves the registration of the original alone; TowerHound decides that by the address.
	 *
	 * @param string $reason  uninstall or reset.
	 * @param int    $timeout Seconds to wait for an answer.
	 * @return string Notice code.
	 */
	public static function disconnect( $reason = 'reset', $timeout = 15 ) {
		$client = Connection::client( $timeout );
		$is_out = true;
		if ( $client ) {
			$answer = $client->send( 'POST', '/deregister', self::farewell( $reason ) );
			$is_out = $answer['ok'] || in_array( $answer['code'], array( 'site_revoked', 'unknown_site' ), true );
		}
		Connection::end();
		return $is_out ? 'disconnected' : 'disconnected_here';
	}

	/**
	 * What the site says when it ends the connection.
	 *
	 * @param string $reason uninstall or reset.
	 * @return array
	 */
	private static function farewell( $reason ) {
		return array(
			'v'      => 1,
			'reason' => $reason,
			'site'   => array( 'url' => Address::current() ),
		);
	}

	/**
	 * Notice code for a request that did not work.
	 *
	 * @param array $answer See Client::send().
	 * @return string
	 */
	private static function problem( array $answer ) {
		$codes = array(
			'unreachable'                => 'connect_unreachable',
			'internal_error'             => 'connect_unreachable',
			'maintenance'                => 'connect_unreachable',
			'rate_limited'               => 'connect_limit',
			'clock_skew'                 => 'connect_clock',
			'license_invalid'            => 'connect_key_invalid',
			'license_not_confirmed'      => 'connect_key_unconfirmed',
			'license_other_organization' => 'connect_key_other',
			'address_not_registered'     => 'connect_key_address',
			'organization_suspended'     => 'connect_key_closed',
			'site_limit_reached'         => 'connect_key_full',
		);
		if ( 'validation_failed' === $answer['code'] && isset( $answer['data']['error']['fields'] ) && is_array( $answer['data']['error']['fields'] ) ) {
			$fields = $answer['data']['error']['fields'];
			return isset( $fields['email'] ) ? 'connect_email_invalid' : ( isset( $fields['site.url'] ) ? 'connect_address' : 'connect_failed' );
		}
		return isset( $codes[ $answer['code'] ] ) ? $codes[ $answer['code'] ] : 'connect_failed';
	}
}
