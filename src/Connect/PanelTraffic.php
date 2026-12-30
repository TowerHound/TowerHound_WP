<?php
/**
 * Live traffic in the panel.
 *
 * @package TowerHound
 */

namespace TowerHound\Connect;

use TowerHound\Firewall\Traffic;
use TowerHound\Support\Lock;
use TowerHound\Support\Schedule;
use TowerHound\Support\Store;

defined( 'ABSPATH' ) || exit;

/**
 * Sends the newest requests to TowerHound while somebody has the live traffic of this site open in the panel.
 *
 * Every answer of TowerHound says for how many seconds this goes on. When the screen in the panel is closed the number is
 * no longer raised, and the sending ends by itself, also when TowerHound cannot be reached any more.
 *
 * It must not cost a visitor time: it happens after the answer was sent, by one request at a time. What does not get
 * through is dropped.
 */
final class PanelTraffic {

	const HOOK      = 'towerhound_traffic_send';
	const MARK      = 'panel_traffic'; // ID of the last request that was sent and when, in the store.
	const LONGEST   = 120; // Seconds that an answer can ask for at most.
	const RENEW     = 20; // The end is written again only when it moves by more than this many seconds.
	const EVERY     = 5; // Seconds between two deliveries.
	const MAX_ITEMS = 200;
	const ROUNDS    = 3; // Deliveries by one PHP process, then the next visitor's goes on.
	const TIMEOUT   = 5;

	/**
	 * Sends after this request if somebody is watching.
	 */
	public static function register() {
		add_action( self::HOOK, array( __CLASS__, 'cron' ) );
		if ( Traffic::is_for_panel() && ! ( defined( 'WP_CLI' ) && WP_CLI ) && 'cli' !== PHP_SAPI ) {
			add_action( 'shutdown', array( __CLASS__, 'finish' ), 9999 ); // After the request was recorded.
		}
	}

	/**
	 * Whether the owner of the site switched this off. The panel cannot change that.
	 *
	 * @return bool
	 */
	public static function is_off() {
		return defined( 'TOWERHOUND_NO_PANEL_TRAFFIC' ) && TOWERHOUND_NO_PANEL_TRAFFIC;
	}

	/**
	 * Starts, goes on or stops, as an answer of TowerHound says.
	 *
	 * @param mixed  $seconds Seconds from now, 0 to stop. Not signed, so it is limited here as well.
	 * @param string $site_id ID of the site that asked.
	 */
	public static function watch( $seconds, $site_id ) {
		$seconds = is_int( $seconds ) && ! self::is_off() ? max( 0, min( self::LONGEST, $seconds ) ) : 0;
		$left    = Traffic::panel_end() - time();
		if ( 0 === $seconds ) {
			if ( Traffic::panel_end() > 0 ) {
				self::stop();
			}
			return;
		}
		// Requests from before are not sent: they were only recorded for the screen in WordPress.
		if ( $left <= 0 && ! self::mark( Traffic::last_id(), 0 ) ) {
			return;
		}
		if ( $left < $seconds - self::RENEW ) {
			Traffic::watch_for_panel( $seconds );
			// The connection may have ended while the answer was on its way. Checked last: ending it stops this after the
			// connection is gone, so one of the two always sees the other.
			if ( ! Connection::is_home( $site_id ) ) {
				self::stop();
			}
		}
	}

	/**
	 * Stops at once.
	 */
	public static function stop() {
		Traffic::watch_for_panel( 0 );
		Store::delete( self::MARK );
		Schedule::clear( self::HOOK );
	}

	/**
	 * Sends at the end of a request, once the visitor has the answer. Where PHP cannot hang up before it ends, WP-Cron
	 * does it.
	 */
	public static function finish() {
		if ( ! Traffic::is_for_panel() ) {
			return;
		}
		if ( Wake::hang_up() ) {
			self::send( true );
		} elseif ( ! Schedule::next( self::HOOK ) ) {
			Schedule::once( time(), self::HOOK );
		}
	}

	/**
	 * WP-Cron callback.
	 */
	public static function cron() {
		if ( Traffic::is_for_panel() ) {
			self::send( true );
		}
	}

	/**
	 * Sends what is new. Requests that end in the meantime leave theirs to this one.
	 *
	 * @param bool $can_wait Whether to wait until the next delivery is allowed.
	 */
	public static function send( $can_wait ) {
		if ( ! Traffic::is_for_panel() || Connection::wait() > 0 ) {
			return;
		}
		$lock = new Lock( 'traffic', MINUTE_IN_SECONDS );
		if ( ! $lock->take() ) {
			return;
		}
		try {
			$rounds = self::ROUNDS;
			do {
				$has_more = self::deliver( $can_wait );
			} while ( $has_more && --$rounds > 0 );
		} finally {
			$lock->release();
		}
	}

	/**
	 * Seconds until the next delivery is allowed.
	 *
	 * @param int $now  Unix time.
	 * @param int $last Time of the last delivery.
	 * @return int
	 */
	public static function delay( $now, $last ) {
		return max( 0, min( self::EVERY, $last + self::EVERY - $now ) );
	}

	/**
	 * Sends one delivery.
	 *
	 * @param bool $can_wait See send().
	 * @return bool Whether there may be more to send.
	 */
	private static function deliver( $can_wait ) {
		$mark  = array_map( 'intval', explode( '|', Store::get( self::MARK ) . '|0' ) );
		$delay = self::delay( time(), $mark[1] );
		if ( $delay > 0 ) {
			if ( ! $can_wait ) {
				return false;
			}
			sleep( $delay );
		}
		$rows = Traffic::latest( $mark[0], self::MAX_ITEMS );
		if ( ! $rows ) {
			return false;
		}
		// Read again after the pause: the site may have been disconnected or moved.
		$state  = Connection::fresh();
		$client = Connection::is_home( $state['site_id'] ) && ! self::is_off() ? Connection::client( self::TIMEOUT ) : null;
		// Noted before it is sent: a delivery that does not get through is not tried again and again.
		if ( ! $client || ! self::mark( (int) $rows[0]['id'], time() ) ) {
			self::stop();
			return false;
		}
		$answer = $client->send(
			'POST',
			'/traffic',
			array(
				'v'        => 1,
				'site'     => array( 'url' => Address::current() ),
				'now'      => time(),
				'requests' => array_map( array( __CLASS__, 'item' ), array_reverse( $rows ) ),
			)
		);
		// After an error it stops. The next report starts it again if somebody is still watching.
		self::watch( $answer['ok'] && isset( $answer['data']['live_traffic'] ) ? $answer['data']['live_traffic'] : 0, $state['site_id'] );
		return $answer['ok'] && Traffic::is_for_panel();
	}

	/**
	 * What is sent of a request. The browser stays here.
	 *
	 * @param array $row Row of the table.
	 * @return array
	 */
	public static function item( array $row ) {
		return array(
			'id'      => (int) $row['id'],
			'at'      => (int) $row['created_at'],
			'ip'      => '' === (string) $row['ip'] ? null : (string) $row['ip'],
			'method'  => (string) $row['method'],
			'path'    => (string) $row['path'],
			'status'  => (int) $row['status'],
			'blocked' => (bool) (int) $row['blocked'],
		);
	}

	/**
	 * Notes how far the requests were sent.
	 *
	 * @param int $id   ID of the last one.
	 * @param int $time When.
	 * @return bool Whether it is stored.
	 */
	private static function mark( $id, $time ) {
		return Store::set( self::MARK, $id . '|' . $time );
	}
}
