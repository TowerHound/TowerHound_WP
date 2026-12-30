<?php
/**
 * Live traffic.
 *
 * @package TowerHound
 */

namespace TowerHound\Firewall;

use TowerHound\Support\Ip;
use TowerHound\Support\Options;
use TowerHound\Support\Schedule;
use TowerHound\Support\Schema;
use TowerHound\Support\Settings;

defined( 'ABSPATH' ) || exit;

// phpcs:disable WordPress.DB.DirectDatabaseQuery -- own tables, no WordPress API exists for them.
// phpcs:disable WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- table names come from Schema::table().

/**
 * Records requests while an administrator looks at the live traffic screen, here or in the panel.
 *
 * The open screen asks for new requests every few seconds, and each time watch() moves the end of the recording a
 * little further. When the screen is closed nobody moves it any more, so the recording ends by itself. The time it
 * ends is an autoloaded option: outside of a recording a request costs two comparisons and no database query. The panel
 * has an end of its own, because only what was recorded for it is sent there, see PanelTraffic.
 *
 * The path of a request is recorded, but never its query string, form fields, cookies or referrer.
 */
final class Traffic {

	const OPTION   = 'towerhound_live'; // Unix time until which requests are recorded, 0 when nobody is watching.
	const PANEL    = 'towerhound_live_panel'; // The same for the screen in the panel.
	const HOOK     = 'towerhound_traffic_expire';
	const WINDOW   = 90; // Seconds that a recording goes on after the last sign of an open screen.
	const RENEW    = 60; // The option is written again only when less than this many seconds are left.
	const KEEP     = 172800; // Seconds after which a request has to be deleted (48 hours).
	const MAX_ROWS = 10000;
	const MAX_PATH = 255;

	/**
	 * Whether this request is left out.
	 *
	 * @var bool
	 */
	private static $skipped = false;

	/**
	 * Whether the firewall stopped this request.
	 *
	 * @var bool
	 */
	private static $blocked = false;

	/**
	 * Creates the options when they do not exist, see Blocks::install().
	 */
	public static function install() {
		Options::add( self::OPTION, 0, true );
		Options::add( self::PANEL, 0, true );
	}

	/**
	 * Records this request if a recording is running.
	 */
	public static function register() {
		add_action( self::HOOK, array( __CLASS__, 'expire' ) );
		if ( self::is_recording() && ! ( defined( 'WP_CLI' ) && WP_CLI ) && 'cli' !== PHP_SAPI ) {
			add_action( 'shutdown', array( __CLASS__, 'record' ), 1 );
		}
	}

	/**
	 * Whether requests are recorded right now.
	 *
	 * @return bool
	 */
	public static function is_recording() {
		return (int) Options::get( self::OPTION, 0 ) > time() || self::is_for_panel();
	}

	/**
	 * Whether requests are recorded for the screen in the panel right now.
	 *
	 * @return bool
	 */
	public static function is_for_panel() {
		return self::panel_end() > time();
	}

	/**
	 * Until when requests are recorded for the panel.
	 *
	 * @return int Unix time, 0 when nobody is watching.
	 */
	public static function panel_end() {
		return (int) Options::get( self::PANEL, 0 );
	}

	/**
	 * Starts the recording for the panel, keeps it going or ends it.
	 *
	 * @param int $seconds Seconds from now, 0 to end it.
	 */
	public static function watch_for_panel( $seconds ) {
		Options::update( self::PANEL, $seconds > 0 ? time() + $seconds : 0, true );
		if ( $seconds > 0 ) {
			self::plan_deletion();
		}
	}

	/**
	 * Starts the recording or keeps it going. Called for as long as the screen is open.
	 */
	public static function watch() {
		$now = time();
		if ( (int) Options::get( self::OPTION, 0 ) - $now >= self::RENEW ) {
			return;
		}
		Options::update( self::OPTION, $now + self::WINDOW, true );
		self::plan_deletion();
	}

	/**
	 * Deletes what is too old or too much, and plans the next time.
	 */
	private static function plan_deletion() {
		self::prune();
		if ( ! Schedule::next( self::HOOK ) ) {
			Schedule::once( time() + self::KEEP - HOUR_IN_SECONDS, self::HOOK );
		}
	}

	/**
	 * Leaves the current request out: the requests of the TowerHound screens would only fill the list. Call this after
	 * the request has been authorized, otherwise anyone could hide.
	 */
	public static function skip() {
		self::$skipped = true;
	}

	/**
	 * Marks the current request as stopped by the firewall.
	 */
	public static function mark_blocked() {
		self::$blocked = true;
	}

	/**
	 * Stores the current request at its end, when the status of the answer is known.
	 */
	public static function record() {
		global $wpdb;
		if ( self::$skipped ) {
			return;
		}
		$boot = Settings::boot();
		$wpdb->insert(
			Schema::table( 'traffic' ),
			array( 'created_at' => time() ) + self::entry( Ip::client( $boot['ip_source'] ), $_SERVER, (int) http_response_code(), self::$blocked ), // phpcs:ignore WordPress.Security.ValidatedSanitizedInput -- sanitized in entry().
			array( '%d', '%s', '%s', '%s', '%d', '%d', '%s' )
		);
	}

	/**
	 * What is kept of a request.
	 *
	 * @param string $ip      Client IP.
	 * @param array  $server  Server variables.
	 * @param int    $status  HTTP status of the answer.
	 * @param bool   $blocked Whether the firewall stopped it.
	 * @return array
	 */
	public static function entry( $ip, array $server, $status, $blocked ) {
		$read = function ( $key ) use ( $server ) {
			return isset( $server[ $key ] ) && is_string( $server[ $key ] ) ? wp_unslash( $server[ $key ] ) : '';
		};
		return array(
			'ip'         => Log::text( $ip, 45 ),
			'method'     => Log::text( $read( 'REQUEST_METHOD' ), 10 ),
			'path'       => self::path( $read( 'REQUEST_URI' ) ),
			'status'     => $status,
			'blocked'    => $blocked ? 1 : 0,
			'user_agent' => Log::text( $read( 'HTTP_USER_AGENT' ), 255 ),
		);
	}

	/**
	 * Sanitized path of a request address without query string and fragment. Parts that look like an ID, a secret or an e-mail
	 * address are replaced, so that links with a token in their path do not end up in the list.
	 *
	 * @param string $target Request address as sent.
	 * @return string
	 */
	public static function path( $target ) {
		$path = (string) substr( $target, 0, strcspn( $target, '?#' ) );
		$path = (string) preg_replace( '#^https?://[^/]*#i', '', $path ); // Requests to a proxy name the host as well.
		if ( '' === $path || '/' !== $path[0] ) {
			$path = '/' . $path;
		}
		$parts = array_map( array( __CLASS__, 'mask' ), explode( '/', Log::uri( $path, 4000 ) ) );
		return substr( implode( '/', $parts ), 0, self::MAX_PATH );
	}

	/**
	 * Replaces a part of a path that looks like an ID, a secret or an e-mail address.
	 *
	 * @param string $part Text between two slashes.
	 * @return string
	 */
	private static function mask( $part ) {
		if ( strlen( $part ) >= 6 && preg_match( '/@|%40/', $part ) ) {
			return '{email}';
		}
		// A file extension stays: /files/<token>.pdf becomes /files/{token}.pdf.
		$dot  = strrpos( $part, '.' );
		$dot  = $dot > 0 && strlen( $part ) - $dot <= 6 ? $dot : strlen( $part );
		$name = (string) substr( $part, 0, $dot );
		$end  = (string) substr( $part, $dot );
		if ( preg_match( '/^(\d{6,}|[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12})$/i', $name ) ) {
			return '{id}' . $end;
		}
		// Long random text mixes digits with both cases and, unlike a post slug, has hardly any separators. Slugs in
		// other alphabets are sent percent-encoded, which looks random as well until it is decoded.
		$text      = rawurldecode( $name );
		$is_random = preg_match( '/^(?=.*\d)(?=.*[A-Z])(?=.*[a-z])[A-Za-z0-9_=+-]{20,}$/', $text ) && 8 * preg_match_all( '/[_-]/', $text ) <= strlen( $text );
		// With a single case it is told from a long word by digits in more than one place.
		$is_random = $is_random || ( preg_match( '/^[a-z0-9]{20,}$/i', $text ) && preg_match_all( '/\d+/', $text ) >= 2 );
		return $is_random || preg_match( '/^[0-9a-f]{16,}$/i', $name ) ? '{token}' . $end : $part;
	}

	/**
	 * Recorded requests, newest first.
	 *
	 * @param int $after Only requests with a higher ID.
	 * @param int $limit Maximum rows.
	 * @return array[]
	 */
	public static function latest( $after, $limit ) {
		global $wpdb;
		$table = esc_sql( Schema::table( 'traffic' ) );
		return (array) $wpdb->get_results( $wpdb->prepare( "SELECT * FROM {$table} WHERE id > %d AND created_at > %d ORDER BY id DESC LIMIT %d", $after, time() - self::KEEP, $limit ), ARRAY_A );
	}

	/**
	 * ID of the newest request.
	 *
	 * @return int 0 when there is none.
	 */
	public static function last_id() {
		global $wpdb;
		$table = esc_sql( Schema::table( 'traffic' ) );
		return (int) $wpdb->get_var( "SELECT MAX(id) FROM {$table}" );
	}

	/**
	 * Scheduled while there are requests: deletes those that are about to reach the maximum age and plans the next run.
	 * It runs an hour at a time and one hour early, so no request gets older than 48 hours between two runs.
	 */
	public static function expire() {
		global $wpdb;
		self::prune();
		$table  = esc_sql( Schema::table( 'traffic' ) );
		$oldest = (int) $wpdb->get_var( "SELECT MIN(created_at) FROM {$table}" );
		if ( $oldest > 0 ) {
			Schedule::once( max( time() + HOUR_IN_SECONDS, $oldest + self::KEEP - HOUR_IN_SECONDS ), self::HOOK );
		}
	}

	/**
	 * Deletes requests that are about to reach the maximum age and keeps at most MAX_ROWS of the others.
	 */
	public static function prune() {
		global $wpdb;
		$table = esc_sql( Schema::table( 'traffic' ) );
		$wpdb->query( $wpdb->prepare( "DELETE FROM {$table} WHERE created_at <= %d", time() - self::KEEP + HOUR_IN_SECONDS ) );
		$cutoff = $wpdb->get_var( $wpdb->prepare( "SELECT id FROM {$table} ORDER BY id DESC LIMIT 1 OFFSET %d", self::MAX_ROWS ) );
		if ( null !== $cutoff ) {
			$wpdb->query( $wpdb->prepare( "DELETE FROM {$table} WHERE id <= %d", (int) $cutoff ) );
		}
	}

	/**
	 * Ends the recording and deletes all requests. Without the plugin nobody would delete them later.
	 */
	public static function clear() {
		global $wpdb;
		$table = esc_sql( Schema::table( 'traffic' ) );
		$wpdb->query( "DELETE FROM {$table}" );
		Options::update( self::OPTION, 0, true );
		Options::update( self::PANEL, 0, true );
		Schedule::clear( self::HOOK );
	}
}
