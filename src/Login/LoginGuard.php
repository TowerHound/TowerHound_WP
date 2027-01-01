<?php
/**
 * Login attempt limiting.
 *
 * @package TowerHound
 */

namespace TowerHound\Login;

use TowerHound\Firewall\Log;
use TowerHound\Support\Ip;
use TowerHound\Support\Schema;
use TowerHound\Support\Settings;

defined( 'ABSPATH' ) || exit;

// phpcs:disable WordPress.DB.DirectDatabaseQuery -- own tables, no WordPress API exists for them.
// phpcs:disable WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- table names come from Schema::table().

/**
 * Counts failed logins per IP and locks the IP out for a while after too many failures.
 *
 * Covers every path that authenticates through wp_authenticate(): wp-login.php, XML-RPC (including many
 * attempts batched into a single XML-RPC request) and application passwords. Wrong codes of the second step count as well, see
 * TwoFactorPages. The hooks only run when someone logs in, so normal page views cost nothing.
 *
 * Recovery: define( 'TOWERHOUND_DISABLE_LOGIN_GUARD', true ); in wp-config.php.
 */
final class LoginGuard {

	/**
	 * Registers hooks.
	 */
	public static function register() {
		if ( defined( 'TOWERHOUND_DISABLE_LOGIN_GUARD' ) && TOWERHOUND_DISABLE_LOGIN_GUARD ) {
			return;
		}
		// Priority 99: runs after core's password check, so a locked-out IP is refused even with a valid password.
		add_filter( 'authenticate', array( __CLASS__, 'authenticate' ), 99, 1 );
		add_action( 'wp_login_failed', array( __CLASS__, 'login_failed' ), 10, 1 );
	}

	/**
	 * Refuses authentication while the client IP is locked out.
	 *
	 * @param \WP_User|\WP_Error|null $user Result so far.
	 * @return \WP_User|\WP_Error|null
	 */
	public static function authenticate( $user ) {
		$ip = self::ip();
		if ( '' === $ip || self::is_allowlisted( $ip ) ) {
			return $user;
		}
		$until = self::locked_until( $ip );
		if ( $until > 0 ) {
			return new \WP_Error(
				'towerhound_locked_out',
				sprintf(
					/* translators: %s: human readable time span, e.g. "15 mins". */
					__( '<strong>Error:</strong> Too many failed login attempts. Try again in %s.', 'towerhound' ),
					esc_html( human_time_diff( time(), $until ) )
				)
			);
		}
		return $user;
	}

	/**
	 * Records a failed login and locks the IP out when the limit is reached.
	 *
	 * @param string $username Username or e-mail that was tried.
	 */
	public static function login_failed( $username ) {
		global $wpdb;
		$ip = self::ip();
		if ( TwoFactorGate::was_refused() || '' === $ip || self::is_allowlisted( $ip ) || self::locked_until( $ip ) > 0 ) {
			return;
		}

		$now      = time();
		$failures = esc_sql( Schema::table( 'login_failures' ) );
		$wpdb->insert(
			$failures,
			array(
				'ip'         => $ip,
				'username'   => substr( sanitize_user( (string) $username ), 0, 191 ),
				'created_at' => $now,
			),
			array( '%s', '%s', '%d' )
		);

		$window = (int) Settings::get( 'login_window_minutes' ) * MINUTE_IN_SECONDS;
		$count  = (int) $wpdb->get_var( $wpdb->prepare( "SELECT COUNT(*) FROM {$failures} WHERE ip = %s AND created_at > %d", $ip, $now - $window ) );
		if ( $count < (int) Settings::get( 'login_max_attempts' ) ) {
			return;
		}

		$until = $now + (int) Settings::get( 'login_lockout_minutes' ) * MINUTE_IN_SECONDS;
		$wpdb->insert(
			Schema::table( 'lockouts' ),
			array(
				'ip'           => $ip,
				'created_at'   => $now,
				'locked_until' => $until,
				'attempts'     => $count,
			),
			array( '%s', '%d', '%d', '%d' )
		);
		// Failures that led to this lockout do not count towards the next one.
		$wpdb->query( $wpdb->prepare( "DELETE FROM {$failures} WHERE ip = %s", $ip ) );

		Log::add(
			array(
				'ip'         => $ip,
				'rule_id'    => 'login.lockout',
				'category'   => 'login',
				'method'     => isset( $_SERVER['REQUEST_METHOD'] ) ? sanitize_text_field( wp_unslash( $_SERVER['REQUEST_METHOD'] ) ) : '',
				'uri'        => isset( $_SERVER['REQUEST_URI'] ) ? esc_url_raw( wp_unslash( $_SERVER['REQUEST_URI'] ) ) : '',
				/* translators: %d: number of failed login attempts. */
				'location'   => sprintf( __( '%d failed logins', 'towerhound' ), $count ),
				'excerpt'    => substr( sanitize_user( (string) $username ), 0, 191 ),
				'user_agent' => isset( $_SERVER['HTTP_USER_AGENT'] ) ? sanitize_text_field( wp_unslash( $_SERVER['HTTP_USER_AGENT'] ) ) : '',
			)
		);
	}

	/**
	 * Lockout end time for an IP, 0 when not locked.
	 *
	 * @param string $ip IP.
	 * @return int
	 */
	public static function locked_until( $ip ) {
		global $wpdb;
		$table = esc_sql( Schema::table( 'lockouts' ) );
		return (int) $wpdb->get_var( $wpdb->prepare( "SELECT MAX(locked_until) FROM {$table} WHERE ip = %s AND locked_until > %d", $ip, time() ) );
	}

	/**
	 * Number of lockouts that started after the given time.
	 *
	 * @param int $since Unix time.
	 * @return int
	 */
	public static function count_lockouts( $since ) {
		global $wpdb;
		$table = esc_sql( Schema::table( 'lockouts' ) );
		return (int) $wpdb->get_var( $wpdb->prepare( "SELECT COUNT(*) FROM {$table} WHERE created_at >= %d", $since ) );
	}

	/**
	 * Lists IPs that are locked out now.
	 *
	 * @return array[]
	 */
	public static function active_lockouts() {
		global $wpdb;
		$table = esc_sql( Schema::table( 'lockouts' ) );
		return (array) $wpdb->get_results( $wpdb->prepare( "SELECT id, ip, created_at, locked_until, attempts FROM {$table} WHERE locked_until > %d ORDER BY locked_until DESC LIMIT 100", time() ), ARRAY_A );
	}

	/**
	 * Ends a lockout early.
	 *
	 * @param int $id Lockout ID.
	 */
	public static function unlock( $id ) {
		global $wpdb;
		$wpdb->update( Schema::table( 'lockouts' ), array( 'locked_until' => time() ), array( 'id' => (int) $id ), array( '%d' ), array( '%d' ) );
	}

	/**
	 * Ends all lockouts of an address early.
	 *
	 * @param string $ip IP address in its shortest form.
	 */
	public static function unlock_ip( $ip ) {
		foreach ( self::active_lockouts() as $row ) {
			if ( Ip::normalize_range( $row['ip'] ) === $ip ) {
				self::unlock( (int) $row['id'] );
			}
		}
	}

	/**
	 * Deletes expired data.
	 *
	 * @param int $before Unix time.
	 */
	public static function prune( $before ) {
		global $wpdb;
		$failures = esc_sql( Schema::table( 'login_failures' ) );
		$lockouts = esc_sql( Schema::table( 'lockouts' ) );
		$wpdb->query( $wpdb->prepare( "DELETE FROM {$failures} WHERE created_at < %d", time() - DAY_IN_SECONDS ) );
		$wpdb->query( $wpdb->prepare( "DELETE FROM {$lockouts} WHERE locked_until < %d", $before ) );
	}

	/**
	 * Client IP from the configured source.
	 *
	 * @return string
	 */
	private static function ip() {
		return Ip::client( (string) Settings::get( 'ip_source' ) );
	}

	/**
	 * Whether the IP is on the allowlist.
	 *
	 * @param string $ip IP.
	 * @return bool
	 */
	private static function is_allowlisted( $ip ) {
		return Ip::in_ranges( $ip, (array) Settings::get( 'allowlist_ips' ) );
	}
}
