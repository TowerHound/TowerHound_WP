<?php
/**
 * Plugin settings.
 *
 * All local settings live in one option (`towerhound_settings`, not autoloaded). A tiny autoloaded option
 * (`towerhound_boot`) mirrors the flags that are needed on every request, so visitor requests never load the
 * full settings. The connection to TowerHound has its own option (`Connect\Connection`), so that local settings and
 * the identity of the site never mix.
 *
 * @package TowerHound
 */

namespace TowerHound\Support;

if ( ! defined( 'TOWERHOUND_EARLY' ) ) {
	defined( 'ABSPATH' ) || exit;
}

/**
 * Reads, sanitizes and stores settings.
 */
final class Settings {

	const OPTION      = 'towerhound_settings';
	const BOOT_OPTION = 'towerhound_boot';

	/**
	 * Supported client IP sources. The key is stored, the value is the $_SERVER key.
	 */
	const IP_SOURCES = array(
		'remote_addr'      => 'REMOTE_ADDR',
		'cf_connecting_ip' => 'HTTP_CF_CONNECTING_IP',
		'x_forwarded_for'  => 'HTTP_X_FORWARDED_FOR',
		'x_real_ip'        => 'HTTP_X_REAL_IP',
	);

	/**
	 * Security tweaks that work inside WordPress, see Tweaks\Tweaks. The setting is the name with "tweak_" in front.
	 */
	const TWEAKS = array( 'xmlrpc', 'file_editor', 'user_names', 'login_errors', 'app_passwords' );

	/**
	 * What people from blocked countries cannot open: nothing is blocked, the login, or every page.
	 */
	const COUNTRY_SCOPES = array( '', 'login', 'site' );

	/**
	 * Cached settings for the current request.
	 *
	 * @var array|null
	 */
	private static $cache = null;

	/**
	 * Default values.
	 *
	 * @return array
	 */
	public static function defaults() {
		return array(
			'scan_schedule'          => 'daily',
			'scan_exclude'           => array( 'wp-content/cache', 'wp-content/database', 'wp-content/debug.log' ),
			'scan_max_file_mb'       => 2,
			'firewall_enabled'       => true,
			'firewall_log_only'      => false,
			'ip_list_enabled'        => false,
			'country_scope'          => '',
			'country_list'           => array(),
			'rate_limit_enabled'     => false,
			'rate_limit_requests'    => 240,
			'rate_limit_minutes'     => 5,
			'login_guard_enabled'    => true,
			'login_max_attempts'     => 5,
			'login_window_minutes'   => 15,
			'login_lockout_minutes'  => 30,
			'two_factor_roles'       => array(),
			'ip_source'              => 'remote_addr',
			'allowlist_ips'          => array(),
			'log_retention_days'     => 30,
			'attack_statistics'      => '', // On, off, or empty: nobody decided yet.
			'keep_data_on_uninstall' => false,
			'tweak_xmlrpc'           => false,
			'tweak_file_editor'      => false,
			'tweak_user_names'       => false,
			'tweak_login_errors'     => false,
			'tweak_app_passwords'    => false,
		);
	}

	/**
	 * Returns all settings merged with defaults.
	 *
	 * @return array
	 */
	public static function all() {
		if ( null === self::$cache ) {
			$stored      = Options::get( self::OPTION, array() );
			self::$cache = array_merge( self::defaults(), is_array( $stored ) ? $stored : array() );
		}
		return self::$cache;
	}

	/**
	 * Returns one setting.
	 *
	 * @param string $key Setting name.
	 * @return mixed
	 */
	public static function get( $key ) {
		$all = self::all();
		return isset( $all[ $key ] ) ? $all[ $key ] : null;
	}

	/**
	 * Sanitizes and stores the given values on top of the current settings.
	 *
	 * @param array $values Raw values (unslashed).
	 * @return array The stored settings.
	 */
	public static function update( array $values ) {
		$before   = self::all();
		$settings = array_merge( $before, self::sanitize( $values ) );
		Options::update( self::OPTION, $settings, false );
		self::$cache = $settings;
		self::sync_boot();
		\TowerHound\Activity\Recorder::own_settings( $before, $settings );
		if ( $before['ip_list_enabled'] && ! $settings['ip_list_enabled'] ) {
			\TowerHound\Connect\IpUpdates::forget();
		}
		if ( $before['attack_statistics'] !== $settings['attack_statistics'] ) {
			\TowerHound\Connect\AttackReports::chosen( $settings['attack_statistics'] );
		}
		if ( '' !== $before['country_scope'] && '' === $settings['country_scope'] ) {
			\TowerHound\Connect\CountryUpdates::forget();
		}
		return $settings;
	}

	/**
	 * Adds an address or range to the allowlist.
	 *
	 * @param string $ip IP or CIDR.
	 * @return bool False when the value is neither or the list is full.
	 */
	public static function allow_ip( $ip ) {
		if ( ! Ip::is_valid_range( $ip ) ) {
			return false;
		}
		$list = (array) self::get( 'allowlist_ips' );
		if ( Ip::is_inside( $ip, $list ) ) {
			return true;
		}
		$list[]   = $ip;
		$settings = self::update( array( 'allowlist_ips' => $list ) );
		return in_array( $ip, $settings['allowlist_ips'], true );
	}

	/**
	 * Whether the request firewall runs: switched on and not disabled in wp-config.php.
	 *
	 * @return bool
	 */
	public static function firewall_active() {
		return self::get( 'firewall_enabled' ) && ! ( defined( 'TOWERHOUND_DISABLE_FIREWALL' ) && TOWERHOUND_DISABLE_FIREWALL );
	}

	/**
	 * Whether the request limit runs: switched on and not disabled in wp-config.php.
	 *
	 * @return bool
	 */
	public static function rate_limit_active() {
		return self::get( 'rate_limit_enabled' ) && ! ( defined( 'TOWERHOUND_DISABLE_FIREWALL' ) && TOWERHOUND_DISABLE_FIREWALL );
	}

	/**
	 * Whether addresses on the list of TowerHound are refused: switched on and not disabled in wp-config.php.
	 *
	 * @return bool
	 */
	public static function ip_list_active() {
		return self::get( 'ip_list_enabled' ) && ! ( defined( 'TOWERHOUND_DISABLE_FIREWALL' ) && TOWERHOUND_DISABLE_FIREWALL );
	}

	/**
	 * Which countries are blocked, and where.
	 *
	 * @return array {scope, countries}. The scope is one of COUNTRY_SCOPES and empty as long as no country is selected.
	 */
	public static function blocked_countries() {
		$countries = (array) self::get( 'country_list' );
		return array(
			'scope'     => $countries ? (string) self::get( 'country_scope' ) : '',
			'countries' => $countries,
		);
	}

	/**
	 * Whether countries are blocked: some are selected and it is not disabled in wp-config.php.
	 *
	 * @return bool
	 */
	public static function countries_active() {
		return '' !== self::blocked_countries()['scope'] && ! ( defined( 'TOWERHOUND_DISABLE_FIREWALL' ) && TOWERHOUND_DISABLE_FIREWALL );
	}

	/**
	 * Whether the request firewall, the list of known bad addresses, the blocked countries or the request limit are in use, but let
	 * through what they would block.
	 *
	 * @return bool
	 */
	public static function firewall_log_only() {
		return ( self::firewall_active() || self::ip_list_active() || self::countries_active() || self::rate_limit_active() ) && self::get( 'firewall_log_only' );
	}

	/**
	 * Whether login protection runs: switched on and not disabled in wp-config.php.
	 *
	 * @return bool
	 */
	public static function login_guard_active() {
		return self::get( 'login_guard_enabled' ) && ! ( defined( 'TOWERHOUND_DISABLE_LOGIN_GUARD' ) && TOWERHOUND_DISABLE_LOGIN_GUARD );
	}

	/**
	 * Names of the security tweaks that are switched on.
	 *
	 * @return string[]
	 */
	public static function tweaks() {
		return array_values(
			array_filter(
				self::TWEAKS,
				function ( $name ) {
					return self::get( 'tweak_' . $name );
				}
			)
		);
	}

	/**
	 * Flags read on every request (autoloaded).
	 *
	 * @return array {firewall, login, two_factor (roles that need a second factor), ip_list, country (scope, see blocked_countries()), countries, ip_source, rate_limit (requests per minute, 0 for no limit), rate_minutes, tweaks (names of those that are on)}
	 */
	public static function boot() {
		$boot = Options::get( self::BOOT_OPTION, array() );
		return array_merge(
			array(
				'firewall'     => true,
				'login'        => true,
				'two_factor'   => array(),
				'ip_list'      => false,
				'country'      => '',
				'countries'    => array(),
				'ip_source'    => 'remote_addr',
				'rate_limit'   => 0,
				'rate_minutes' => 0,
				'tweaks'       => array(),
			),
			is_array( $boot ) ? $boot : array()
		);
	}

	/**
	 * Writes the autoloaded boot flags from the full settings.
	 */
	public static function sync_boot() {
		$all     = self::all();
		$country = self::blocked_countries();
		$boot    = array(
			'firewall'     => (bool) $all['firewall_enabled'],
			'login'        => (bool) $all['login_guard_enabled'],
			'two_factor'   => $all['two_factor_roles'],
			'ip_list'      => (bool) $all['ip_list_enabled'],
			'country'      => $country['scope'],
			'countries'    => '' === $country['scope'] ? array() : $country['countries'],
			'ip_source'    => (string) $all['ip_source'],
			'rate_limit'   => $all['rate_limit_enabled'] ? (int) $all['rate_limit_requests'] : 0,
			'rate_minutes' => (int) $all['rate_limit_minutes'],
			'tweaks'       => self::tweaks(),
		);
		if ( Options::get( self::BOOT_OPTION, null ) !== $boot ) {
			Options::update( self::BOOT_OPTION, $boot, true );
		}
	}

	/**
	 * Forgets the per-request cache.
	 */
	public static function flush_cache() {
		self::$cache = null;
	}

	/**
	 * Sanitizes known keys; unknown keys are dropped.
	 *
	 * @param array $values Raw values.
	 * @return array
	 */
	public static function sanitize( array $values ) {
		$clean = array();

		foreach ( $values as $key => $value ) {
			switch ( $key ) {
				case 'scan_schedule':
					$clean[ $key ] = in_array( $value, array( 'daily', 'off' ), true ) ? $value : 'daily';
					break;

				case 'scan_exclude':
					$clean[ $key ] = self::sanitize_paths( $value );
					break;

				case 'scan_max_file_mb':
					$clean[ $key ] = self::clamp_int( $value, 1, 32 );
					break;

				case 'firewall_enabled':
				case 'firewall_log_only':
				case 'ip_list_enabled':
				case 'rate_limit_enabled':
				case 'login_guard_enabled':
				case 'keep_data_on_uninstall':
				case 'tweak_xmlrpc':
				case 'tweak_file_editor':
				case 'tweak_user_names':
				case 'tweak_login_errors':
				case 'tweak_app_passwords':
					$clean[ $key ] = (bool) $value;
					break;

				case 'two_factor_roles':
					$clean[ $key ] = array_values( array_unique( array_filter( (array) $value, 'is_string' ) ) );
					break;

				case 'attack_statistics':
					$clean[ $key ] = in_array( $value, array( 'on', 'off' ), true ) ? $value : '';
					break;

				case 'country_scope':
					$clean[ $key ] = in_array( $value, self::COUNTRY_SCOPES, true ) ? $value : '';
					break;

				case 'country_list':
					$clean[ $key ] = self::sanitize_countries( $value );
					break;

				case 'rate_limit_requests':
					$clean[ $key ] = self::clamp_int( $value, 30, 100000 );
					break;

				case 'rate_limit_minutes':
					$clean[ $key ] = self::clamp_int( $value, 1, 1440 );
					break;

				case 'login_max_attempts':
					$clean[ $key ] = self::clamp_int( $value, 2, 100 );
					break;

				case 'login_window_minutes':
					$clean[ $key ] = self::clamp_int( $value, 1, 1440 );
					break;

				case 'login_lockout_minutes':
					$clean[ $key ] = self::clamp_int( $value, 1, 10080 );
					break;

				case 'ip_source':
					$clean[ $key ] = ( is_string( $value ) && isset( self::IP_SOURCES[ $value ] ) ) ? $value : 'remote_addr';
					break;

				case 'allowlist_ips':
					$clean[ $key ] = self::sanitize_ips( $value );
					break;

				case 'log_retention_days':
					$clean[ $key ] = self::clamp_int( $value, 1, 365 );
					break;
			}
		}

		return $clean;
	}

	/**
	 * Converts a number-like value to an integer inside the given range.
	 *
	 * @param mixed $value Raw value.
	 * @param int   $min   Minimum.
	 * @param int   $max   Maximum.
	 * @return int
	 */
	private static function clamp_int( $value, $min, $max ) {
		$value = is_numeric( $value ) ? (int) $value : $min;
		return max( $min, min( $max, $value ) );
	}

	/**
	 * Parses a list of paths relative to the WordPress root (array or one path per line).
	 *
	 * @param mixed $value Raw value.
	 * @return string[]
	 */
	private static function sanitize_paths( $value ) {
		$lines = is_array( $value ) ? $value : preg_split( '/\r\n|\r|\n/', (string) $value );
		$paths = array();
		foreach ( $lines as $line ) {
			$line = trim( str_replace( '\\', '/', sanitize_text_field( (string) $line ) ), " /\t" );
			// Relative paths only; ".." would let an exclusion point outside the WordPress tree.
			if ( '' === $line || false !== strpos( $line, '..' ) ) {
				continue;
			}
			$paths[] = $line;
		}
		return array_values( array_unique( array_slice( $paths, 0, 100 ) ) );
	}

	/**
	 * Takes the country codes out of a list. Which countries there are is not known here: a code that means nothing blocks nobody.
	 *
	 * @param mixed $value Raw value.
	 * @return string[]
	 */
	private static function sanitize_countries( $value ) {
		$codes = array();
		foreach ( is_array( $value ) ? $value : array() as $code ) {
			if ( is_string( $code ) && preg_match( '/^[A-Z]{2}$/D', $code ) ) {
				$codes[] = $code;
			}
		}
		$codes = array_values( array_unique( $codes ) );
		sort( $codes, SORT_STRING );
		return $codes;
	}

	/**
	 * Parses a list of IP addresses or CIDR ranges (array or one per line).
	 *
	 * @param mixed $value Raw value.
	 * @return string[]
	 */
	private static function sanitize_ips( $value ) {
		$lines = is_array( $value ) ? $value : preg_split( '/[\s,]+/', (string) $value );
		$ips   = array();
		foreach ( $lines as $line ) {
			$line = trim( (string) $line );
			if ( '' !== $line && Ip::is_valid_range( $line ) ) {
				$ips[] = $line;
			}
		}
		return array_values( array_unique( array_slice( $ips, 0, 200 ) ) );
	}
}
