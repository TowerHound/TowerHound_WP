<?php
/**
 * What the firewall needs to know when WordPress is not loaded.
 *
 * @package TowerHound
 */

namespace TowerHound\Early;

use TowerHound\Firewall\Blocks;
use TowerHound\Firewall\CountryList;
use TowerHound\Firewall\Exceptions;
use TowerHound\Firewall\IpList;
use TowerHound\Firewall\RuleSet;
use TowerHound\Repair\SafeFile;
use TowerHound\Support\Cloudflare;
use TowerHound\Support\Ip;
use TowerHound\Support\Paths;
use TowerHound\Support\PrivateDir;
use TowerHound\Support\Settings;

defined( 'ABSPATH' ) || defined( 'TOWERHOUND_EARLY' ) || exit;

// phpcs:disable WordPress.WP.AlternativeFunctions -- half of this runs without WordPress; the other half needs atomic replacement.
// phpcs:disable WordPress.PHP.NoSilencedErrors -- every result is checked.

/**
 * A copy of the settings, blocks, exceptions and rules in a file.
 *
 * WordPress writes it whenever one of them changes. read() and pass() are for requests without WordPress.
 */
final class Snapshot {

	/** Option with the name of the directory, see PrivateDir. The log entries are in it as well, see Spool. */
	const DIR_OPTION = 'towerhound_early_dir';

	/** Name of the file, and of the one that is locked while it is written. */
	const FILE = 'data.txt';
	const LOCK = 'lock.txt';

	/** Changes when this class writes the file in another way. */
	const FORMAT = 1;

	/** What pass() says about somebody who may manage the site. */
	const ADMIN = 'admin';

	/** Seconds after which a file that could not be written is tried again. */
	const AGAIN = 300;

	/**
	 * Whether this request writes the file when it ends.
	 *
	 * @var bool
	 */
	private static $is_planned = false;

	/**
	 * Result of paths(), null before it is needed.
	 *
	 * @var string[]|null
	 */
	private static $paths = null;

	/**
	 * Reads the file.
	 *
	 * @param string $file Absolute path.
	 * @return array|null Null when nothing is to be checked: the firewall is disabled in wp-config.php, or there is no file.
	 */
	public static function read( $file ) {
		$data = is_file( $file ) && ! is_link( $file ) ? json_decode( (string) @file_get_contents( $file ), true ) : null;
		if ( ! is_array( $data ) || ! isset( $data['format'] ) || self::FORMAT !== $data['format'] || $data['off'] ) {
			return null;
		}
		// After an update of the plugin its own rules can be newer than the copy, see RuleSet::read().
		if ( self::mark() !== $data['plugin'] ) {
			$data['rules'] = null;
		}
		foreach ( (array) $data['rules'] as $i => $rule ) {
			foreach ( $rule['conditions'] as $j => $condition ) {
				$data['rules'][ $i ]['conditions'][ $j ]['pattern'] = base64_decode( $condition['pattern'] ); // phpcs:ignore WordPress.PHP.DiscouragedPHPFunctions.obfuscation_base64_decode -- see build().
			}
		}
		return $data;
	}

	/**
	 * Whether the visitor is known to be a user who is not checked, see Passes.
	 *
	 * @param array $data    Result of read().
	 * @param array $cookies Cookies.
	 * @return string ADMIN, "editor" for somebody who may only post unfiltered HTML, empty for everyone else.
	 */
	public static function pass( array $data, array $cookies ) {
		$cookie = isset( $cookies[ $data['cookie'] ] ) ? $cookies[ $data['cookie'] ] : '';
		$key    = is_string( $cookie ) && '' !== $cookie ? hash( 'sha256', $cookie ) : '';
		if ( '' === $key || ! isset( $data['passes'][ $key ] ) || $data['passes'][ $key ][0] <= time() ) {
			return '';
		}
		return $data['passes'][ $key ][1] ? self::ADMIN : 'editor';
	}

	/**
	 * Tells one version of the plugin from another without WordPress.
	 *
	 * @return string
	 */
	private static function mark() {
		$file = dirname( dirname( __DIR__ ) ) . '/towerhound.php';
		return @filemtime( $file ) . '-' . @filesize( $file );
	}

	/**
	 * What the file depends on besides the options, so that a change is noticed.
	 *
	 * @return string
	 */
	public static function basis() {
		return implode( ' ', array( TOWERHOUND_VERSION, self::is_disabled() ? 'off' : 'on', defined( 'LOGGED_IN_COOKIE' ) ? LOGGED_IN_COOKIE : '', defined( 'TOWERHOUND_PROXIES' ) ? (string) TOWERHOUND_PROXIES : '' ) );
	}

	/**
	 * Whether wp-config.php disables the firewall.
	 *
	 * @return bool
	 */
	private static function is_disabled() {
		return defined( 'TOWERHOUND_DISABLE_FIREWALL' ) && TOWERHOUND_DISABLE_FIREWALL;
	}

	/**
	 * Keeps the file up to date. Only called while the mode is on.
	 *
	 * @param array $state See Setup::state().
	 */
	public static function register( array $state ) {
		foreach ( array( 'added_option', 'updated_option', 'deleted_option' ) as $hook ) {
			add_action( $hook, array( __CLASS__, 'changed' ) );
		}
		if ( self::basis() !== $state['basis'] && time() >= $state['retry'] ) {
			self::plan();
		}
	}

	/**
	 * Options that the file is made from. Not a constant: PHP could look for all these classes while WordPress is not there.
	 *
	 * @return string[]
	 */
	private static function sources() {
		return array( Settings::OPTION, Blocks::OPTION, Exceptions::OPTION, IpList::OPTION, CountryList::OPTION, RuleSet::OPTION, Cloudflare::OPTION, Passes::OPTION );
	}

	/**
	 * Notices a change of an option.
	 *
	 * @param string $option Name.
	 */
	public static function changed( $option ) {
		if ( in_array( $option, self::sources(), true ) ) {
			self::plan();
		}
	}

	/**
	 * Writes the file at the end of the request, once for all changes.
	 */
	private static function plan() {
		if ( ! self::$is_planned ) {
			self::$is_planned = true;
			register_shutdown_function( array( __CLASS__, 'sync' ) );
		}
	}

	/**
	 * Writes the file if the mode is still on, and notes when that did not work. A command line can run as another user.
	 */
	public static function sync() {
		self::$is_planned = false;
		$state            = Setup::state();
		if ( '' === $state['mode'] ) {
			return;
		}
		$done = self::write();
		$new  = array(
			'basis' => $done ? self::basis() : '',
			'retry' => $done ? 0 : time() + self::AGAIN,
		) + $state;
		if ( $new !== $state ) {
			Setup::store( $new );
		}
	}

	/**
	 * Writes the file, unless it is up to date.
	 *
	 * @return bool Whether it is up to date now.
	 */
	public static function write() {
		$dir  = self::place()->path( 'cli' !== PHP_SAPI );
		$lock = '' === $dir ? false : @fopen( $dir . '/' . self::LOCK, 'cb' );
		if ( ! $lock || ! flock( $lock, LOCK_EX ) ) {
			return false;
		}
		// Another request may have changed something since this one read the options.
		wp_cache_delete( 'alloptions', 'options' );
		foreach ( self::sources() as $option ) {
			wp_cache_delete( $option, 'options' );
		}
		Settings::flush_cache();
		RuleSet::forget();
		$text = (string) wp_json_encode( self::build() );
		$file = $dir . '/' . self::FILE;
		$done = '' !== $text && ( SafeFile::sha256( $file ) === hash( 'sha256', $text ) || self::replace( $file, $text ) );
		fclose( $lock ); // Gives the lock back.
		return $done;
	}

	/**
	 * Content of the file.
	 *
	 * @return array
	 */
	private static function build() {
		$active  = RuleSet::active();
		$country = Settings::blocked_countries();
		$rules   = null;
		foreach ( 0 === $active['version'] ? array() : $active['rules'] as $rule ) {
			unset( $rule['title'] );
			foreach ( $rule['conditions'] as &$condition ) {
				$condition['pattern'] = base64_encode( $condition['pattern'] ); // phpcs:ignore WordPress.PHP.DiscouragedPHPFunctions.obfuscation_base64_encode -- see RuleSet::take().
			}
			unset( $condition );
			$rules[] = $rule;
		}
		return array(
			'format'       => self::FORMAT,
			'plugin'       => self::mark(),
			'off'          => self::is_disabled(),
			'inspect'      => (bool) Settings::get( 'firewall_enabled' ),
			'log_only'     => (bool) Settings::get( 'firewall_log_only' ),
			'ip_source'    => (string) Settings::get( 'ip_source' ),
			'network'      => Ip::network(),
			'allowed'      => array_values( (array) Settings::get( 'allowlist_ips' ) ),
			'blocks'       => Blocks::active(),
			'ip_list'      => IpList::file_in_use(),
			'country_file' => CountryList::file_in_use(),
			'countries'    => 'site' === $country['scope'] ? $country['countries'] : array(), // Logins go through WordPress.
			'own'          => Ip::own(),
			'exceptions'   => array_values( Exceptions::all() ),
			'cookie'       => defined( 'LOGGED_IN_COOKIE' ) ? LOGGED_IN_COOKIE : '',
			'passes'       => Passes::active(),
			'rules'        => $rules,
		);
	}

	/**
	 * Replaces a file in one step.
	 *
	 * @param string $file    Absolute path.
	 * @param string $content Content.
	 * @return bool
	 */
	public static function replace( $file, $content ) {
		$new = SafeFile::beside( $file );
		if ( ! SafeFile::write( $new, $content ) ) {
			return false;
		}
		if ( ! @chmod( $new, 0644 ) || ! @rename( $new, $file ) ) {
			@unlink( $new );
			return false;
		}
		clearstatcache( true, $file );
		return true;
	}

	/**
	 * Path of the file.
	 *
	 * @return string Empty when there is no directory.
	 */
	public static function file() {
		$dir = self::place()->path();
		return '' === $dir ? '' : $dir . '/' . self::FILE;
	}

	/**
	 * Stored paths of the files that change all the time, so that the scanner does not report that. A file is only on this list
	 * if it cannot hold any code: the copy is compared with what it is made from, and the log entries are nothing but base64.
	 *
	 * @return string[]
	 */
	public static function paths() {
		if ( null !== self::$paths ) {
			return self::$paths;
		}
		$list = array();
		$file = '' === Setup::state()['mode'] ? '' : self::file();
		if ( '' !== $file ) {
			$dir = dirname( $file );
			// Blocks and logins that have ended are still in the file until it is written again.
			if ( self::write() && SafeFile::sha256( $file ) === hash( 'sha256', (string) wp_json_encode( self::build() ) ) ) {
				$list[] = $file;
			}
			if ( 0 === @filesize( $dir . '/' . self::LOCK ) ) {
				$list[] = $dir . '/' . self::LOCK;
			}
			foreach ( (array) @scandir( $dir ) as $name ) {
				if ( ! preg_match( '/^' . Spool::NAMES . '$/D', (string) $name ) ) {
					continue;
				}
				// A file that is longer than any that Spool writes is not on the list, because its end was not looked at.
				$text = (string) @file_get_contents( $dir . '/' . $name, false, null, 0, 2 * Spool::MAX_BYTES + 1 );
				if ( strlen( $text ) <= 2 * Spool::MAX_BYTES && preg_match( '~^[A-Za-z0-9+/=\n]*+$~D', $text ) ) {
					$list[] = $dir . '/' . $name;
				}
			}
		}
		self::$paths = array_map( array( Paths::class, 'rel' ), $list );
		return self::$paths;
	}

	/**
	 * Deletes the file and the log entries. Requests that still look for it are not checked.
	 */
	public static function destroy() {
		self::place()->destroy( 'data\.txt|lock\.txt|' . Spool::NAMES . '|\.towerhound-[a-f0-9]{32}\.tmp' );
	}

	/**
	 * The directory.
	 *
	 * @return PrivateDir
	 */
	private static function place() {
		return new PrivateDir( self::DIR_OPTION, 'early' );
	}
}
