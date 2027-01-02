<?php
/**
 * Renews the security keys of WordPress.
 *
 * @package TowerHound
 */

namespace TowerHound\Recovery;

use TowerHound\Repair\Probe;
use TowerHound\Repair\Repairs;
use TowerHound\Repair\SafeFile;
use TowerHound\Support\Options;

defined( 'ABSPATH' ) || exit;

// phpcs:disable WordPress.WP.AlternativeFunctions -- WP_Filesystem may ask for FTP credentials and has no atomic replacement.
// phpcs:disable WordPress.PHP.NoSilencedErrors -- a file can vanish or be locked at any time; every result is checked.

/**
 * WordPress signs login cookies with eight keys. Who has read them can make a valid cookie as long as they know a session and a part of
 * the stored password, and both are in the database. They are usually in wp-config.php; WordPress makes those that are missing there
 * itself and keeps them in the database.
 *
 * The file is the heart of the site: a mistake in it takes the site down, and without it WordPress offers its setup to every visitor.
 * So there is never a moment without it, a copy is made first, and if the site does not work with the new one, the copy takes its
 * place at once. The copy holds the password of the database. It is deleted as soon as it is not needed any more. Only if PHP was
 * killed in between, or the way back failed, it stays until the administrator has looked at the site.
 *
 * If anything about the file is unusual, nothing is changed, and the page shows lines that can be put into it by hand.
 */
final class Keys {

	/** The constants. WordPress uses the same names in lower case for the options. */
	const NAMES = array( 'AUTH_KEY', 'SECURE_AUTH_KEY', 'LOGGED_IN_KEY', 'NONCE_KEY', 'AUTH_SALT', 'SECURE_AUTH_SALT', 'LOGGED_IN_SALT', 'NONCE_SALT' );

	/** What WordPress signs with them: a key and a salt each. */
	const SCHEMES = array( 'auth', 'secure_auth', 'logged_in', 'nonce' );

	/** Option with the names of the files that exist only during a change: the new version, the copy. */
	const OPTION = 'towerhound_keys';

	/**
	 * State of the site before the change, see Probe::run().
	 *
	 * @var int[]|null
	 */
	private static $before = null;

	/**
	 * New keys, as long as this request runs: name => value. WordPress has read the old ones from the file already.
	 *
	 * @var string[]
	 */
	private static $current = array();

	/**
	 * What takes back a change that is not finished: {file, backup, code: new content, options: name => old value, sign}.
	 *
	 * @var array|null
	 */
	private static $undo = null;

	/**
	 * Path of wp-config.php. WordPress looks in its own directory first, and then in the one above unless that belongs to another
	 * WordPress.
	 *
	 * @return string Empty when it is in neither.
	 */
	public static function file() {
		if ( file_exists( ABSPATH . 'wp-config.php' ) ) {
			return ABSPATH . 'wp-config.php';
		}
		$above = dirname( ABSPATH );
		return @file_exists( $above . '/wp-config.php' ) && ! @file_exists( $above . '/wp-settings.php' ) ? $above . '/wp-config.php' : '';
	}

	/**
	 * Keys that are constants. The others are in the database.
	 *
	 * @return string[] Names.
	 */
	private static function constants() {
		return array_values( array_filter( self::NAMES, 'defined' ) );
	}

	/**
	 * New keys.
	 *
	 * @return string[] Name => value.
	 */
	private static function make() {
		$keys = array();
		foreach ( self::NAMES as $name ) {
			$keys[ $name ] = bin2hex( random_bytes( 32 ) );
		}
		return $keys;
	}

	/**
	 * Lines with new keys for somebody who changes the file by hand. They are made here and not asked from a server.
	 *
	 * @return string
	 */
	public static function lines() {
		$lines = '';
		foreach ( self::make() as $name => $value ) {
			$lines .= sprintf( "define( '%s', '%s' );\n", $name, $value );
		}
		return $lines;
	}

	/**
	 * Why the keys cannot be renewed from here.
	 *
	 * @return string Code, see RecoveryScreen::key_messages(). Empty when they can.
	 */
	public static function problem() {
		clearstatcache();
		if ( '' !== self::kept() ) {
			return 'kept';
		}
		if ( ! self::are_used() ) {
			return 'other';
		}
		$names = self::constants();
		if ( ! $names ) {
			return '';
		}
		$file = self::file();
		if ( defined( 'DISALLOW_FILE_MODS' ) && DISALLOW_FILE_MODS ) {
			return 'mods';
		}
		if ( '' === $file || is_link( $file ) || ! is_file( $file ) || ! is_readable( $file ) || ! is_writable( dirname( $file ) ) ) {
			return 'readonly';
		}
		if ( function_exists( 'posix_geteuid' ) && @fileowner( $file ) !== posix_geteuid() ) {
			return 'readonly'; // See looks_like().
		}
		if ( ! function_exists( 'token_get_all' ) || null === SafeFile::delay() ) {
			return 'server';
		}
		$values = KeyFile::values( (string) @file_get_contents( $file ), $names );
		foreach ( $names as $name ) {
			if ( ! isset( $values[ $name ] ) || ! in_array( constant( $name ), $values[ $name ], true ) ) {
				return 'elsewhere';
			}
		}
		return '';
	}

	/**
	 * Whether WordPress signs with these keys. A plugin can replace the function or change its result, and the file can have keys of a
	 * very old WordPress.
	 *
	 * @return bool
	 */
	private static function are_used() {
		foreach ( self::SCHEMES as $scheme ) {
			$used = wp_salt( $scheme ); // Comes first: it makes the keys that are missing.
			if ( self::value( $scheme . '_key' ) . self::value( $scheme . '_salt' ) !== $used ) {
				return false;
			}
		}
		return true;
	}

	/**
	 * Value of a key. Like WordPress, it takes no notice of a constant with the placeholder of the sample file or with the same value as
	 * another one.
	 *
	 * @param string $name Name in lower case.
	 * @return string
	 */
	private static function value( $name ) {
		$value = defined( strtoupper( $name ) ) ? (string) constant( strtoupper( $name ) ) : '';
		$count = 0;
		foreach ( array_merge( self::NAMES, array( 'SECRET_KEY', 'SECRET_SALT' ) ) as $other ) {
			$count += defined( $other ) && constant( $other ) === $value ? 1 : 0;
		}
		return '' !== $value && 'put your unique phrase here' !== $value && 1 === $count ? $value : (string) get_site_option( $name );
	}

	/**
	 * Finds out whether the keys can be renewed, and opens pages of the site to be able to compare later. Nothing is changed.
	 * It is not called prepare(), because Plugin Check takes every call with that name for a database query.
	 *
	 * @return string Code like that of problem(), empty when renew() can be called.
	 */
	public static function get_ready() {
		$problem = self::problem();
		if ( '' === $problem ) {
			self::$before = Probe::run();
			$problem      = null === self::$before ? 'unchecked' : '';
		}
		return $problem;
	}

	/**
	 * Renews the keys.
	 *
	 * @param callable $sign Makes new cookies for the current user in $_COOKIE, because the keys are others now.
	 * @return string Code like that of problem(), empty when the keys are new.
	 */
	public static function renew( callable $sign ) {
		if ( null === self::$before ) {
			return 'unchecked';
		}
		register_shutdown_function( array( __CLASS__, 'undo' ) ); // Does nothing unless PHP stops before the end.
		$code = Repairs::alone(
			function () use ( $sign ) {
				try {
					return self::change( $sign );
				} finally {
					self::undo();
				}
			}
		);
		return 'fix_busy' === $code ? 'busy' : $code;
	}

	/**
	 * See renew().
	 *
	 * @param callable $sign See renew().
	 * @return string
	 */
	private static function change( callable $sign ) {
		self::settle_now();
		$problem = self::problem(); // Again, because somebody else may have changed the file by now.
		if ( '' !== $problem ) {
			return $problem;
		}
		$keys  = self::make();
		$names = self::constants();
		$file  = self::file();
		$undo  = array(
			'file'    => '',
			'backup'  => '',
			'code'    => '',
			'options' => array(),
			'sign'    => $sign,
		);
		$new   = '';
		if ( $names ) {
			$new    = SafeFile::beside( $file );
			$backup = SafeFile::beside( $file );
			Options::update( self::OPTION, array( basename( $new ), basename( $backup ) ), false );
			$code = self::write( $file, $new, $backup, array_intersect_key( $keys, array_flip( $names ) ) );
			if ( null === $code ) {
				self::clean_up( dirname( $file ), array( basename( $new ), basename( $backup ) ) );
				return 'failed';
			}
			$undo['file']   = $file;
			$undo['backup'] = $backup;
			$undo['code']   = $code;
		}
		foreach ( array_diff( self::NAMES, $names ) as $name ) {
			$undo['options'][ strtolower( $name ) ] = (string) get_site_option( strtolower( $name ) );
		}

		self::$undo = $undo;
		if ( $names && ! @rename( $new, $file ) ) {
			return 'failed';
		}
		foreach ( array_keys( $undo['options'] ) as $option ) {
			update_site_option( $option, $keys[ strtoupper( $option ) ] );
		}
		self::$current = $keys;
		add_filter( 'salt', array( __CLASS__, 'salt' ), 0, 2 );
		$sign();
		$wait = $names ? SafeFile::refresh( $file ) : 0;
		if ( null === $wait ) {
			return self::undo() ? 'server' : 'undo_failed';
		}
		sleep( $wait );
		if ( ! Probe::still_works( self::$before ) ) {
			return self::undo() ? 'undone' : 'undo_failed';
		}
		self::$undo = null;
		if ( $names ) {
			self::clean_up( dirname( $file ), array( basename( $undo['backup'] ) ) );
		}
		return '';
	}

	/**
	 * Writes the copy of the file and the new version next to it.
	 *
	 * @param string   $file   Path of wp-config.php.
	 * @param string   $next   Path of the new version.
	 * @param string   $backup Path of the copy.
	 * @param string[] $keys   Name => value.
	 * @return string|null Content of the new version, null if one of them could not be written as it should be.
	 */
	private static function write( $file, $next, $backup, array $keys ) {
		$old  = (string) @file_get_contents( $file );
		$code = '' === $old ? null : KeyFile::replace( $old, $keys );
		if ( null === $code || ! SafeFile::write( $backup, $old ) || ! SafeFile::write( $next, $code ) ) {
			return null;
		}
		$is_right = hash( 'sha256', $old ) === SafeFile::sha256( $backup ) && hash( 'sha256', $code ) === SafeFile::sha256( $next )
			&& self::looks_like( $next, $file )
			&& hash( 'sha256', $old ) === SafeFile::sha256( $file ); // Comes last: nobody else may have changed it in the meantime.
		return $is_right ? $code : null;
	}

	/**
	 * Gives a new file the group and the permissions of the one whose place it takes. If that belongs to another user, it must not be
	 * replaced: its owner could no longer change it, and the web server could.
	 *
	 * @param string $next Path of the new file.
	 * @param string $file Path of the old one.
	 * @return bool Whether both are the same now.
	 */
	private static function looks_like( $next, $file ) {
		clearstatcache();
		$group = @filegroup( $file );
		if ( false === $group || @fileowner( $next ) !== @fileowner( $file ) ) {
			return false;
		}
		if ( @filegroup( $next ) !== $group ) {
			@chgrp( $next, $group );
		}
		@chmod( $next, @fileperms( $file ) & 0777 );
		clearstatcache();
		return @filegroup( $next ) === $group && @fileperms( $next ) === @fileperms( $file );
	}

	/**
	 * The new keys for the rest of this request.
	 *
	 * @param string $salt   Key and salt so far.
	 * @param string $scheme What is signed.
	 * @return string
	 */
	public static function salt( $salt, $scheme = '' ) {
		$name = strtoupper( $scheme );
		return isset( self::$current[ $name . '_KEY' ] ) ? self::$current[ $name . '_KEY' ] . self::$current[ $name . '_SALT' ] : $salt;
	}

	/**
	 * Takes back a change that did not get to its end.
	 *
	 * @return bool False if the old file could not be put back. Then the copy stays where it is.
	 */
	public static function undo() {
		$undo       = self::$undo;
		self::$undo = null;
		if ( null === $undo ) {
			return true;
		}
		// The file comes first. If it cannot be put back, the site goes on with the new keys, and then the cookies have to fit to them.
		// Somebody else may have changed the file since. Theirs is not touched.
		$is_new = '' !== $undo['file'] && SafeFile::sha256( $undo['file'] ) === hash( 'sha256', $undo['code'] );
		if ( $is_new && ( ! self::looks_like( $undo['backup'], $undo['file'] ) || ! @rename( $undo['backup'], $undo['file'] ) ) ) {
			@chmod( $undo['backup'], 0600 );
			return false;
		}
		foreach ( $undo['options'] as $name => $value ) {
			update_site_option( $name, $value );
		}
		remove_filter( 'salt', array( __CLASS__, 'salt' ), 0 );
		self::$current = array();
		call_user_func( $undo['sign'] );
		if ( '' === $undo['file'] ) {
			return true;
		}
		if ( $is_new ) {
			$wait = SafeFile::refresh( $undo['file'] );
			sleep( (int) $wait );
		}
		self::clean_up( dirname( $undo['file'] ), (array) Options::get( self::OPTION, array() ) );
		return true;
	}

	/**
	 * Copy of the old file that is still there although no change is running: PHP was killed after the new file took its place, or the old
	 * one could not be put back. TowerHound cannot know whether the site works, so this is for the administrator to decide.
	 *
	 * @return string Name of the copy, empty if there is none or if it is not needed.
	 */
	private static function kept() {
		$names = array_values( (array) Options::get( self::OPTION, array() ) );
		$file  = self::file();
		if ( '' === $file || 2 !== count( $names ) || ! self::is_ours( $names[0] ) || ! self::is_ours( $names[1] ) ) {
			return '';
		}
		clearstatcache();
		$dir = dirname( $file ) . '/';
		if ( is_file( $dir . $names[0] ) || ! is_file( $dir . $names[1] ) ) {
			return ''; // The new version never took its place, or the copy is gone.
		}
		return SafeFile::sha256( $file ) === SafeFile::sha256( $dir . $names[1] ) ? '' : $names[1];
	}

	/**
	 * Whether a change is running or was interrupted.
	 *
	 * @return bool
	 */
	public static function is_open() {
		return null !== Options::get( self::OPTION, null );
	}

	/**
	 * Deletes what an interrupted change left behind, except for a copy that may still be needed.
	 *
	 * @return string Name of that copy, "fix_busy" while a change is running or for ten minutes after PHP was killed, otherwise empty.
	 */
	public static function settle() {
		return self::is_open() ? Repairs::alone( array( __CLASS__, 'settle_now' ) ) : '';
	}

	/**
	 * See settle().
	 *
	 * @return string
	 */
	public static function settle_now() {
		$kept = self::kept();
		return '' === $kept ? self::forget_now() : $kept;
	}

	/**
	 * Deletes the copy as well, because the administrator said that the site works, or because the plugin is deleted.
	 */
	public static function forget() {
		if ( self::is_open() ) {
			Repairs::alone( array( __CLASS__, 'forget_now' ) );
		}
	}

	/**
	 * See forget().
	 *
	 * @return string Empty.
	 */
	public static function forget_now() {
		$file = self::file();
		if ( '' !== $file ) {
			self::clean_up( dirname( $file ), (array) Options::get( self::OPTION, array() ) );
		}
		return '';
	}

	/**
	 * Whether a file has a name that this class gives.
	 *
	 * @param mixed $name Name.
	 * @return bool
	 */
	private static function is_ours( $name ) {
		return is_string( $name ) && 1 === preg_match( '/^\.towerhound-[a-f0-9]{32}\.tmp$/D', $name );
	}

	/**
	 * Deletes files of a change. The option goes only when all of them are gone.
	 *
	 * @param string   $dir   Directory of wp-config.php.
	 * @param string[] $names Names of the files.
	 */
	private static function clean_up( $dir, array $names ) {
		clearstatcache();
		foreach ( $names as $name ) {
			if ( self::is_ours( $name ) && is_file( $dir . '/' . $name ) && ! @unlink( $dir . '/' . $name ) ) {
				return;
			}
		}
		Options::delete( self::OPTION );
	}
}
