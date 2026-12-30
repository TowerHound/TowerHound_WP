<?php
/**
 * Changes single files below the WordPress root.
 *
 * @package TowerHound
 */

namespace TowerHound\Repair;

use TowerHound\Support\Paths;

defined( 'ABSPATH' ) || exit;

// phpcs:disable WordPress.WP.AlternativeFunctions -- WP_Filesystem may ask for FTP credentials and has no atomic replacement.
// phpcs:disable WordPress.PHP.NoSilencedErrors -- a file can vanish or be locked at any time; every result is checked.

/**
 * Decides whether a file may be changed, and creates new files next to it.
 *
 * A file is never written in place. New content goes to a temporary file in the same directory, which then takes the
 * name of the old one. Renaming is atomic and replaces the directory entry itself, so it cannot follow a link that
 * someone puts there in the meantime.
 */
final class SafeFile {

	/**
	 * Longest time in seconds that a change waits for OPcache.
	 */
	const MAX_DELAY = 61;

	/**
	 * Why the file of a stored path must not or cannot be changed.
	 *
	 * @param string $path       Stored path.
	 * @param bool   $must_exist Whether there has to be a file. Otherwise only the directory has to exist.
	 * @return string unsafe, link, missing, unreadable or readonly; empty when it can be changed.
	 */
	public static function problem( $path, $must_exist = true ) {
		clearstatcache();
		list( $root, $inside ) = self::split( $path );
		if ( '' === $root || ! self::is_plain( $inside ) ) {
			return 'unsafe';
		}
		$abs       = Paths::abs( $path );
		$real_root = realpath( $root );
		$real_dir  = realpath( dirname( $abs ) );
		if ( false === $real_root || false === $real_dir ) {
			return 'missing';
		}
		// The root itself may be reached through a link. Below it there must not be any.
		$dir      = dirname( $inside );
		$expected = rtrim( wp_normalize_path( $real_root ), '/' ) . ( '.' === $dir ? '' : '/' . $dir );
		if ( is_link( $abs ) || rtrim( wp_normalize_path( $real_dir ), '/' ) !== $expected ) {
			return 'link';
		}
		if ( file_exists( $abs ) ) {
			if ( ! is_file( $abs ) ) {
				return 'unsafe';
			}
			if ( ! is_readable( $abs ) ) {
				return 'unreadable';
			}
		} elseif ( $must_exist ) {
			return 'missing';
		}
		return is_writable( dirname( $abs ) ) ? '' : 'readonly';
	}

	/**
	 * Splits a stored path into the directory that the scanner started from and the rest.
	 *
	 * @param string $path Stored path.
	 * @return string[] {root, path inside the root}. The root is empty when the path is outside of all of them.
	 */
	private static function split( $path ) {
		if ( ! Paths::is_absolute( $path ) ) {
			return array( Paths::root(), $path );
		}
		foreach ( Paths::scan_roots() as $root ) {
			if ( '' !== $root && 0 === strpos( $path, $root . '/' ) ) {
				return array( $root, substr( $path, strlen( $root ) + 1 ) );
			}
		}
		return array( '', '' );
	}

	/**
	 * Whether a relative path goes straight down: no "..", no empty parts, no NUL byte.
	 *
	 * @param string $path Path.
	 * @return bool
	 */
	private static function is_plain( $path ) {
		return false === strpos( $path, "\0" ) && ! array_intersect( array( '', '.', '..' ), explode( '/', $path ) );
	}

	/**
	 * Name for a temporary file in the directory of a file. It cannot be guessed, and servers do not run it.
	 *
	 * @param string $abs Absolute path of the file.
	 * @return string Absolute path.
	 */
	public static function beside( $abs ) {
		return dirname( $abs ) . '/.towerhound-' . bin2hex( random_bytes( 16 ) ) . '.tmp';
	}

	/**
	 * Creates a file that only the web server's user can read. Fails when there is something under this name.
	 *
	 * @param string $abs Absolute path.
	 * @return resource|null
	 */
	public static function create( $abs ) {
		$handle = @fopen( $abs, 'xb' );
		if ( ! $handle ) {
			return null;
		}
		@chmod( $abs, 0600 );
		return $handle;
	}

	/**
	 * Creates a file with the given content.
	 *
	 * @param string $abs     Absolute path.
	 * @param string $content Content.
	 * @return bool
	 */
	public static function write( $abs, $content ) {
		$handle = self::create( $abs );
		if ( ! $handle ) {
			return false;
		}
		$done = strlen( $content ) === @fwrite( $handle, $content );
		$done = fclose( $handle ) && $done;
		if ( ! $done ) {
			@unlink( $abs );
		}
		return $done;
	}

	/**
	 * Writes a file. The new content takes the place of the old in one step, unless the file belongs to another user: it would
	 * then belong to the web server, and the owner could no longer change it over FTP.
	 *
	 * @param string $file    Absolute path.
	 * @param string $content Content.
	 * @return bool
	 */
	public static function put( $file, $content ) {
		clearstatcache();
		if ( is_link( $file ) ) {
			return false;
		}
		$mode = is_file( $file ) ? @fileperms( $file ) & 0777 : 0644;
		$new  = self::beside( $file );
		if ( ! self::write( $new, $content ) ) {
			return false;
		}
		if ( is_file( $file ) && @fileowner( $file ) !== @fileowner( $new ) ) {
			@unlink( $new );
			return strlen( $content ) === @file_put_contents( $file, $content, LOCK_EX );
		}
		if ( ! @chmod( $new, $mode ) || ! @rename( $new, $file ) ) {
			@unlink( $new );
			return false;
		}
		return true;
	}

	/**
	 * SHA-256 of a file.
	 *
	 * @param string $abs Absolute path.
	 * @return string Empty when the file cannot be read.
	 */
	public static function sha256( $abs ) {
		return is_file( $abs ) ? (string) @hash_file( 'sha256', $abs ) : '';
	}

	/**
	 * Makes PHP forget the old version of a file that was changed.
	 *
	 * @param string $abs Absolute path.
	 * @return int|null Seconds until the change has an effect in every process, see delay().
	 */
	public static function refresh( $abs ) {
		clearstatcache();
		return self::delay( $abs );
	}

	/**
	 * How long OPcache may run the old version of a file after a change.
	 *
	 * Some hosts disable opcache_invalidate() or restrict it. OPcache then notices a change when it looks at the
	 * modification time the next time, or never if that is turned off. Until then the site seems to work even if the
	 * change broke it, and malware that was moved away goes on running.
	 *
	 * @param string $changed Absolute path of a file that was changed and has to be forgotten. Empty to only ask.
	 * @return int|null Seconds, or null when it takes longer than MAX_DELAY.
	 */
	public static function delay( $changed = '' ) {
		if ( ! self::is_on( 'opcache.enable' ) || ( 'cli' === PHP_SAPI && ! self::is_on( 'opcache.enable_cli' ) ) ) {
			return 0;
		}
		if ( function_exists( 'opcache_invalidate' ) && ( '' === $changed ? @opcache_invalidate( __FILE__ ) : @opcache_invalidate( $changed, true ) ) ) {
			return 0;
		}
		$seconds = 1 + (int) ini_get( 'opcache.revalidate_freq' );
		return self::is_on( 'opcache.validate_timestamps' ) && $seconds <= self::MAX_DELAY ? $seconds : null;
	}

	/**
	 * Whether a PHP setting is turned on.
	 *
	 * @param string $name Name.
	 * @return bool
	 */
	private static function is_on( $name ) {
		return filter_var( ini_get( $name ), FILTER_VALIDATE_BOOLEAN );
	}
}
