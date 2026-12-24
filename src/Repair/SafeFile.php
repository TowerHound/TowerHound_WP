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
	 * SHA-256 of a file.
	 *
	 * @param string $abs Absolute path.
	 * @return string Empty when the file cannot be read.
	 */
	public static function sha256( $abs ) {
		return is_file( $abs ) ? (string) @hash_file( 'sha256', $abs ) : '';
	}

	/**
	 * Makes PHP forget the old version of a file. Servers that never look at modification times would run it further.
	 *
	 * @param string $abs Absolute path.
	 */
	public static function refresh( $abs ) {
		clearstatcache();
		if ( function_exists( 'opcache_invalidate' ) ) {
			@opcache_invalidate( $abs, true );
		}
	}
}
