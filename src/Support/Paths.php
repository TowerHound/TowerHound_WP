<?php
/**
 * Path helpers.
 *
 * @package TowerHound
 */

namespace TowerHound\Support;

defined( 'ABSPATH' ) || exit;

/**
 * Converts between absolute paths and the paths stored by the plugin.
 *
 * Stored paths are relative to the WordPress root (ABSPATH) and use forward slashes. A content directory that
 * lives outside ABSPATH is stored with its absolute path ("/srv/content", on Windows also "D:/content").
 */
final class Paths {

	/**
	 * WordPress root with a trailing slash.
	 *
	 * @return string
	 */
	public static function root() {
		return trailingslashit( wp_normalize_path( ABSPATH ) );
	}

	/**
	 * Directories walked by the scanner: the WordPress root, plus the content directory when it is outside it.
	 *
	 * @return string[] Stored-path prefixes ('' for the root).
	 */
	public static function scan_roots() {
		$roots   = array( '' );
		$content = trailingslashit( wp_normalize_path( WP_CONTENT_DIR ) );
		if ( 0 !== strpos( $content, self::root() ) ) {
			$roots[] = untrailingslashit( $content );
		}
		return $roots;
	}

	/**
	 * Whether a stored path is absolute.
	 *
	 * Drive letters only count on Windows. Elsewhere "C:" is an ordinary directory name, and treating it as absolute
	 * would let someone hide files from the scan in a directory with that name.
	 *
	 * @param string $stored  Stored path (forward slashes).
	 * @param bool   $windows Whether the site runs on Windows.
	 * @return bool
	 */
	public static function is_absolute( $stored, $windows = '\\' === DIRECTORY_SEPARATOR ) {
		if ( 0 === strpos( $stored, '/' ) ) {
			return true;
		}
		return $windows && 1 === preg_match( '/^[a-z]:\//i', $stored );
	}

	/**
	 * Absolute path for a stored path.
	 *
	 * @param string $stored  Stored path.
	 * @param bool   $windows Whether the site runs on Windows.
	 * @return string
	 */
	public static function abs( $stored, $windows = '\\' === DIRECTORY_SEPARATOR ) {
		return self::is_absolute( $stored, $windows ) ? $stored : self::root() . $stored;
	}

	/**
	 * Stored path for an absolute path.
	 *
	 * @param string $abs Absolute path.
	 * @return string
	 */
	public static function rel( $abs ) {
		$abs  = wp_normalize_path( $abs );
		$root = self::root();
		if ( 0 === strpos( $abs, $root ) ) {
			return (string) substr( $abs, strlen( $root ) );
		}
		return $abs;
	}

	/**
	 * Stored path of the uploads directory, with a trailing slash. In a network it holds those of all sites.
	 *
	 * @return string
	 */
	public static function uploads_prefix() {
		static $prefix = null;
		if ( null === $prefix ) {
			$uploads = Network::uploads();
			$base    = ! empty( $uploads['basedir'] ) ? $uploads['basedir'] : WP_CONTENT_DIR . '/uploads';
			$prefix  = trailingslashit( self::rel( $base ) );
		}
		return $prefix;
	}

	/**
	 * Hash used as the index key of a stored path.
	 *
	 * @param string $stored Stored path.
	 * @return string
	 */
	public static function hash( $stored ) {
		return md5( $stored );
	}
}
