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
 * lives outside ABSPATH is stored with its absolute path.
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
	 * Absolute path for a stored path.
	 *
	 * @param string $stored Stored path.
	 * @return string
	 */
	public static function abs( $stored ) {
		if ( '' !== $stored && '/' === $stored[0] ) {
			return $stored;
		}
		return self::root() . $stored;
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
	 * Stored path of the uploads directory, with a trailing slash.
	 *
	 * @return string
	 */
	public static function uploads_prefix() {
		static $prefix = null;
		if ( null === $prefix ) {
			$uploads = wp_upload_dir( null, false );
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
