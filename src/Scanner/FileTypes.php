<?php
/**
 * File classification for the scanner.
 *
 * @package TowerHound
 */

namespace TowerHound\Scanner;

defined( 'ABSPATH' ) || exit;

/**
 * Decides which files are content-scanned and with which signature target.
 */
final class FileTypes {

	const PHP      = 'php';
	const JS       = 'js';
	const HTML     = 'html';
	const SERVER   = 'server';
	const UPLOADED = 'uploaded';

	/** A larger file is never taken for an empty one. */
	const EMPTY_MAX_BYTES = 4096;

	/**
	 * Extensions that PHP may execute, depending on server configuration.
	 */
	const PHP_EXTENSIONS = array( 'php', 'php3', 'php4', 'php5', 'php7', 'php8', 'phtml', 'pht', 'phps', 'phar', 'inc' );

	/**
	 * Returns the scan target of a stored path, or null when the file is not content-scanned.
	 *
	 * @param string $path           Stored path.
	 * @param string $uploads_prefix Stored path of the uploads directory, with trailing slash.
	 * @return string|null
	 */
	public static function classify( $path, $uploads_prefix ) {
		$name = strtolower( basename( $path ) );

		if ( '.htaccess' === $name || '.user.ini' === $name || 'php.ini' === $name ) {
			return self::SERVER;
		}

		$ext = strtolower( (string) pathinfo( $name, PATHINFO_EXTENSION ) );
		if ( in_array( $ext, self::PHP_EXTENSIONS, true ) ) {
			return self::PHP;
		}
		if ( 'js' === $ext ) {
			return self::JS;
		}
		if ( in_array( $ext, array( 'html', 'htm', 'svg' ), true ) ) {
			return self::HTML;
		}
		// Double extensions such as "shell.php.jpg" can execute on misconfigured servers.
		if ( preg_match( '/\.(?:' . implode( '|', self::PHP_EXTENSIONS ) . ')\./', $name ) ) {
			return self::PHP;
		}
		if ( self::in_uploads( $path, $uploads_prefix ) ) {
			return self::UPLOADED;
		}
		return null;
	}

	/**
	 * Whether a stored path is inside the uploads directory. Networks that began before WordPress 3.5 keep the uploads of their
	 * other sites in wp-content/blogs.dir.
	 *
	 * @param string $path           Stored path.
	 * @param string $uploads_prefix Stored path of the uploads directory.
	 * @return bool
	 */
	public static function in_uploads( $path, $uploads_prefix ) {
		return ( '' !== $uploads_prefix && 0 === strpos( $path, $uploads_prefix ) ) || 1 === preg_match( '~(?:^|/)blogs\.dir/\d+/files/~', $path );
	}

	/**
	 * Whether PHP source contains nothing but an open tag, comments and whitespace
	 * (the "Silence is golden" index.php files that many plugins drop into directories).
	 *
	 * @param string $source PHP source.
	 * @return bool
	 */
	public static function is_empty_php( $source ) {
		if ( strlen( $source ) > self::EMPTY_MAX_BYTES || ! function_exists( 'token_get_all' ) ) {
			return false;
		}
		$harmless = array( T_OPEN_TAG, T_CLOSE_TAG, T_COMMENT, T_DOC_COMMENT, T_WHITESPACE );
		foreach ( @token_get_all( $source ) as $token ) { // phpcs:ignore WordPress.PHP.NoSilencedErrors -- binary input produces warnings before PHP 8.
			if ( ! is_array( $token ) ) {
				return false;
			}
			if ( T_INLINE_HTML === $token[0] && '' === trim( $token[1] ) ) {
				continue;
			}
			if ( ! in_array( $token[0], $harmless, true ) ) {
				return false;
			}
		}
		return true;
	}
}
