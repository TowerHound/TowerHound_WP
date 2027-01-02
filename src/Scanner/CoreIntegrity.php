<?php
/**
 * Core file verification against official checksums.
 *
 * @package TowerHound
 */

namespace TowerHound\Scanner;

defined( 'ABSPATH' ) || exit;

/**
 * Decides whether a file in a WordPress core location is the official one.
 *
 * Works with one or more checksum sets (path => md5). Several sets are used when the site runs a localized
 * release: the localized package and the en_US package differ in a few files (version.php, readme.html,
 * wp-config-sample.php), and a site may have been installed from either one. A file is official when it
 * matches any set.
 */
final class CoreIntegrity {

	/** The file matches an official checksum. */
	const OK = 'ok';

	/** The file is listed in the checksums and its content differs. */
	const MODIFIED = 'modified';

	/** The file is listed in the checksums but could not be read, so it could not be verified. */
	const UNREADABLE = 'unreadable';

	/** The file is not part of the release. */
	const UNKNOWN = 'unknown';

	/** The file is not part of the release under this name, but its content is identical to an official file. */
	const COPY = 'copy';

	/**
	 * Files above this size are not re-read for the line ending comparison.
	 */
	const NORMALIZE_MAX_BYTES = 8388608;

	/**
	 * Checksum sets, path => md5.
	 *
	 * @var array[]
	 */
	private $sets;

	/**
	 * Every official md5, as keys.
	 *
	 * @var array|null
	 */
	private $known = null;

	/**
	 * Constructor.
	 *
	 * @param array[] $sets One or more path => md5 maps.
	 */
	public function __construct( array $sets ) {
		$this->sets = array_values( array_filter( $sets, 'is_array' ) );
	}

	/**
	 * Whether the path is part of the release.
	 *
	 * @param string $path Stored path.
	 * @return bool
	 */
	public function is_listed( $path ) {
		foreach ( $this->sets as $set ) {
			if ( isset( $set[ $path ] ) ) {
				return true;
			}
		}
		return false;
	}

	/**
	 * Paths that every set lists. Only these are reported as missing: a file that one package has and the
	 * other does not may be absent legitimately.
	 *
	 * @return string[]
	 */
	public function required_paths() {
		if ( empty( $this->sets ) ) {
			return array();
		}
		$paths = $this->sets[0];
		foreach ( array_slice( $this->sets, 1 ) as $set ) {
			$paths = array_intersect_key( $paths, $set );
		}
		return array_keys( $paths );
	}

	/**
	 * Verifies one file.
	 *
	 * @param string $path Stored path.
	 * @param string $abs  Absolute path.
	 * @return string One of the class constants.
	 */
	public function verify( $path, $abs ) {
		$md5 = is_readable( $abs ) ? @md5_file( $abs ) : false; // phpcs:ignore WordPress.PHP.NoSilencedErrors -- the file may vanish during the scan.

		$expected = $this->expected( $path );
		if ( empty( $expected ) ) {
			return ( is_string( $md5 ) && $this->is_known_md5( $md5 ) ) ? self::COPY : self::UNKNOWN;
		}
		if ( ! is_string( $md5 ) ) {
			return self::UNREADABLE;
		}
		if ( isset( $expected[ $md5 ] ) || $this->matches_normalized( $abs, $expected ) ) {
			return self::OK;
		}
		return self::MODIFIED;
	}

	/**
	 * Whether this is the official content of a path, byte for byte.
	 *
	 * @param string $path    Stored path.
	 * @param string $content Content.
	 * @return bool
	 */
	public function is_official( $path, $content ) {
		return isset( $this->expected( $path )[ md5( $content ) ] );
	}

	/**
	 * Whether the release packages of WordPress have different versions of a path, see the description of this class.
	 *
	 * @param string $path Stored path.
	 * @return bool
	 */
	public function has_versions( $path ) {
		return count( $this->expected( $path ) ) > 1;
	}

	/**
	 * Official md5 values of a path, as keys.
	 *
	 * @param string $path Stored path.
	 * @return array
	 */
	private function expected( $path ) {
		$expected = array();
		foreach ( $this->sets as $set ) {
			if ( isset( $set[ $path ] ) ) {
				$expected[ $set[ $path ] ] = true;
			}
		}
		return $expected;
	}

	/**
	 * Whether the md5 belongs to any official file.
	 *
	 * @param string $md5 md5.
	 * @return bool
	 */
	private function is_known_md5( $md5 ) {
		if ( null === $this->known ) {
			$this->known = array();
			foreach ( $this->sets as $set ) {
				$this->known += array_flip( $set );
			}
		}
		return isset( $this->known[ $md5 ] );
	}

	/**
	 * Whether the file matches after undoing changes that do not alter code: Windows line endings (FTP ASCII
	 * transfers, Git autocrlf) and a UTF-8 byte order mark added by an editor.
	 *
	 * @param string $abs      Absolute path.
	 * @param array  $expected Official md5 values, as keys.
	 * @return bool
	 */
	private function matches_normalized( $abs, array $expected ) {
		$size = @filesize( $abs ); // phpcs:ignore WordPress.PHP.NoSilencedErrors -- the file may vanish during the scan.
		if ( false === $size || $size > self::NORMALIZE_MAX_BYTES ) {
			return false;
		}
		$content = @file_get_contents( $abs ); // phpcs:ignore WordPress.PHP.NoSilencedErrors,WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents -- local file, may vanish.
		if ( ! is_string( $content ) ) {
			return false;
		}
		$normalized = str_replace( "\r\n", "\n", $content );
		if ( 0 === strpos( $normalized, "\xEF\xBB\xBF" ) ) {
			$normalized = (string) substr( $normalized, 3 );
		}
		return $normalized !== $content && isset( $expected[ md5( $normalized ) ] );
	}
}
