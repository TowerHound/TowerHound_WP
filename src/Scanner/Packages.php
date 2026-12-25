<?php
/**
 * Installed plugins and themes, seen as copies of a WordPress.org package.
 *
 * @package TowerHound
 */

namespace TowerHound\Scanner;

use TowerHound\Support\Paths;

defined( 'ABSPATH' ) || exit;

/**
 * Finds plugin and theme directories, reads which version is installed and compares files with that release.
 *
 * Works for the site itself and for every other WordPress copy below it (staging, old versions of the site).
 * Nothing here trusts a name: the directory name and the version header only decide which release to compare
 * with. A file is original when its content is the content of the same file in that release.
 */
final class Packages {

	const PLUGIN = 'plugin';
	const THEME  = 'theme';

	/**
	 * Start of the th_files.scanned_rules value of a file that was found to be original, see tag().
	 */
	const TAG_PREFIX = 'o:';

	/** The same for an official WordPress core file. */
	const CORE_TAG = 'o:core';

	/**
	 * A plugin directory can hold more than one file with a plugin header. This many versions are tried.
	 */
	const MAX_VERSIONS = 3;

	/**
	 * Stored paths of the plugin and theme directories of this site, which may have been moved or renamed.
	 *
	 * @return string[] Type => stored path.
	 */
	public static function site_roots() {
		return array(
			self::PLUGIN => untrailingslashit( Paths::rel( WP_PLUGIN_DIR ) ),
			self::THEME  => untrailingslashit( Paths::rel( get_theme_root() ) ),
		);
	}

	/**
	 * Whether a directory is the directory of one plugin or theme.
	 *
	 * Directories inside the uploads directory do not count: no plugin is installed there, and PHP files in it
	 * are reported because of their location, whatever they contain.
	 *
	 * @param string   $dir     Stored path of a directory.
	 * @param string[] $roots   Plugin and theme directories of the site, see site_roots().
	 * @param string   $uploads Uploads prefix.
	 * @return string|null PLUGIN, THEME or null.
	 */
	public static function type_of( $dir, array $roots, $uploads ) {
		$slash = strrpos( $dir, '/' );
		if ( false === $slash || FileTypes::in_uploads( $dir, $uploads ) || ! preg_match( '/^[a-z0-9][a-z0-9._-]*$/iD', substr( $dir, $slash + 1 ) ) ) {
			return null;
		}
		$parent = substr( $dir, 0, $slash );
		$type   = array_search( $parent, $roots, true );
		if ( false !== $type ) {
			return $type;
		}
		return preg_match( '~(?:^|/)wp-content/(plugin|theme)s$~D', $parent, $m ) ? $m[1] : null;
	}

	/**
	 * Plugin and theme directories that a file is in.
	 *
	 * @param string   $path    Stored path of a file.
	 * @param string[] $roots   See site_roots().
	 * @param string   $uploads Uploads prefix.
	 * @return string[] Stored path of the directory => type.
	 */
	public static function containing( $path, array $roots, $uploads ) {
		$found = array();
		$slash = strpos( $path, '/', 1 );
		while ( false !== $slash ) {
			$dir  = substr( $path, 0, $slash );
			$type = self::type_of( $dir, $roots, $uploads );
			if ( null !== $type ) {
				$found[ $dir ] = $type;
			}
			$slash = strpos( $path, '/', $slash + 1 );
		}
		return $found;
	}

	/**
	 * Installed versions according to the plugin or theme header.
	 *
	 * @param string $type PLUGIN or THEME.
	 * @param string $abs  Absolute path of the directory.
	 * @return string[] Usually one. Empty when there is no usable header, or when the header says that updates
	 *                  come from somewhere else than WordPress.org.
	 */
	public static function versions( $type, $abs ) {
		$versions = array();
		foreach ( self::header_files( $type, $abs ) as $file ) {
			$header = get_file_data(
				$file,
				array(
					'name'    => self::THEME === $type ? 'Theme Name' : 'Plugin Name',
					'version' => 'Version',
					'updates' => 'Update URI',
				)
			);
			if ( '' === $header['name'] || ! preg_match( '/^[0-9a-z][0-9a-z._-]{0,63}$/iD', $header['version'] ) ) {
				continue;
			}
			if ( '' !== $header['updates'] && ! preg_match( '~^(?:https?://)?(?:www\.)?(?:wordpress|w)\.org(?:/|$)~i', $header['updates'] ) ) { // phpcs:ignore WordPress.WP.CapitalPDangit -- host name.
				continue;
			}
			$versions[ $header['version'] ] = true;
			if ( count( $versions ) >= self::MAX_VERSIONS ) {
				break;
			}
		}
		return array_map( 'strval', array_keys( $versions ) );
	}

	/**
	 * Files that may hold the header, the most likely one first.
	 *
	 * @param string $type PLUGIN or THEME.
	 * @param string $abs  Absolute path of the directory.
	 * @return string[] Absolute paths.
	 */
	private static function header_files( $type, $abs ) {
		$names = array( 'style.css' );
		if ( self::PLUGIN === $type ) {
			$entries = @scandir( $abs ); // phpcs:ignore WordPress.PHP.NoSilencedErrors -- the directory may vanish during the scan.
			$names   = preg_grep( '/\.php$/iD', is_array( $entries ) ? $entries : array() );
			$main    = basename( $abs ) . '.php';
			if ( in_array( $main, $names, true ) ) {
				array_unshift( $names, $main );
			}
		}
		$files = array();
		foreach ( array_unique( $names ) as $name ) {
			if ( is_file( $abs . '/' . $name ) && is_readable( $abs . '/' . $name ) ) {
				$files[] = $abs . '/' . $name;
			}
		}
		return $files;
	}

	/**
	 * Whether a file has the content of the same file in the release.
	 *
	 * The comparison is exact. The file is hashed here instead of trusting the hash in the file index, which is
	 * only renewed when the size or the modification time of a file changes.
	 *
	 * @param array[] $checksums Checksums of the release, path => SHA-256 values.
	 * @param string  $inside    Path inside the plugin or theme directory.
	 * @param string  $abs       Absolute path.
	 * @return bool
	 */
	public static function is_original( array $checksums, $inside, $abs ) {
		if ( empty( $checksums[ $inside ] ) || ! is_file( $abs ) || ! is_readable( $abs ) ) {
			return false;
		}
		$sha = @hash_file( 'sha256', $abs ); // phpcs:ignore WordPress.PHP.NoSilencedErrors -- the file may vanish during the scan.
		return is_string( $sha ) && in_array( $sha, $checksums[ $inside ], true );
	}

	/**
	 * Mark that is stored with an original file. It names what the file was compared with, so it stops being
	 * valid when the plugin or theme changes its version, and when TowerHound is updated.
	 *
	 * @param string $type    PLUGIN or THEME.
	 * @param string $dir     Stored path of the directory.
	 * @param string $version Version.
	 * @return string 32 characters.
	 */
	public static function tag( $type, $dir, $version ) {
		return self::TAG_PREFIX . substr( md5( $type . '|' . $dir . '|' . $version . '|' . TOWERHOUND_VERSION ), 0, 30 );
	}
}
