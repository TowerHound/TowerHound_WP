<?php
/**
 * Originals of WordPress, plugin and theme files.
 *
 * @package TowerHound
 */

namespace TowerHound\Repair;

use TowerHound\Scanner\CoreChecksums;
use TowerHound\Scanner\CoreIntegrity;
use TowerHound\Scanner\FileTypes;
use TowerHound\Scanner\PackageChecksums;
use TowerHound\Scanner\Packages;
use TowerHound\Support\Paths;

defined( 'ABSPATH' ) || exit;

/**
 * Finds the WordPress.org release that a file belongs to and downloads the original.
 *
 * The scanner decides what is original: CoreIntegrity for WordPress itself, Packages for plugins and themes. A
 * download that does not pass the same check is never used.
 */
final class Originals {

	/** WordPress.org has no original of this file. */
	const NONE = 'none';

	/** WordPress.org could not be asked, or the download failed. */
	const FAILED = 'failed';

	/** Single files of every WordPress release, the same ones as in the release packages. */
	const CORE_ENDPOINT = 'https://core.svn.wordpress.org/tags/';

	/**
	 * Larger files are not replaced.
	 */
	const MAX_BYTES = 20971520;

	/**
	 * Files that are compared to recognize an installed plugin or theme.
	 */
	const MAX_COMPARED = 200;

	/**
	 * Whether a file is where WordPress has its own files.
	 *
	 * @param string $path Stored path.
	 * @return bool
	 */
	public static function is_core_path( $path ) {
		return false === strpos( $path, '/' ) || preg_match( '~^wp-(?:admin|includes)/~', $path );
	}

	/**
	 * Finds the original of a file. Asks WordPress.org for the checksums unless they are cached.
	 *
	 * @param string $path Stored path.
	 * @return array|string {type: core, plugin or theme, slug, version, inside: path inside the release, checks: checksums of
	 *                      the release, content: see download(), only when it was needed}, or NONE or FAILED.
	 */
	public static function find( $path ) {
		$uploads = Paths::uploads_prefix();
		if ( FileTypes::in_uploads( $path, $uploads ) ) {
			return self::NONE;
		}
		if ( self::is_core_path( $path ) ) {
			$sets = CoreChecksums::sets();
			if ( empty( $sets ) ) {
				return self::FAILED;
			}
			$integrity = new CoreIntegrity( $sets );
			if ( ! $integrity->is_listed( $path ) ) {
				return self::NONE;
			}
			return array(
				'type'    => 'core',
				'slug'    => 'WordPress',
				'version' => get_bloginfo( 'version' ),
				'inside'  => $path,
				'checks'  => $integrity,
			);
		}

		$result = self::NONE;
		foreach ( Packages::containing( $path, Packages::site_roots(), $uploads ) as $dir => $type ) {
			$slug   = basename( $dir );
			$inside = substr( $path, strlen( $dir ) + 1 );
			foreach ( Packages::versions( $type, Paths::abs( $dir ) ) as $version ) {
				$checksums = PackageChecksums::cached( $type, $slug, $version );
				if ( null === $checksums ) {
					$checksums = PackageChecksums::fetch( $type, $slug, $version, 15 );
				}
				if ( is_array( $checksums ) ) {
					if ( empty( $checksums[ $inside ] ) ) {
						break;
					}
					$original = array(
						'type'    => $type,
						'slug'    => $slug,
						'version' => $version,
						'inside'  => $inside,
						'checks'  => $checksums,
					);
					if ( self::is_installed( $checksums, $inside, Paths::abs( $dir ) ) ) {
						return $original;
					}
					if ( Packages::PLUGIN === $type && 1 === count( $checksums ) ) {
						$original['content'] = self::download( $original );
						if ( null === $original['content'] ) {
							return self::FAILED;
						}
						if ( self::has_same_header( $original['content'], Paths::abs( $path ) ) ) {
							return $original;
						}
					}
					break;
				}
				if ( PackageChecksums::FAILED === $checksums ) {
					$result = self::FAILED;
				}
			}
		}
		return $result;
	}

	/**
	 * Whether a directory really holds this release. A plugin or theme that was made for the site can have the name and
	 * version of a different one in the directory, whose files must not be put there. One more original file is proof
	 * enough; very small files are not, because many packages contain the same ones.
	 *
	 * @param array[] $checksums Checksums of the release.
	 * @param string  $inside    File that is to be replaced.
	 * @param string  $dir       Absolute path of the directory.
	 * @return bool
	 */
	private static function is_installed( array $checksums, $inside, $dir ) {
		$compared = 0;
		foreach ( array_keys( $checksums ) as $other ) {
			$abs = $dir . '/' . $other;
			if ( (string) $other === $inside || ! is_file( $abs ) || filesize( $abs ) < 200 ) {
				continue;
			}
			if ( Packages::is_original( $checksums, $other, $abs ) ) {
				return true;
			}
			if ( ++$compared >= self::MAX_COMPARED ) {
				return false;
			}
		}
		return false;
	}

	/**
	 * Whether a plugin that consists of one file is the same as the original. There is no other file to recognize it
	 * by, so both have to name the same plugin and the same author.
	 *
	 * @param string $content Content of the original.
	 * @param string $abs     Absolute path of the installed file.
	 * @return bool
	 */
	private static function has_same_header( $content, $abs ) {
		$names = array(
			'name'   => 'Plugin Name',
			'author' => 'Author',
		);
		if ( ! function_exists( 'wp_tempnam' ) ) {
			require_once ABSPATH . 'wp-admin/includes/file.php'; // Not loaded outside of the admin pages.
		}
		$file  = wp_tempnam( 'towerhound' );
		$saved = $file && strlen( $content ) === file_put_contents( $file, $content ); // phpcs:ignore WordPress.WP.AlternativeFunctions -- get_file_data() reads files only.
		$there = $saved ? get_file_data( $file, $names ) : array();
		if ( $file ) {
			wp_delete_file( $file );
		}
		return $saved && '' !== $there['name'] && '' !== $there['author'] && get_file_data( $abs, $names ) === $there;
	}

	/**
	 * Downloads an original.
	 *
	 * @param array $original See find().
	 * @return string|null Content that is not checked yet, see is_original().
	 */
	public static function download( array $original ) {
		if ( isset( $original['content'] ) ) {
			return $original['content'];
		}
		if ( 'core' !== $original['type'] ) {
			return PackageChecksums::original( $original['type'], $original['slug'], $original['version'], $original['inside'], self::MAX_BYTES );
		}
		$url      = self::CORE_ENDPOINT . rawurlencode( $original['version'] ) . '/' . implode( '/', array_map( 'rawurlencode', explode( '/', $original['inside'] ) ) );
		$response = wp_remote_get( $url, array( 'limit_response_size' => self::MAX_BYTES ) + PackageChecksums::request_args( 30 ) );
		return 200 === (int) wp_remote_retrieve_response_code( $response ) ? (string) wp_remote_retrieve_body( $response ) : null;
	}

	/**
	 * Whether a file has the content of the original.
	 *
	 * @param array  $original See find().
	 * @param string $abs      Absolute path.
	 * @return bool
	 */
	public static function is_original( array $original, $abs ) {
		return $original['checks'] instanceof CoreIntegrity
			? CoreIntegrity::OK === $original['checks']->verify( $original['inside'], $abs )
			: Packages::is_original( $original['checks'], $original['inside'], $abs );
	}
}
