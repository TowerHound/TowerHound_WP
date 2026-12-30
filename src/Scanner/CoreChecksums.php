<?php
/**
 * WordPress core checksums.
 *
 * @package TowerHound
 */

namespace TowerHound\Scanner;

use TowerHound\Support\Options;

defined( 'ABSPATH' ) || exit;

/**
 * Fetches and caches the official MD5 checksums of the installed WordPress release from WordPress.org.
 */
final class CoreChecksums {

	const ENDPOINT = 'https://api.wordpress.org/core/checksums/1.0/';

	/**
	 * Start of the transient names. Versions up to 0.9.0 cached unchecked paths as towerhound_core_sums_*, which are
	 * no longer read.
	 */
	const CACHE_PREFIX = 'towerhound_core_md5_';

	/**
	 * A file in the WordPress root, or below one of the three core directories.
	 */
	const PATH_PATTERN = '#^(?:wp-(?:admin|includes|content)/(?:[A-Za-z0-9 ._,@+~-]+/)*)?[A-Za-z0-9 ._,@+~-]+\z#';

	/**
	 * Returns the checksum sets (path => md5) of the installed version: the site locale and en_US.
	 *
	 * A localized site may have been installed from the en_US package or the other way round, and the two
	 * packages differ in a few files, so a file is official when it matches either set. Returns an empty
	 * array when WordPress.org has no data for this version (development builds, release candidates) or
	 * cannot be reached.
	 *
	 * @return array[]
	 */
	public static function sets() {
		$version = get_bloginfo( 'version' );
		$locale  = get_locale();
		$sets    = array();

		if ( 'en_US' !== $locale ) {
			$localized = self::fetch( $version, $locale );
			if ( null !== $localized ) {
				$sets[] = $localized;
			}
		}
		$default = self::fetch( $version, 'en_US' );
		if ( null !== $default ) {
			$sets[] = $default;
		}
		return $sets;
	}

	/**
	 * Fetches one version/locale pair, cached for a day.
	 *
	 * @param string $version WordPress version.
	 * @param string $locale  Locale.
	 * @return array|null
	 */
	private static function fetch( $version, $locale ) {
		$key    = self::CACHE_PREFIX . md5( $version . '|' . $locale );
		$cached = Options::get_cached( $key );
		if ( is_array( $cached ) ) {
			return $cached;
		}

		$url      = add_query_arg(
			array(
				'version' => $version,
				'locale'  => $locale,
			),
			self::ENDPOINT
		);
		$response = wp_remote_get( $url, PackageChecksums::request_args( 15 ) );
		if ( is_wp_error( $response ) || 200 !== (int) wp_remote_retrieve_response_code( $response ) ) {
			return null;
		}
		$checksums = self::sanitize( json_decode( wp_remote_retrieve_body( $response ), true ) );
		if ( empty( $checksums ) ) {
			return null;
		}
		Options::set_cached( $key, $checksums, DAY_IN_SECONDS );
		return $checksums;
	}

	/**
	 * Reduces a decoded response to what the plugin needs: relative file paths and their MD5 values.
	 *
	 * Everything else in the response is dropped, and so is every entry whose path or checksum is not valid.
	 *
	 * @param mixed $body Decoded response.
	 * @return string[] path => md5.
	 */
	public static function sanitize( $body ) {
		$checksums = array();
		if ( ! is_array( $body ) || empty( $body['checksums'] ) || ! is_array( $body['checksums'] ) ) {
			return $checksums;
		}
		foreach ( $body['checksums'] as $path => $md5 ) {
			$path = self::sanitize_path( $path );
			if ( '' !== $path && is_string( $md5 ) && 1 === preg_match( '/^[a-f0-9]{32}\z/', $md5 ) ) {
				$checksums[ $path ] = $md5;
			}
		}
		return $checksums;
	}

	/**
	 * Returns the path when it is a relative path of a core file, otherwise an empty string.
	 *
	 * A path that sanitizing would change is refused, not repaired: the repaired path would name another file.
	 *
	 * @param mixed $path Path from the response.
	 * @return string
	 */
	private static function sanitize_path( $path ) {
		if ( ! is_string( $path ) ) {
			return '';
		}
		$clean = sanitize_text_field( $path );
		if ( $clean !== $path || 0 !== validate_file( $clean ) || 1 !== preg_match( self::PATH_PATTERN, $clean ) ) {
			return '';
		}
		return $clean;
	}
}
