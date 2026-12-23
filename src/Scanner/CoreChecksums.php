<?php
/**
 * WordPress core checksums.
 *
 * @package TowerHound
 */

namespace TowerHound\Scanner;

defined( 'ABSPATH' ) || exit;

/**
 * Fetches and caches the official MD5 checksums of the installed WordPress release from WordPress.org.
 */
final class CoreChecksums {

	const ENDPOINT = 'https://api.wordpress.org/core/checksums/1.0/';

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
		$key    = 'towerhound_core_sums_' . md5( $version . '|' . $locale );
		$cached = get_transient( $key );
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
		$body = json_decode( wp_remote_retrieve_body( $response ), true );
		if ( ! is_array( $body ) || empty( $body['checksums'] ) || ! is_array( $body['checksums'] ) ) {
			return null;
		}

		$checksums = array();
		foreach ( $body['checksums'] as $path => $md5 ) {
			if ( is_string( $path ) && is_string( $md5 ) && preg_match( '/^[a-f0-9]{32}$/', $md5 ) ) {
				$checksums[ $path ] = $md5;
			}
		}
		if ( empty( $checksums ) ) {
			return null;
		}
		set_transient( $key, $checksums, DAY_IN_SECONDS );
		return $checksums;
	}
}
