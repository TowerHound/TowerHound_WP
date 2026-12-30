<?php
/**
 * Checksums of plugins and themes in the WordPress.org directories.
 *
 * @package TowerHound
 */

namespace TowerHound\Scanner;

use TowerHound\Support\Options;

defined( 'ABSPATH' ) || exit;

/**
 * Fetches the SHA-256 checksums of one plugin or theme release.
 *
 * WordPress.org publishes checksum lists for plugins. It has none for themes, so the theme package itself is
 * downloaded to a temporary file, hashed and deleted. Only files that the scanner would read are kept.
 */
final class PackageChecksums {

	const PLUGIN_ENDPOINT = 'https://downloads.wordpress.org/plugin-checksums/';
	const THEME_ENDPOINT  = 'https://downloads.wordpress.org/theme/';
	const PLUGIN_PACKAGES = 'https://downloads.wordpress.org/plugin/';

	/** The directory does not have this plugin, theme or version. */
	const MISSING = 'missing';

	/** No usable answer: WordPress.org could not be reached or the download failed. */
	const FAILED = 'failed';

	/** Larger responses are cut off, which makes them unusable. */
	const MAX_BYTES = 52428800;

	/**
	 * Start of the transient names. Versions up to 0.9.0 cached unchecked paths as towerhound_package_sums_*, which are no
	 * longer read.
	 */
	const CACHE_PREFIX = 'towerhound_package_sha256_';

	/** Longest path in bytes. */
	const MAX_PATH = 1024;

	/**
	 * The release used last. A scan asks for the same one many times in a row.
	 *
	 * @var array {key, checksums}
	 */
	private static $last = array( '', array() );

	/**
	 * Checksums that were fetched within the last hour.
	 *
	 * @param string $type    Packages::PLUGIN or Packages::THEME.
	 * @param string $slug    Directory name.
	 * @param string $version Version.
	 * @param bool   $is_all  See fetch().
	 * @return array[]|null Path inside the package => SHA-256 values.
	 */
	public static function cached( $type, $slug, $version, $is_all = false ) {
		$key = self::key( $type, $slug, $version ) . ( $is_all ? '_all' : '' );
		if ( self::$last[0] === $key ) {
			return self::$last[1];
		}
		$cached = Options::get_cached( $key );
		if ( ! is_array( $cached ) ) {
			return null;
		}
		self::$last = array( $key, $cached );
		return $cached;
	}

	/**
	 * Fetches the checksums from WordPress.org and caches them for an hour, which is enough for a scan that is
	 * interrupted and for a second copy of the site.
	 *
	 * @param string $type    Packages::PLUGIN or Packages::THEME.
	 * @param string $slug    Directory name.
	 * @param string $version Version.
	 * @param int    $timeout Seconds.
	 * @param bool   $is_all  Whether to include files that cannot hold code, such as images and style sheets. This list can
	 *                        be long, so it is kept for this request only.
	 * @return array[]|string Path inside the package => SHA-256 values, or MISSING or FAILED.
	 */
	public static function fetch( $type, $slug, $version, $timeout, $is_all = false ) {
		$checksums = Packages::THEME === $type
			? self::fetch_theme( $slug, $version, $timeout, $is_all )
			: self::fetch_plugin( $slug, $version, $timeout, $is_all );
		if ( is_array( $checksums ) ) {
			$key        = self::key( $type, $slug, $version );
			self::$last = array( $key . ( $is_all ? '_all' : '' ), $checksums );
			if ( ! $is_all ) {
				Options::set_cached( $key, $checksums, HOUR_IN_SECONDS );
			}
		}
		return $checksums;
	}

	/**
	 * Drops the cached checksums of a release that is not needed any more.
	 *
	 * @param string $type    Packages::PLUGIN or Packages::THEME.
	 * @param string $slug    Directory name.
	 * @param string $version Version.
	 */
	public static function forget( $type, $slug, $version ) {
		Options::delete_cached( self::key( $type, $slug, $version ) );
	}

	/**
	 * Transient name.
	 *
	 * @param string $type    Type.
	 * @param string $slug    Directory name.
	 * @param string $version Version.
	 * @return string
	 */
	private static function key( $type, $slug, $version ) {
		return self::CACHE_PREFIX . md5( $type . '|' . $slug . '|' . $version );
	}

	/**
	 * Checksum list of a plugin release.
	 *
	 * @param string $slug    Directory name.
	 * @param string $version Version.
	 * @param int    $timeout Seconds.
	 * @param bool   $is_all  See fetch().
	 * @return array[]|string
	 */
	private static function fetch_plugin( $slug, $version, $timeout, $is_all ) {
		$response = wp_remote_get( self::PLUGIN_ENDPOINT . rawurlencode( $slug ) . '/' . rawurlencode( $version ) . '.json', self::request_args( $timeout ) );
		$problem  = self::problem( $response );
		return '' !== $problem ? $problem : self::parse( (string) wp_remote_retrieve_body( $response ), $is_all );
	}

	/**
	 * Reads a plugin checksum list. The checksum of a file is a string, or a list when the release was published
	 * more than once with different content.
	 *
	 * @param string $json   Response body.
	 * @param bool   $is_all See fetch().
	 * @return array[]|string
	 */
	public static function parse( $json, $is_all = false ) {
		$body = json_decode( $json, true );
		if ( ! is_array( $body ) || empty( $body['files'] ) || ! is_array( $body['files'] ) ) {
			return self::FAILED;
		}
		$checksums = array();
		foreach ( $body['files'] as $path => $sums ) {
			$path = (string) $path;
			if ( ! isset( $sums['sha256'] ) || ! self::is_path( $path ) || ( ! $is_all && null === FileTypes::classify( $path, '' ) ) ) {
				continue;
			}
			$valid = preg_grep( '/^[a-f0-9]{64}$/D', array_filter( (array) $sums['sha256'], 'is_string' ) );
			if ( ! empty( $valid ) ) {
				$checksums[ $path ] = array_values( $valid );
			}
		}
		return $checksums;
	}

	/**
	 * Whether a path from a checksum list or a package names a file below the directory of the plugin or theme.
	 *
	 * Plugins may name their files as they like, also with spaces or letters of any language. What is refused are paths that
	 * lead somewhere else, invalid UTF-8, control characters, and the characters that Windows does not allow in names.
	 *
	 * @param string $path Path.
	 * @return bool
	 */
	public static function is_path( $path ) {
		return strlen( $path ) <= self::MAX_PATH
			&& 1 === preg_match( '~^[^\p{Cc}<>:"|?*\\\\]+\z~u', $path )
			&& ! array_intersect( explode( '/', $path ), array( '', '.', '..' ) );
	}

	/**
	 * Downloads a theme release and hashes its files.
	 *
	 * @param string $slug    Directory name.
	 * @param string $version Version.
	 * @param int    $timeout Seconds.
	 * @param bool   $is_all  See fetch().
	 * @return array[]|string
	 */
	private static function fetch_theme( $slug, $version, $timeout, $is_all ) {
		if ( ! class_exists( 'ZipArchive' ) ) {
			return self::MISSING;
		}
		return self::with_package(
			Packages::THEME,
			$slug,
			$version,
			$timeout,
			function ( $file ) use ( $slug, $is_all ) {
				return self::hash_zip( $file, $slug, $is_all );
			}
		);
	}

	/**
	 * Downloads a release and returns one of its files. The caller has to compare it with the checksums.
	 *
	 * @param string $type    Packages::PLUGIN or Packages::THEME.
	 * @param string $slug    Directory name.
	 * @param string $version Version.
	 * @param string $inside  Path inside the package.
	 * @param int    $max     Largest file in bytes.
	 * @return string|null Content.
	 */
	public static function original( $type, $slug, $version, $inside, $max ) {
		if ( ! class_exists( 'ZipArchive' ) ) {
			return null;
		}
		$result = self::with_package(
			$type,
			$slug,
			$version,
			60,
			function ( $file ) use ( $slug, $inside, $max ) {
				return array( self::read_zip( $file, $slug . '/' . $inside, $max ) );
			}
		);
		return is_array( $result ) ? $result[0] : null;
	}

	/**
	 * Reads one file of a package.
	 *
	 * @param string $file Absolute path of the zip file.
	 * @param string $name Name in the zip file.
	 * @param int    $max  Largest file in bytes.
	 * @return string|null
	 */
	public static function read_zip( $file, $name, $max ) {
		$zip = new \ZipArchive();
		if ( true !== $zip->open( $file ) ) {
			return null;
		}
		$stat    = $zip->statName( $name );
		$content = $stat && $stat['size'] <= $max ? $zip->getFromName( $name ) : false;
		$zip->close();
		return is_string( $content ) ? $content : null;
	}

	/**
	 * Downloads a release to a temporary file and deletes it after use.
	 *
	 * @param string   $type    Packages::PLUGIN or Packages::THEME.
	 * @param string   $slug    Directory name.
	 * @param string   $version Version.
	 * @param int      $timeout Seconds.
	 * @param callable $read    Gets the path of the zip file.
	 * @return mixed What $read returned, or MISSING or FAILED.
	 */
	private static function with_package( $type, $slug, $version, $timeout, $read ) {
		require_once ABSPATH . 'wp-admin/includes/file.php';
		$file = wp_tempnam( 'towerhound' );
		if ( ! $file ) {
			return self::FAILED;
		}
		$response = wp_remote_get(
			( Packages::THEME === $type ? self::THEME_ENDPOINT : self::PLUGIN_PACKAGES ) . rawurlencode( $slug . '.' . $version ) . '.zip',
			array(
				'stream'              => true,
				'filename'            => $file,
				'limit_response_size' => self::MAX_BYTES,
			) + self::request_args( $timeout )
		);
		$problem  = self::problem( $response );
		$result   = '' !== $problem ? $problem : $read( $file );
		wp_delete_file( $file );
		return $result;
	}

	/**
	 * Hashes the files of a package.
	 *
	 * @param string $file   Absolute path of the zip file.
	 * @param string $slug   Directory at the top of the package.
	 * @param bool   $is_all See fetch().
	 * @return array[]|string
	 */
	public static function hash_zip( $file, $slug, $is_all = false ) {
		$zip = new \ZipArchive();
		if ( true !== $zip->open( $file ) ) {
			return self::FAILED;
		}
		$checksums = array();
		$prefix    = $slug . '/';
		for ( $i = 0; $i < $zip->numFiles; $i++ ) { // phpcs:ignore WordPress.NamingConventions.ValidVariableName.UsedPropertyNotSnakeCase -- PHP class.
			$name   = (string) $zip->getNameIndex( $i );
			$inside = (string) substr( $name, strlen( $prefix ) );
			if ( 0 !== strpos( $name, $prefix ) || ! self::is_path( $inside ) || ( ! $is_all && null === FileTypes::classify( $name, '' ) ) ) {
				continue;
			}
			$content = $zip->getFromIndex( $i );
			if ( is_string( $content ) ) {
				$checksums[ $inside ] = array( hash( 'sha256', $content ) );
			}
		}
		$zip->close();
		return $checksums;
	}

	/**
	 * Request options. The default user agent of WordPress contains the address of the site; these requests do not
	 * need it.
	 *
	 * @param int $timeout Seconds.
	 * @return array
	 */
	public static function request_args( $timeout ) {
		return array(
			'timeout'    => $timeout,
			'user-agent' => 'TowerHound/' . TOWERHOUND_VERSION,
		);
	}

	/**
	 * What went wrong with a request.
	 *
	 * @param array|\WP_Error $response Response.
	 * @return string MISSING, FAILED, or empty when the response can be used.
	 */
	private static function problem( $response ) {
		$code = is_wp_error( $response ) ? 0 : (int) wp_remote_retrieve_response_code( $response );
		if ( 200 === $code ) {
			return '';
		}
		return 404 === $code ? self::MISSING : self::FAILED;
	}
}
