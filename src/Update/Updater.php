<?php
/**
 * Updates of the plugin from TowerHound.
 *
 * @package TowerHound
 */

namespace TowerHound\Update;

use TowerHound\Connect\Trust;
use TowerHound\Support\Store;

defined( 'ABSPATH' ) || exit;

/**
 * Shows new versions on the update screens of WordPress and checks the package before WordPress unpacks it.
 *
 * The build for the WordPress.org directory does not have this directory, because plugins there are updated by
 * WordPress.org only. See bin/build-zip.sh.
 *
 * Asking for a new version works without a key and sends nothing about the site.
 */
final class Updater {

	/** Name in Store. */
	const NAME = 'update_state';

	/** Seconds between two requests. WordPress itself looks for updates twice a day and when someone opens its screens. */
	const WAIT = 300;

	/** Seconds that a download may take. */
	const DOWNLOAD_TIMEOUT = 300;

	const DEFAULTS = array(
		'asked_at' => 0,    // Last request.
		'envelope' => null, // Last release that was signed correctly, see Release::open().
	);

	/**
	 * Hooks into the update screens.
	 */
	public static function register() {
		add_filter( 'pre_set_site_transient_update_plugins', array( __CLASS__, 'offer' ) );
		add_filter( 'plugins_api', array( __CLASS__, 'details' ), 10, 3 );
		add_filter( 'upgrader_pre_download', array( __CLASS__, 'download' ), 10, 4 );
	}

	/**
	 * Adds the current release to what WordPress stores after it looked for updates. An entry of the WordPress.org
	 * directory is dropped: the plugin there has the same name, but is another build.
	 *
	 * @param mixed $updates List of updates.
	 * @return mixed
	 */
	public static function offer( $updates ) {
		if ( ! is_object( $updates ) ) {
			return $updates;
		}
		$plugin  = plugin_basename( TOWERHOUND_FILE );
		$updates = clone $updates;
		foreach ( array( 'response', 'no_update' ) as $list ) {
			$updates->$list = isset( $updates->$list ) && is_array( $updates->$list ) ? $updates->$list : array();
			unset( $updates->{$list}[ $plugin ] );
		}
		$release = self::current( true );
		if ( ! $release ) {
			return $updates;
		}
		// Read from the file: right after an update this is still the code of the old version.
		$installed = get_file_data( TOWERHOUND_FILE, array( 'version' => 'Version' ) );
		$list      = version_compare( $release['version'], $installed['version'], '>' ) && self::can_offer( $release ) ? 'response' : 'no_update';

		$updates->{$list}[ $plugin ] = (object) array(
			'id'           => Release::FILES,
			'slug'         => dirname( $plugin ),
			'plugin'       => $plugin,
			'new_version'  => $release['version'],
			'url'          => Trust::PLUGIN,
			'package'      => $release['url'],
			'icons'        => array( 'svg' => plugins_url( 'assets/brand/menu-icon-dark.svg', TOWERHOUND_FILE ) ),
			'banners'      => array(),
			'requires'     => $release['requires'],
			'tested'       => $release['tested'],
			'requires_php' => $release['requires_php'],
		);
		return $updates;
	}

	/**
	 * Answers what the window "View details" asks for.
	 *
	 * @param mixed  $result Answer of another plugin, false for none.
	 * @param string $action What is asked for.
	 * @param object $args   Arguments.
	 * @return mixed
	 */
	public static function details( $result, $action = '', $args = null ) {
		$slug = dirname( plugin_basename( TOWERHOUND_FILE ) );
		if ( 'plugin_information' !== $action || ! is_object( $args ) || ! isset( $args->slug ) || $slug !== $args->slug ) {
			return $result;
		}
		$release = self::current( false );
		if ( ! $release ) {
			return $result;
		}
		$changes = '';
		foreach ( $release['changes'] as $change ) {
			$changes .= '<li>' . esc_html( $change ) . '</li>';
		}
		return (object) array(
			'name'          => 'TowerHound',
			'slug'          => $slug,
			'version'       => $release['version'],
			'author'        => '<a href="https://towerhound.com">TowerHound</a>',
			'homepage'      => Trust::PLUGIN,
			'requires'      => $release['requires'],
			'tested'        => $release['tested'],
			'requires_php'  => $release['requires_php'],
			'last_updated'  => gmdate( 'Y-m-d H:i:s', $release['released_at'] ),
			'download_link' => $release['url'],
			'external'      => true,
			'sections'      => array(
				'description' => '<p>' . esc_html__( 'Malware scanning, changed file detection, a firewall and two-factor login for WordPress.', 'towerhound' ) . '</p>',
				'changelog'   => '<h4>' . esc_html( $release['version'] ) . '</h4><ul>' . $changes . '</ul>',
			),
		);
	}

	/**
	 * Downloads the package of an update of this plugin and hands it over only if it is the one that was signed.
	 *
	 * @param mixed  $reply    False, or what another plugin downloaded.
	 * @param string $package  Address of the package.
	 * @param mixed  $upgrader Upgrader, not used.
	 * @param array  $extra    {plugin} since WordPress 5.5.
	 * @return mixed Path of the file, an error, or $reply when it is about something else.
	 */
	public static function download( $reply, $package = '', $upgrader = null, $extra = array() ) {
		$is_update = is_array( $extra ) && isset( $extra['plugin'] ) && plugin_basename( TOWERHOUND_FILE ) === $extra['plugin'];
		if ( ! $is_update && 0 !== strpos( (string) $package, Release::FILES ) ) {
			return $reply;
		}
		$release = self::current( false );
		if ( ! $release || $package !== $release['url'] ) {
			return new \WP_Error( 'towerhound_unknown_package', __( 'TowerHound was not updated, because this package is not the current release. Look for updates again and repeat the update.', 'towerhound' ) );
		}
		if ( ! self::fits( $release ) ) {
			/* translators: 1: WordPress version, 2: PHP version. */
			return new \WP_Error( 'towerhound_requirements', sprintf( __( 'TowerHound was not updated, because the new version needs WordPress %1$s and PHP %2$s or newer.', 'towerhound' ), $release['requires'], $release['requires_php'] ) );
		}
		// Not download_url(): it stores as much as the server sends, under a name that the server can choose.
		$file     = wp_tempnam( 'towerhound' );
		$response = wp_safe_remote_get(
			$release['url'],
			array(
				'timeout'             => self::DOWNLOAD_TIMEOUT,
				'redirection'         => 0,
				'stream'              => true,
				'filename'            => $file,
				'limit_response_size' => $release['size'] + 1, // One more, so that a longer file is not cut to the right size.
				'user-agent'          => self::user_agent(),
			)
		);
		if ( 200 === (int) wp_remote_retrieve_response_code( $response ) && Release::is_package( $release, $file ) ) {
			return $file;
		}
		if ( is_file( $file ) ) {
			unlink( $file ); // phpcs:ignore WordPress.WP.AlternativeFunctions.unlink_unlink -- temporary file; wp_delete_file() lets other plugins keep it.
		}
		if ( is_wp_error( $response ) ) {
			return $response;
		}
		return new \WP_Error( 'towerhound_bad_package', __( 'TowerHound was not updated, because the downloaded package is not the one that TowerHound signed. Nothing was changed. Try again later.', 'towerhound' ) );
	}

	/**
	 * Current release.
	 *
	 * @param bool $may_ask Whether TowerHound may be asked for a newer one.
	 * @return array|null See Release::open(). Null when none is known.
	 */
	private static function current( $may_ask ) {
		$state = json_decode( Store::get( self::NAME ), true );
		$state = array_merge( self::DEFAULTS, is_array( $state ) ? array_intersect_key( $state, self::DEFAULTS ) : array() );
		$now   = time();
		if ( $may_ask && ( $state['asked_at'] > $now || $state['asked_at'] + self::WAIT <= $now ) ) { // In the future: the clock was wrong when it was stored.
			$state['asked_at'] = $now;
			$envelope          = self::ask();
			if ( Release::open( $envelope ) ) {
				$state['envelope'] = array_intersect_key( $envelope, array_flip( array( 'key_id', 'manifest', 'manifest_sig' ) ) );
			}
			Store::set( self::NAME, (string) wp_json_encode( $state ) );
		}
		return Release::open( $state['envelope'] );
	}

	/**
	 * Asks for the current release.
	 *
	 * @return mixed Decoded answer, null without one.
	 */
	private static function ask() {
		$response = wp_remote_get(
			Release::FEED,
			array(
				'timeout'             => 10,
				'redirection'         => 0,
				'limit_response_size' => Release::MAX_ANSWER,
				'user-agent'          => self::user_agent(),
			)
		);
		return 200 === (int) wp_remote_retrieve_response_code( $response ) ? json_decode( (string) wp_remote_retrieve_body( $response ), true ) : null;
	}

	/**
	 * What requests say about themselves. The default of WordPress names the site.
	 *
	 * @return string
	 */
	private static function user_agent() {
		return 'TowerHound-WP/' . TOWERHOUND_VERSION;
	}

	/**
	 * Whether a release runs on this site.
	 *
	 * @param array $release See Release::open().
	 * @return bool
	 */
	private static function fits( array $release ) {
		return self::fits_wordpress( $release ) && version_compare( PHP_VERSION, $release['requires_php'], '>=' );
	}

	/**
	 * Whether a release runs with the installed version of WordPress.
	 *
	 * @param array $release See Release::open().
	 * @return bool
	 */
	private static function fits_wordpress( array $release ) {
		return version_compare( get_bloginfo( 'version' ), $release['requires'], '>=' );
	}

	/**
	 * Whether to show a release. Since 5.2 WordPress explains by itself that an update needs a newer PHP.
	 *
	 * @param array $release See Release::open().
	 * @return bool
	 */
	private static function can_offer( array $release ) {
		return self::fits( $release ) || ( self::fits_wordpress( $release ) && function_exists( 'is_php_version_compatible' ) );
	}
}
