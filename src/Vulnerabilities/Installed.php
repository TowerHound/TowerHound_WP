<?php
/**
 * What is installed on the site.
 *
 * @package TowerHound
 */

namespace TowerHound\Vulnerabilities;

use TowerHound\Support\Network;
use TowerHound\Support\Options;

defined( 'ABSPATH' ) || exit;

/**
 * Lists WordPress, plugins and themes with their versions. Inactive ones count as well: their files can be reached too.
 * This list never leaves the site. Only what Warnings finds in it is reported.
 */
final class Installed {

	const CORE   = 'core';
	const PLUGIN = 'plugin';
	const THEME  = 'theme';

	/** Name under which in_use() is kept for some time. */
	const IN_USE = 'towerhound_in_use';

	/**
	 * Everything that has a version.
	 *
	 * @return array[] "type, tab, slug in lower case" => {type, slug, name, version, active}.
	 */
	public static function all() {
		if ( ! function_exists( 'get_plugins' ) ) {
			require_once ABSPATH . 'wp-admin/includes/plugin.php';
		}
		$plugins = get_plugins();
		$themes  = wp_get_themes();
		$in_use  = self::in_use( array_keys( $plugins ), array_map( 'strval', array_keys( $themes ) ) );
		$items   = array();
		self::add( $items, self::CORE, 'WordPress', 'WordPress', get_bloginfo( 'version' ), true );
		foreach ( $plugins as $file => $plugin ) {
			self::add( $items, self::PLUGIN, self::plugin_slug( $file ), $plugin['Name'], $plugin['Version'], in_array( $file, $in_use['plugins'], true ) );
		}
		foreach ( $themes as $slug => $theme ) {
			self::add( $items, self::THEME, (string) $slug, $theme->get( 'Name' ), $theme->get( 'Version' ), in_array( (string) $slug, $in_use['themes'], true ) );
		}
		return $items;
	}

	/**
	 * What is active. In a network one site is enough, and asking all of them takes a query for each, so the answer is kept for
	 * an hour. Warnings::expire() notices most changes before that.
	 *
	 * @param string[] $plugins Files of the installed plugins.
	 * @param string[] $themes  Slugs of the installed themes.
	 * @return array {plugins: files, themes: slugs}
	 */
	private static function in_use( array $plugins, array $themes ) {
		$in_use = array(
			'plugins' => array_values( array_filter( $plugins, 'is_plugin_active' ) ),
			'themes'  => array( get_stylesheet(), get_template() ),
		);
		if ( ! Network::is_on() ) {
			return $in_use;
		}
		$elsewhere = Options::get_cached( self::IN_USE );
		if ( ! is_array( $elsewhere ) ) {
			$elsewhere = self::in_use_on_all_sites( $plugins, $themes );
			Options::set_cached( self::IN_USE, $elsewhere, HOUR_IN_SECONDS );
		}
		return array_merge_recursive( $in_use, $elsewhere );
	}

	/**
	 * Asks all sites of the network.
	 *
	 * @param string[] $plugins See in_use().
	 * @param string[] $themes  See in_use().
	 * @return array See in_use().
	 */
	private static function in_use_on_all_sites( array $plugins, array $themes ) {
		global $wpdb;
		$found = array(
			'plugins' => array(),
			'themes'  => array(),
		);
		$sites = get_sites(
			array(
				'fields'     => 'ids',
				'number'     => 0,
				'network_id' => get_current_network_id(),
			)
		);
		foreach ( $sites as $site ) {
			// Not get_blog_option(), which would load all autoloaded options of every site.
			$table  = esc_sql( $wpdb->get_blog_prefix( $site ) . 'options' );
			$values = $wpdb->get_results( "SELECT option_name, option_value FROM {$table} WHERE option_name IN ('active_plugins', 'stylesheet', 'template')", OBJECT_K ); // phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared,WordPress.DB.DirectDatabaseQuery,PluginCheck.Security.DirectDB.UnescapedDBParameter -- name of a WordPress table.
			foreach ( $values ? $plugins : array() as $file ) {
				// The list is serialized, which puts every name in quotes. There is no need to unpack it.
				if ( isset( $values['active_plugins'] ) && false !== strpos( $values['active_plugins']->option_value, '"' . $file . '"' ) ) {
					$found['plugins'][ $file ] = $file;
				}
			}
			foreach ( array( 'stylesheet', 'template' ) as $name ) {
				if ( isset( $values[ $name ] ) && in_array( $values[ $name ]->option_value, $themes, true ) ) {
					$found['themes'][ $values[ $name ]->option_value ] = $values[ $name ]->option_value;
				}
			}
		}
		return array_map( 'array_values', $found );
	}

	/**
	 * Name under which a plugin is known: its directory, or its file when it has none.
	 *
	 * @param string $file Path below the plugin directory.
	 * @return string
	 */
	public static function plugin_slug( $file ) {
		$parts = explode( '/', $file );
		return count( $parts ) > 1 ? $parts[0] : basename( $file, '.php' );
	}

	/**
	 * Adds one. A directory can hold several plugins; the active one, or else the first, counts.
	 *
	 * @param array[] $items   List.
	 * @param string  $type    CORE, PLUGIN or THEME.
	 * @param string  $slug    Slug.
	 * @param mixed   $name    Name from the header.
	 * @param mixed   $version Version from the header.
	 * @param bool    $active  Whether it is in use.
	 */
	private static function add( array &$items, $type, $slug, $name, $version, $active ) {
		$key     = $type . "\t" . strtolower( $slug );
		$version = is_string( $version ) ? trim( $version ) : '';
		if ( '' === $version || ( isset( $items[ $key ] ) && ( $items[ $key ]['active'] || ! $active ) ) ) {
			return; // Without a version there is nothing to compare.
		}
		$items[ $key ] = array(
			'type'    => $type,
			'slug'    => $slug,
			'name'    => is_string( $name ) && '' !== $name ? $name : $slug,
			'version' => $version,
			'active'  => $active,
		);
	}
}
