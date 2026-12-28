<?php
/**
 * What is installed on the site.
 *
 * @package TowerHound
 */

namespace TowerHound\Vulnerabilities;

defined( 'ABSPATH' ) || exit;

/**
 * Lists WordPress, plugins and themes with their versions. Inactive ones count as well: their files can be reached too.
 * This list never leaves the site. Only what Warnings finds in it is reported.
 */
final class Installed {

	const CORE   = 'core';
	const PLUGIN = 'plugin';
	const THEME  = 'theme';

	/**
	 * Everything that has a version.
	 *
	 * @return array[] "type, tab, slug in lower case" => {type, slug, name, version, active}.
	 */
	public static function all() {
		if ( ! function_exists( 'get_plugins' ) ) {
			require_once ABSPATH . 'wp-admin/includes/plugin.php';
		}
		$items = array();
		self::add( $items, self::CORE, 'WordPress', 'WordPress', get_bloginfo( 'version' ), true );
		foreach ( get_plugins() as $file => $plugin ) {
			self::add( $items, self::PLUGIN, self::plugin_slug( $file ), $plugin['Name'], $plugin['Version'], is_plugin_active( $file ) );
		}
		$active = array( get_stylesheet(), get_template() );
		foreach ( wp_get_themes() as $slug => $theme ) {
			self::add( $items, self::THEME, (string) $slug, $theme->get( 'Name' ), $theme->get( 'Version' ), in_array( (string) $slug, $active, true ) );
		}
		return $items;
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
