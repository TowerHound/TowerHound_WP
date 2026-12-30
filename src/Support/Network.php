<?php
/**
 * WordPress multisite.
 *
 * @package TowerHound
 */

namespace TowerHound\Support;

defined( 'ABSPATH' ) || exit;

/**
 * Tells where the plugin keeps its data and who may manage it.
 *
 * All sites of a network share the files, the users and the plugins, so TowerHound protects the network as a whole: there is
 * one set of tables, settings and scheduled events, and only network administrators get to see it. What belongs to a single
 * site in WordPress, such as events, belongs to the main site here. Without multisite, that is the only site.
 */
final class Network {

	/**
	 * Whether this is a network.
	 *
	 * @return bool
	 */
	public static function is_on() {
		return function_exists( 'is_multisite' ) && is_multisite();
	}

	/**
	 * ID of the main site. Not get_main_site_id(), which WordPress has since 4.9 only.
	 *
	 * @return int
	 */
	public static function main_site() {
		return self::is_on() ? (int) get_network()->blog_id : 1;
	}

	/**
	 * Whether this request is for the main site. The others are protected, but nothing can be managed or triggered there.
	 *
	 * @return bool
	 */
	public static function is_main_site() {
		return ! self::is_on() || get_current_blog_id() === self::main_site();
	}

	/**
	 * Start of the names of the tables of the main site.
	 *
	 * @return string
	 */
	public static function prefix() {
		global $wpdb;
		return self::is_on() ? $wpdb->get_blog_prefix( self::main_site() ) : $wpdb->prefix;
	}

	/**
	 * Capability that is needed to manage TowerHound, and with which nobody can be locked out. An administrator of a single site
	 * does not have it.
	 *
	 * @return string
	 */
	public static function capability() {
		return self::is_on() ? 'manage_network_options' : 'manage_options';
	}

	/**
	 * Does something as the main site.
	 *
	 * @param callable $work Work.
	 * @return mixed What it returns.
	 */
	public static function on_main_site( callable $work ) {
		if ( self::is_main_site() ) {
			return $work();
		}
		switch_to_blog( self::main_site() );
		try {
			return $work();
		} finally {
			restore_current_blog();
		}
	}

	/**
	 * Address of a file in the WordPress folder. The other sites of a network can have domains of their own.
	 *
	 * @param string $path Path below the folder.
	 * @return string
	 */
	public static function site_url( $path ) {
		return self::is_on() ? get_site_url( self::main_site(), $path ) : site_url( $path );
	}

	/**
	 * Address of an admin page that shows TowerHound or manages what the sites share.
	 *
	 * @param string $path Path below wp-admin.
	 * @return string
	 */
	public static function admin_url( $path ) {
		return self::is_on() ? network_admin_url( $path ) : admin_url( $path );
	}

	/**
	 * Address of admin-ajax.php or admin-post.php, which a network does not have for itself.
	 *
	 * @param string $path Path below wp-admin.
	 * @return string
	 */
	public static function handler_url( $path ) {
		return self::is_on() ? get_admin_url( self::main_site(), $path ) : admin_url( $path );
	}

	/**
	 * Uploads folder of the main site. Those of the other sites are below it.
	 *
	 * @return array See wp_upload_dir().
	 */
	public static function uploads() {
		return self::on_main_site(
			function () {
				return wp_upload_dir( null, false );
			}
		);
	}
}
