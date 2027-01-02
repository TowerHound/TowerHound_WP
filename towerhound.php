<?php
/**
 * Plugin Name:       TowerHound
 * Plugin URI:        https://github.com/TowerHound/TowerHound_WP
 * Description:       Malware scanning, changed file detection, a firewall and two-factor login for WordPress.
 * Version:           0.25.0
 * Requires at least: 4.7
 * Requires PHP:      7.3
 * Author:            TowerHound
 * Author URI:        https://towerhound.com
 * License:           GPLv2 or later
 * License URI:       https://www.gnu.org/licenses/gpl-2.0.html
 * Text Domain:       towerhound
 * Domain Path:       /languages
 * Update URI:        https://towerhound.com/wordpress-plugin
 *
 * @package TowerHound
 */

// This file must stay parseable by old PHP versions so that the version check below can show its message.

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

define( 'TOWERHOUND_VERSION', '0.25.0' );
define( 'TOWERHOUND_FILE', __FILE__ );
define( 'TOWERHOUND_DIR', plugin_dir_path( __FILE__ ) );
define( 'TOWERHOUND_MIN_PHP', '7.3' );
define( 'TOWERHOUND_MIN_WP', '4.7' );

/**
 * Returns an error message when the environment cannot run the plugin, or an empty string.
 *
 * @return string
 */
function towerhound_requirements_error() {
	global $wp_version;

	if ( version_compare( PHP_VERSION, TOWERHOUND_MIN_PHP, '<' ) ) {
		/* translators: 1: required PHP version, 2: current PHP version. */
		return sprintf( __( 'TowerHound requires PHP %1$s or newer. This site runs PHP %2$s.', 'towerhound' ), TOWERHOUND_MIN_PHP, PHP_VERSION );
	}
	if ( version_compare( $wp_version, TOWERHOUND_MIN_WP, '<' ) ) {
		/* translators: 1: required WordPress version, 2: current WordPress version. */
		return sprintf( __( 'TowerHound requires WordPress %1$s or newer. This site runs WordPress %2$s.', 'towerhound' ), TOWERHOUND_MIN_WP, $wp_version );
	}
	if ( is_multisite() && ! is_main_network() ) {
		return __( 'This WordPress installation has several networks. TowerHound can only be activated for the main network.', 'towerhound' );
	}
	return '';
}

/**
 * Whether the plugin is to run: always on a single site, in a network only when it is active for all sites. The sites share their
 * files and users, so there is no protecting only one of them.
 *
 * @return bool
 */
function towerhound_is_active_here() {
	if ( ! is_multisite() ) {
		return true;
	}
	$plugins = get_site_option( 'active_sitewide_plugins' );
	return is_main_network() && is_array( $plugins ) && isset( $plugins[ plugin_basename( TOWERHOUND_FILE ) ] );
}

/**
 * Tells network administrators that the plugin does nothing, because it is active for a single site only. That is left over when
 * a site with the plugin becomes a network.
 */
function towerhound_inactive_notice() {
	if ( current_user_can( 'manage_network_plugins' ) ) {
		echo '<div class="notice notice-error"><p>' . esc_html__( 'TowerHound does not protect this network, because it is active for a single site only. Deactivate it here. Then activate it for all sites in the network admin under Plugins.', 'towerhound' ) . '</p></div>';
	}
}

/**
 * Activation hook: refuses unsupported environments, otherwise installs tables and schedules.
 *
 * @param bool $network_wide Whether the plugin is activated for all sites of a network.
 */
function towerhound_activate( $network_wide = false ) {
	$error = towerhound_requirements_error();
	if ( '' === $error && is_multisite() && ! $network_wide ) {
		$error = __( 'TowerHound protects all sites of a network together, so it cannot be activated for a single site. A network administrator can activate it for all sites in the network admin under Plugins.', 'towerhound' );
	}
	if ( '' !== $error ) {
		// Only where it was to be activated. Without the last argument WordPress would also end an activation for the whole network.
		deactivate_plugins( plugin_basename( TOWERHOUND_FILE ), false, is_multisite() && $network_wide );
		wp_die( esc_html( $error ), esc_html__( 'Plugin could not be activated', 'towerhound' ), array( 'back_link' => true ) );
	}
	require_once TOWERHOUND_DIR . 'src/autoload.php';
	\TowerHound\Plugin::activate();
}

/**
 * Deactivation hook: removes scheduled events. Data stays until the plugin is deleted.
 *
 * @param bool $network_wide Whether the plugin is deactivated for all sites of a network.
 */
function towerhound_deactivate( $network_wide = false ) {
	if ( '' !== towerhound_requirements_error() || ( is_multisite() && ! $network_wide ) ) {
		return;
	}
	require_once TOWERHOUND_DIR . 'src/autoload.php';
	\TowerHound\Plugin::deactivate();
}

register_activation_hook( __FILE__, 'towerhound_activate' );
register_deactivation_hook( __FILE__, 'towerhound_deactivate' );

if ( version_compare( PHP_VERSION, TOWERHOUND_MIN_PHP, '>=' )
	&& version_compare( $GLOBALS['wp_version'], TOWERHOUND_MIN_WP, '>=' )
	&& towerhound_is_active_here() ) {
	require_once TOWERHOUND_DIR . 'src/autoload.php';
	\TowerHound\Plugin::boot();
} elseif ( is_multisite() ) {
	add_action( 'admin_notices', 'towerhound_inactive_notice' );
}
