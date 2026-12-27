<?php
/**
 * Plugin Name:       TowerHound
 * Plugin URI:        https://github.com/TowerHound/TowerHound_WP
 * Description:       Malware scanning, changed file detection and a basic firewall for WordPress.
 * Version:           0.14.0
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

define( 'TOWERHOUND_VERSION', '0.14.0' );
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
	if ( is_multisite() ) {
		return __( 'TowerHound 0.1 does not support WordPress multisite yet.', 'towerhound' );
	}
	return '';
}

/**
 * Activation hook: refuses unsupported environments, otherwise installs tables and schedules.
 */
function towerhound_activate() {
	$error = towerhound_requirements_error();
	if ( '' !== $error ) {
		deactivate_plugins( plugin_basename( TOWERHOUND_FILE ) );
		wp_die( esc_html( $error ), esc_html__( 'Plugin could not be activated', 'towerhound' ), array( 'back_link' => true ) );
	}
	require_once TOWERHOUND_DIR . 'src/autoload.php';
	\TowerHound\Plugin::activate();
}

/**
 * Deactivation hook: removes scheduled events. Data stays until the plugin is deleted.
 */
function towerhound_deactivate() {
	if ( '' !== towerhound_requirements_error() ) {
		return;
	}
	require_once TOWERHOUND_DIR . 'src/autoload.php';
	\TowerHound\Plugin::deactivate();
}

register_activation_hook( __FILE__, 'towerhound_activate' );
register_deactivation_hook( __FILE__, 'towerhound_deactivate' );

if ( version_compare( PHP_VERSION, TOWERHOUND_MIN_PHP, '>=' )
	&& version_compare( $GLOBALS['wp_version'], TOWERHOUND_MIN_WP, '>=' )
	&& ! is_multisite() ) {
	require_once TOWERHOUND_DIR . 'src/autoload.php';
	\TowerHound\Plugin::boot();
}
