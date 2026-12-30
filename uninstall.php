<?php
/**
 * Uninstall: ends the connection, then removes tables, options and scheduled events unless the admin chose to keep the
 * data. The key pair of the site is never kept.
 *
 * @package TowerHound
 */

if ( ! defined( 'WP_UNINSTALL_PLUGIN' ) ) {
	exit;
}

require_once __DIR__ . '/src/autoload.php';

// The site tells TowerHound that it is gone. When it cannot be reached, the plugin is deleted all the same.
\TowerHound\Connect\Registration::disconnect( 'uninstall', 5 );

// The web server must not run anything of this plugin any more.
\TowerHound\Early\Setup::uninstall();

// The rules for the uploads folder go as well. The other security tweaks changed nothing that stays.
\TowerHound\Tweaks\Uploads::remove();

$towerhound_settings = get_option( 'towerhound_settings', array() );

wp_clear_scheduled_hook( 'towerhound_daily' );
wp_clear_scheduled_hook( 'towerhound_scan_tick' );
wp_clear_scheduled_hook( 'towerhound_traffic_expire' );
wp_clear_scheduled_hook( 'towerhound_traffic_send' );
delete_option( 'towerhound_scan_lock' );
delete_option( 'towerhound_live' );
delete_option( 'towerhound_live_panel' );
delete_option( 'towerhound_server' );
delete_option( 'towerhound_cloudflare' );

global $wpdb;
$wpdb->query( $wpdb->prepare( "DELETE FROM {$wpdb->options} WHERE option_name LIKE %s", $wpdb->esc_like( 'towerhound_lock_' ) . '%' ) ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery

// Signatures and firewall rules can be downloaded again.
delete_option( 'towerhound_firewall_rules' );
\TowerHound\Rules\RuleStore::destroy();
delete_option( 'towerhound_vulnerabilities' );
\TowerHound\Vulnerabilities\KnownList::destroy();
\TowerHound\Firewall\IpList::destroy();
\TowerHound\Firewall\CountryList::destroy();

if ( is_array( $towerhound_settings ) && ! empty( $towerhound_settings['keep_data_on_uninstall'] ) ) {
	return;
}

\TowerHound\Repair\Vault::destroy();
\TowerHound\Support\Schema::drop();
delete_option( 'towerhound_settings' );
delete_option( 'towerhound_boot' );
delete_option( 'towerhound_blocks' );
delete_option( 'towerhound_exceptions' );
delete_option( 'towerhound_vulnerabilities_ignored' );

// Cached checksums (transients named towerhound_*).
$wpdb->query( $wpdb->prepare( "DELETE FROM {$wpdb->options} WHERE option_name LIKE %s OR option_name LIKE %s", $wpdb->esc_like( '_transient_towerhound_' ) . '%', $wpdb->esc_like( '_transient_timeout_towerhound_' ) . '%' ) ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery
