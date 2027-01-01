<?php
/**
 * Uninstall: ends the connection, then removes tables, options and scheduled events unless the admin chose to keep the
 * data. The key pair of the site is never kept. In a network all of this exists once, for all sites.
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

// A copy of wp-config.php, if the server stopped while the security keys were renewed.
\TowerHound\Recovery\Keys::settle();

$towerhound_settings = \TowerHound\Support\Options::get( 'towerhound_settings', array() );

\TowerHound\Support\Schedule::clear( 'towerhound_daily' );
\TowerHound\Support\Schedule::clear( 'towerhound_scan_tick' );
\TowerHound\Support\Schedule::clear( 'towerhound_traffic_expire' );
\TowerHound\Support\Schedule::clear( 'towerhound_traffic_send' );
\TowerHound\Scanner\ScanRunner::unlock();
\TowerHound\Support\Options::delete( 'towerhound_live' );
\TowerHound\Support\Options::delete( 'towerhound_live_panel' );
\TowerHound\Support\Options::delete( 'towerhound_server' );
\TowerHound\Support\Cloudflare::forget();

// Locks and cached checksums.
\TowerHound\Support\Options::clean_up();

// Signatures and firewall rules can be downloaded again.
\TowerHound\Support\Options::delete( 'towerhound_firewall_rules' );
\TowerHound\Rules\RuleStore::destroy();
\TowerHound\Support\Options::delete( 'towerhound_vulnerabilities' );
\TowerHound\Vulnerabilities\KnownList::destroy();
\TowerHound\Firewall\IpList::destroy();
\TowerHound\Firewall\CountryList::destroy();

if ( is_array( $towerhound_settings ) && ! empty( $towerhound_settings['keep_data_on_uninstall'] ) ) {
	return;
}

\TowerHound\Repair\Vault::destroy();
\TowerHound\Support\Schema::drop();
\TowerHound\Login\TwoFactor::destroy();
\TowerHound\Support\Options::delete( 'towerhound_settings' );
\TowerHound\Support\Options::delete( 'towerhound_boot' );
\TowerHound\Support\Options::delete( 'towerhound_blocks' );
\TowerHound\Support\Options::delete( 'towerhound_exceptions' );
\TowerHound\Support\Options::delete( 'towerhound_vulnerabilities_ignored' );
