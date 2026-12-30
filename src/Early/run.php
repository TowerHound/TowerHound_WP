<?php
/**
 * Included by the loader in the WordPress folder, see Early\Setup::loader(), before every PHP file of the site. It gets
 * $towerhound_root, the folder of the loader, and $towerhound_data, the path of the file written by Early\Snapshot.
 *
 * WordPress is not loaded here and may never be. Whatever goes wrong, the file that was asked for has to run.
 *
 * @package TowerHound
 */

if ( ! defined( 'TOWERHOUND_EARLY' ) ) {
	defined( 'ABSPATH' ) || exit;
	return;
}

if ( 'cli' === PHP_SAPI || ! isset( $towerhound_root, $towerhound_data ) ) {
	return;
}

require_once __DIR__ . '/Guard.php';
if ( ! \TowerHound\Early\Guard::is_needed( $towerhound_root, $_SERVER ) ) { // phpcs:ignore WordPress.Security.ValidatedSanitizedInput -- only the path of the file that the server runs is read.
	return;
}

// One by one: an autoloader could get in the way of the file that runs next.
foreach ( array( 'Support/Settings', 'Support/Cloudflare', 'Support/Ip', 'Firewall/Rules', 'Firewall/Inspection', 'Firewall/Request', 'Firewall/Blocks', 'Firewall/SignedList', 'Firewall/IpList', 'Firewall/CountryList', 'Firewall/Exceptions', 'Early/Snapshot', 'Early/Spool' ) as $towerhound_class ) {
	require_once dirname( __DIR__ ) . '/' . $towerhound_class . '.php';
}
\TowerHound\Early\Guard::check( $towerhound_data );
