<?php
/**
 * PHP functions as the Repair classes see them, with an OPcache that is set up by the test in $GLOBALS['th_opcache']:
 * {ini: settings, clears: result of opcache_invalidate() or null when it is disabled, slept: seconds}.
 *
 * @package TowerHound
 */

namespace TowerHound\Repair;

function ini_get( $name ) {
	return isset( $GLOBALS['th_opcache']['ini'][ $name ] ) ? $GLOBALS['th_opcache']['ini'][ $name ] : \ini_get( $name );
}
function function_exists( $name ) {
	return 'opcache_invalidate' === $name ? null !== $GLOBALS['th_opcache']['clears'] : \function_exists( $name );
}
function opcache_invalidate( $file, $force = false ) {
	return $GLOBALS['th_opcache']['clears'];
}
function sleep( $seconds ) {
	$GLOBALS['th_opcache']['slept'] += $seconds;
	return 0;
}
