<?php
/**
 * DNS records for the tests. A function in the namespace of the caller goes before the one of PHP.
 *
 * @package TowerHound
 */

namespace TowerHound\Support;

/**
 * Notes the question and gives the answer that the test has set.
 *
 * @param string $host Host.
 * @return array|false
 */
function dns_get_record( $host ) {
	$GLOBALS['th_dns']['asked'][] = $host;
	$answer                       = $GLOBALS['th_dns']['answer'];
	return false === $answer ? false : array_map(
		function ( $ip ) {
			return array( 'ip' => $ip );
		},
		$answer
	);
}
