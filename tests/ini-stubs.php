<?php
/**
 * A server on which parse_ini_string() is switched off.
 *
 * @package TowerHound
 */

namespace TowerHound\Scanner;

function function_exists( $name ) {
	return 'parse_ini_string' !== $name && \function_exists( $name );
}
