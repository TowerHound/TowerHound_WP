<?php
/**
 * PHPUnit bootstrap: loads the WordPress-independent classes (rules, signature engine, helpers).
 *
 * @package TowerHound
 */

define( 'ABSPATH', sys_get_temp_dir() . '/' );
require dirname( __DIR__ ) . '/src/autoload.php';
