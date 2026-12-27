<?php
/**
 * What is installed on the site: plugins in $GLOBALS['th_plugins'], WordPress 7.2 and no theme.
 *
 * @package TowerHound
 */

function get_plugins() {
	return $GLOBALS['th_plugins'];
}
function is_plugin_active( $file ) {
	return true;
}
function wp_get_themes() {
	return array();
}
function get_stylesheet() {
	return '';
}
function get_template() {
	return '';
}
