<?php
/**
 * What the recommendations ask WordPress. The answers are in $GLOBALS['th_wp'].
 *
 * @package TowerHound
 */

define( 'YEAR_IN_SECONDS', 31536000 );
define( 'WP_CONTENT_DIR', ABSPATH . 'wp-content' );

$GLOBALS['th_wp'] = array(
	'version'  => '7.2',
	'ssl'      => true,
	'users'    => array(), // User name => stored rights.
	'disabled' => false,   // Automatic updates.
	'vcs'      => false,
	'minor'    => true,
	'files'    => true,    // Whether WordPress can write its files.
	'filter'   => null,    // What a plugin answers to auto_update_core.
);

function get_bloginfo( $what ) {
	return $GLOBALS['th_wp']['version'];
}
function is_ssl() {
	return $GLOBALS['th_wp']['ssl'];
}
function date_i18n( $format, $time ) {
	return gmdate( 'Y-m-d', $time );
}
function number_format_i18n( $number ) {
	return (string) $number;
}
function admin_url( $path ) {
	return 'https://site.test/wp-admin/' . $path;
}
function content_url( $path ) {
	return 'https://site.test/wp-content/' . $path;
}
function add_query_arg( $args, $url ) {
	return $url . '?' . http_build_query( $args );
}
function get_current_blog_id() {
	return 1;
}
function get_user_by( $field, $name ) {
	return isset( $GLOBALS['th_wp']['users'][ $name ] ) ? (object) array( 'ID' => 7, 'user_login' => $name ) : false;
}
function get_user_meta( $id, $key = '', $single = false ) {
	return reset( $GLOBALS['th_wp']['users'] );
}
function translate_user_role( $name ) {
	return $name;
}
function get_locale() {
	return 'en_US';
}
function add_filter( $hook, $callback, $priority = 10, $args = 1 ) {}
function remove_filter( $hook, $callback, $priority = 10 ) {}
function apply_filters( $hook, $value, $offer = null ) {
	if ( 'auto_update_core' !== $hook ) {
		return $value;
	}
	$GLOBALS['th_wp']['offer'] = $offer;
	return null === $GLOBALS['th_wp']['filter'] ? $value : $GLOBALS['th_wp']['filter'];
}

/** A role. */
class TowerHound_Test_Role {
	public $capabilities;
	public function __construct( array $names ) {
		$this->capabilities = array_fill_keys( $names, true );
	}
	public function has_cap( $name ) {
		return ! empty( $this->capabilities[ $name ] );
	}
}
function get_role( $name ) {
	$roles = array(
		'administrator' => array( 'manage_options', 'upload_files' ),
		'author'        => array( 'edit_posts', 'upload_files' ),
		'contributor'   => array( 'edit_posts' ),
		'subscriber'    => array( 'read' ),
		'helper'        => array( 'read', 'install_plugins' ),
		'publisher'     => array( 'read', 'publish_posts', 'unfiltered_html' ),
		'cleaner'       => array( 'read', 'list_users', 'delete_plugins', 'switch_themes' ),
	);
	return isset( $roles[ $name ] ) ? new TowerHound_Test_Role( $roles[ $name ] ) : null;
}
function wp_roles() {
	return new class() {
		public function get_names() {
			return array( 'administrator' => 'Administrator', 'author' => 'Author', 'subscriber' => 'Subscriber' );
		}
	};
}

/** Like the classes of WordPress with the same names. */
class Automatic_Upgrader_Skin {
	public static $asked = array();
	public function request_filesystem_credentials( $error = false, $context = '', $relaxed = false ) {
		self::$asked = array( $error, $context, $relaxed );
		return $GLOBALS['th_wp']['files'];
	}
}
class WP_Automatic_Updater {
	public function is_disabled() {
		return $GLOBALS['th_wp']['disabled'] || ( defined( 'AUTOMATIC_UPDATER_DISABLED' ) && AUTOMATIC_UPDATER_DISABLED ) || ( defined( 'DISALLOW_FILE_MODS' ) && DISALLOW_FILE_MODS );
	}
	public function is_vcs_checkout( $folder ) {
		return $GLOBALS['th_wp']['vcs'];
	}
}
class Core_Upgrader {
	public static $asked = '';
	public static function should_update_to_version( $version ) {
		self::$asked = $version;
		return $GLOBALS['th_wp']['minor'] && ! ( defined( 'WP_AUTO_UPDATE_CORE' ) && false === WP_AUTO_UPDATE_CORE );
	}
}
