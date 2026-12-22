<?php
/**
 * Guesses which plugin or theme a file belongs to.
 *
 * @package TowerHound
 */

namespace TowerHound\Scanner;

defined( 'ABSPATH' ) || exit;

/**
 * Matches folder names with installed and well-known plugins.
 *
 * A folder name is a hint, not proof: anyone who can write files can create a folder with that name. The admin
 * screen words it accordingly.
 */
final class Origin {

	/**
	 * Folders that plugins create outside their own plugin directory. Folder name => plugin name.
	 */
	const DATA_FOLDERS = array(
		'wp-staging'          => 'WP Staging',
		'updraft'             => 'UpdraftPlus',
		'ai1wm-backups'       => 'All-in-One WP Migration',
		'ai1wm-storage'       => 'All-in-One WP Migration',
		'backwpup'            => 'BackWPup',
		'backwpup-restore'    => 'BackWPup',
		'backups-dup-lite'    => 'Duplicator',
		'backups-dup-pro'     => 'Duplicator Pro',
		'wp-snapshots'        => 'Duplicator',
		'wpvividbackups'      => 'WPvivid Backup',
		'backuply'            => 'Backuply',
		'wp-clone'            => 'WP Clone',
		'wflogs'              => 'Wordfence',
		'sucuri'              => 'Sucuri Security',
		'aios'                => 'All-In-One Security',
		'ithemes-security'    => 'Solid Security',
		'elementor'           => 'Elementor',
		'bb-plugin'           => 'Beaver Builder',
		'et-cache'            => 'Divi',
		'fusion-styles'       => 'Avada',
		'fusion-scripts'      => 'Avada',
		'oxygen'              => 'Oxygen',
		'bricks'              => 'Bricks',
		'js_composer'         => 'WPBakery Page Builder',
		'revslider'           => 'Slider Revolution',
		'layerslider'         => 'LayerSlider',
		'redux'               => 'Redux Framework',
		'woocommerce_uploads' => 'WooCommerce',
		'wc-logs'             => 'WooCommerce',
		'edd'                 => 'Easy Digital Downloads',
		'wpcf7_uploads'       => 'Contact Form 7',
		'wpcf7_captcha'       => 'Really Simple CAPTCHA',
		'gravity_forms'       => 'Gravity Forms',
		'wpforms'             => 'WPForms',
		'ninja-forms'         => 'Ninja Forms',
		'formidable'          => 'Formidable Forms',
		'fluentform'          => 'Fluent Forms',
		'wpallimport'         => 'WP All Import',
		'wpallexport'         => 'WP All Export',
		'wpml'                => 'WPML',
		'loco'                => 'Loco Translate',
		'mailpoet'            => 'MailPoet',
		'smush'               => 'Smush',
		'shortpixelbackups'   => 'ShortPixel',
		'ewww'                => 'EWWW Image Optimizer',
		'litespeed'           => 'LiteSpeed Cache',
		'w3tc-config'         => 'W3 Total Cache',
		'wp-rocket-config'    => 'WP Rocket',
		'wpo-cache'           => 'WP-Optimize',
		'autoptimize'         => 'Autoptimize',
		'wphb-cache'          => 'Hummingbird',
		'wphb-logs'           => 'Hummingbird',
		'buddypress'          => 'BuddyPress',
		'ultimatemember'      => 'Ultimate Member',
		'learndash'           => 'LearnDash',
		'tribe'               => 'The Events Calendar',
		'wpo_wcpdf'           => 'PDF Invoices & Packing Slips for WooCommerce',
		'jetpack-waf'         => 'Jetpack',
		'wp-file-manager-pro' => 'File Manager',
		'complianz'           => 'Complianz',
		'civicrm'             => 'CiviCRM',
		'nextgen'             => 'NextGEN Gallery',
		'code-snippets'       => 'Code Snippets',
		'wp-migrate-db'       => 'WP Migrate',
		'mainwp'              => 'MainWP',
	);

	/**
	 * Finds the likely owner of a stored path.
	 *
	 * @param string   $path    Stored path.
	 * @param string[] $plugins Installed plugins: directory name => plugin name.
	 * @param string[] $themes  Installed themes: directory name => theme name.
	 * @return array|null {type: plugin|theme|data, name}. "data" means a folder that the plugin uses for its files.
	 */
	public static function guess( $path, array $plugins = array(), array $themes = array() ) {
		$parts = explode( '/', $path );
		array_pop( $parts ); // Only folders count.
		$count = count( $parts );

		for ( $i = 0; $i < $count - 1; $i++ ) {
			$slug = $parts[ $i + 1 ];
			if ( 'plugins' === $parts[ $i ] && isset( $plugins[ $slug ] ) ) {
				return array(
					'type' => 'plugin',
					'name' => $plugins[ $slug ],
				);
			}
			if ( 'themes' === $parts[ $i ] && isset( $themes[ $slug ] ) ) {
				return array(
					'type' => 'theme',
					'name' => $themes[ $slug ],
				);
			}
		}

		if ( ! in_array( 'wp-content', $parts, true ) || array_intersect( array( 'plugins', 'themes' ), $parts ) ) {
			return null;
		}
		foreach ( $parts as $part ) {
			$key = strtolower( $part );
			if ( isset( self::DATA_FOLDERS[ $key ] ) ) {
				return array(
					'type' => 'data',
					'name' => self::DATA_FOLDERS[ $key ],
				);
			}
		}
		return null;
	}
}
