<?php
/**
 * Translatable labels for stored identifiers.
 *
 * @package TowerHound
 */

namespace TowerHound\Admin;

use TowerHound\Scanner\ScanRunner;

defined( 'ABSPATH' ) || exit;

/**
 * Maps stored identifiers (rule IDs, severities, categories) to human readable, translatable text.
 */
final class Labels {

	/**
	 * Severity label. The most severe findings ("critical" in the signature set) are shown as High: both need the
	 * same reaction, and critical ones are listed first.
	 *
	 * @param string $severity Severity.
	 * @return string
	 */
	public static function severity( $severity ) {
		$labels = array(
			'critical' => __( 'High', 'towerhound' ),
			'high'     => __( 'High', 'towerhound' ),
			'medium'   => __( 'Medium', 'towerhound' ),
			'low'      => __( 'Low', 'towerhound' ),
			'info'     => __( 'Info', 'towerhound' ),
		);
		return isset( $labels[ $severity ] ) ? $labels[ $severity ] : $severity;
	}

	/**
	 * Title of a finding rule.
	 *
	 * Built-in rules are translated here; signature titles come from the signature data.
	 *
	 * @param string $rule_id Rule ID.
	 * @return string
	 */
	public static function finding( $rule_id ) {
		$labels = self::built_in_findings();
		if ( isset( $labels[ $rule_id ] ) ) {
			return $labels[ $rule_id ];
		}
		$sig = ScanRunner::engine()->get( $rule_id );
		return $sig ? $sig['title'] : $rule_id;
	}

	/**
	 * Rules whose title contains the given text.
	 *
	 * @param string $search Text.
	 * @return string[] Rule IDs.
	 */
	public static function findings_like( $search ) {
		$titles = self::built_in_findings();
		foreach ( ScanRunner::engine()->titles() as $id => $title ) {
			$titles[ $id ] = $title;
		}
		$ids = array();
		foreach ( $titles as $id => $title ) {
			if ( '' !== $search && false !== stripos( $title, $search ) ) {
				$ids[] = $id;
			}
		}
		return $ids;
	}

	/**
	 * Titles of the rules that are not signatures.
	 *
	 * @return string[]
	 */
	private static function built_in_findings() {
		return array(
			'core.modified'           => __( 'WordPress core file was modified', 'towerhound' ),
			'core.missing'            => __( 'WordPress core file is missing', 'towerhound' ),
			'core.unverified'         => __( 'WordPress core file could not be read for verification', 'towerhound' ),
			'core.unknown_file'       => __( 'Unknown file in a WordPress core directory', 'towerhound' ),
			'core.unknown_root_php'   => __( 'Unknown PHP file in the site root', 'towerhound' ),
			'location.php_in_uploads' => __( 'PHP file in the uploads directory', 'towerhound' ),
			'location.php_in_media'   => __( 'PHP code hidden in an uploaded file', 'towerhound' ),
			'scan.too_large'          => __( 'File is larger than the scan limit and was not checked', 'towerhound' ),
		);
	}

	/**
	 * File change type label.
	 *
	 * @param string $type Change type.
	 * @return string
	 */
	public static function change( $type ) {
		$labels = array(
			'added'    => __( 'Added', 'towerhound' ),
			'modified' => __( 'Modified', 'towerhound' ),
			'deleted'  => __( 'Deleted', 'towerhound' ),
		);
		return isset( $labels[ $type ] ) ? $labels[ $type ] : $type;
	}

	/**
	 * Firewall category label.
	 *
	 * @param string $category Category.
	 * @return string
	 */
	public static function firewall_category( $category ) {
		$labels = array(
			'sqli'    => __( 'SQL injection', 'towerhound' ),
			'xss'     => __( 'Cross-site scripting', 'towerhound' ),
			'lfi'     => __( 'Path traversal', 'towerhound' ),
			'rce'     => __( 'Code injection', 'towerhound' ),
			'scanner' => __( 'Attack tool', 'towerhound' ),
			'probe'   => __( 'Sensitive file probe', 'towerhound' ),
			'address' => __( 'Blocked address', 'towerhound' ),
			'login'   => __( 'Login lockout', 'towerhound' ),
		);
		return isset( $labels[ $category ] ) ? $labels[ $category ] : $category;
	}
}
