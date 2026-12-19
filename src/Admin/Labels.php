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
 * Maps stored identifiers (rule IDs, statuses, categories) to human readable, translatable text.
 */
final class Labels {

	/**
	 * Severity label.
	 *
	 * @param string $severity Severity.
	 * @return string
	 */
	public static function severity( $severity ) {
		$labels = array(
			'critical' => __( 'Critical', 'towerhound' ),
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
		$labels = array(
			'core.modified'           => __( 'WordPress core file was modified', 'towerhound' ),
			'core.missing'            => __( 'WordPress core file is missing', 'towerhound' ),
			'core.unverified'         => __( 'WordPress core file could not be read for verification', 'towerhound' ),
			'core.unknown_file'       => __( 'Unknown file in a WordPress core directory', 'towerhound' ),
			'core.unknown_root_php'   => __( 'Unknown PHP file in the site root', 'towerhound' ),
			'location.php_in_uploads' => __( 'PHP file in the uploads directory', 'towerhound' ),
			'location.php_in_media'   => __( 'PHP code hidden in an uploaded file', 'towerhound' ),
			'scan.too_large'          => __( 'File is larger than the scan limit and was not checked', 'towerhound' ),
		);
		if ( isset( $labels[ $rule_id ] ) ) {
			return $labels[ $rule_id ];
		}
		$sig = ScanRunner::engine()->get( $rule_id );
		return $sig ? $sig['title'] : $rule_id;
	}

	/**
	 * Finding status label.
	 *
	 * @param string $status Status.
	 * @return string
	 */
	public static function finding_status( $status ) {
		$labels = array(
			'open'     => __( 'Open', 'towerhound' ),
			'ignored'  => __( 'Ignored', 'towerhound' ),
			'resolved' => __( 'Resolved', 'towerhound' ),
		);
		return isset( $labels[ $status ] ) ? $labels[ $status ] : $status;
	}

	/**
	 * Scan status label.
	 *
	 * @param string $status Status.
	 * @return string
	 */
	public static function scan_status( $status ) {
		$labels = array(
			'running'   => __( 'Running', 'towerhound' ),
			'completed' => __( 'Completed', 'towerhound' ),
			'cancelled' => __( 'Cancelled', 'towerhound' ),
			'failed'    => __( 'Failed', 'towerhound' ),
		);
		return isset( $labels[ $status ] ) ? $labels[ $status ] : $status;
	}

	/**
	 * Scan stage label.
	 *
	 * @param string $stage Stage.
	 * @return string
	 */
	public static function scan_stage( $stage ) {
		$labels = array(
			'inventory'  => __( 'Indexing files', 'towerhound' ),
			'integrity'  => __( 'Checking core files', 'towerhound' ),
			'signatures' => __( 'Scanning file contents', 'towerhound' ),
			'done'       => __( 'Finishing', 'towerhound' ),
		);
		return isset( $labels[ $stage ] ) ? $labels[ $stage ] : $stage;
	}

	/**
	 * Scan trigger label.
	 *
	 * @param string $trigger Trigger.
	 * @return string
	 */
	public static function scan_trigger( $trigger ) {
		$labels = array(
			'manual'    => __( 'Manual', 'towerhound' ),
			'scheduled' => __( 'Scheduled', 'towerhound' ),
			'cli'       => __( 'WP-CLI', 'towerhound' ),
		);
		return isset( $labels[ $trigger ] ) ? $labels[ $trigger ] : $trigger;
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
			'lfi'     => __( 'Path traversal / file inclusion', 'towerhound' ),
			'rce'     => __( 'Code injection', 'towerhound' ),
			'scanner' => __( 'Attack tool', 'towerhound' ),
			'probe'   => __( 'Sensitive file probe', 'towerhound' ),
			'login'   => __( 'Login lockout', 'towerhound' ),
		);
		return isset( $labels[ $category ] ) ? $labels[ $category ] : $category;
	}
}
