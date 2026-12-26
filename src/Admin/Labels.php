<?php
/**
 * Translatable labels for stored identifiers.
 *
 * @package TowerHound
 */

namespace TowerHound\Admin;

use TowerHound\Firewall\Log;
use TowerHound\Scanner\Findings;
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
		if ( self::is_known_malware( $rule_id ) ) {
			/* translators: %s: name of a malware family. */
			return sprintf( __( 'Known malware (%s)', 'towerhound' ), substr( $rule_id, 0, -17 ) );
		}
		$sig = ScanRunner::engine()->get( $rule_id );
		return $sig ? $sig['title'] : $rule_id;
	}

	/**
	 * Whether a rule stands for a known malicious file or a piece of one. Such IDs are a name, a dot and 16 digits.
	 *
	 * @param string $rule_id Rule ID.
	 * @return bool
	 */
	public static function is_known_malware( $rule_id ) {
		return 1 === preg_match( '/.\.[0-9a-f]{16}$/D', $rule_id );
	}

	/**
	 * Rules whose title contains the given text.
	 *
	 * @param string $search Text.
	 * @return string[] Rule IDs.
	 */
	public static function findings_like( $search ) {
		$ids = array();
		foreach ( '' === $search ? array() : Findings::rule_ids() as $id ) {
			if ( false !== stripos( self::finding( $id ), $search ) ) {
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
			'scan.unreadable'         => __( 'File could not be read, so it was not checked', 'towerhound' ),
			'scan.incomplete'         => __( 'File could not be checked completely', 'towerhound' ),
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
	 * Path of a request and what chooses the code that gets it, for example "/wp-admin/admin-ajax.php (action=save)".
	 *
	 * @param string $path   Path.
	 * @param string $target Target as it is in the log.
	 * @return string
	 */
	public static function destination( $path, $target ) {
		return '' === $target ? $path : $path . ' (' . self::target( $target ) . ')';
	}

	/**
	 * What chooses the code that gets a request, for example "action=save".
	 *
	 * @param string $target Target as it is in the log.
	 * @return string
	 */
	public static function target( $target ) {
		return Log::text( preg_replace( '/(^|&)(?:query|body)\[([^\]]+)\]/', '$1$2', urldecode( $target ) ), 255 );
	}

	/**
	 * Part of a request that the firewall names, for example "body:comment".
	 *
	 * @param string $location Part as it is in the log.
	 * @return string
	 */
	public static function location( $location ) {
		if ( 'path' === $location ) {
			return __( 'Path of the request', 'towerhound' );
		}
		if ( 'header:user-agent' === $location ) {
			return __( 'Name of the browser (User-Agent)', 'towerhound' );
		}
		$parts  = explode( ':', $location, 2 );
		$labels = array(
			/* translators: %s: name of a parameter. */
			'query' => __( 'Address parameter “%s”', 'towerhound' ),
			/* translators: %s: name of a form field. */
			'body'  => __( 'Form field “%s”', 'towerhound' ),
			/* translators: %s: name of a field. */
			'json'  => __( 'JSON field “%s”', 'towerhound' ),
		);
		return isset( $parts[1], $labels[ $parts[0] ] ) ? sprintf( $labels[ $parts[0] ], $parts[1] ) : $location;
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
			'limit'   => __( 'Too large to check completely, let through', 'towerhound' ),
		);
		return isset( $labels[ $category ] ) ? $labels[ $category ] : $category;
	}
}
