<?php
/**
 * Translatable labels for stored identifiers.
 *
 * @package TowerHound
 */

namespace TowerHound\Admin;

use TowerHound\Firewall\Log;
use TowerHound\Firewall\RuleSet;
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
	 * Title of a firewall rule. Built-in rules are translated here; the titles of others come from the package.
	 *
	 * @param string $id Rule ID.
	 * @return string The ID when there is no title, as for a rule that is no longer in use.
	 */
	public static function firewall_rule( $id ) {
		$labels = array(
			'sqli.union_select'      => __( 'SQL injection: UNION SELECT', 'towerhound' ),
			'sqli.tautology'         => __( 'SQL injection: condition that is always true', 'towerhound' ),
			'sqli.numeric_tautology' => __( 'SQL injection: numeric condition that is always true', 'towerhound' ),
			'sqli.time_based'        => __( 'SQL injection: delays the answer', 'towerhound' ),
			'sqli.schema_probe'      => __( 'SQL injection: reads the structure of the database', 'towerhound' ),
			'sqli.file_access'       => __( 'SQL injection: reads or writes a file', 'towerhound' ),
			'sqli.error_based'       => __( 'SQL injection: reads data from error messages', 'towerhound' ),
			'sqli.stacked_query'     => __( 'SQL injection: second statement that changes data', 'towerhound' ),
			'xss.script_tag'         => __( 'Cross-site scripting: script tag', 'towerhound' ),
			'xss.event_handler'      => __( 'Cross-site scripting: event handler in a tag', 'towerhound' ),
			'xss.js_uri'             => __( 'Cross-site scripting: script in an address', 'towerhound' ),
			'xss.embed_tag'          => __( 'Cross-site scripting: frame or embedded object', 'towerhound' ),
			'xss.cookie_access'      => __( 'Cross-site scripting: reads cookies', 'towerhound' ),
			'lfi.traversal'          => __( 'Leaves the directory of the site', 'towerhound' ),
			'lfi.config_file'        => __( 'Reads a configuration file', 'towerhound' ),
			'lfi.system_file'        => __( 'Reads a system file', 'towerhound' ),
			'lfi.stream_wrapper'     => __( 'Opens a file through a PHP stream', 'towerhound' ),
			'rce.php_code'           => __( 'PHP code', 'towerhound' ),
			'rce.php_function'       => __( 'Call of a PHP function that runs code', 'towerhound' ),
			'rce.shell_command'      => __( 'System command', 'towerhound' ),
			'rce.object_injection'   => __( 'PHP object in serialized data', 'towerhound' ),
			'rce.jndi'               => __( 'Remote lookup of a Java logger', 'towerhound' ),
			'probe.sensitive_file'   => __( 'Asks for a backup, a key or a configuration file', 'towerhound' ),
			'scanner.attack_tool'    => __( 'Attack tool', 'towerhound' ),
		);
		$title  = isset( $labels[ $id ] ) ? $labels[ $id ] : RuleSet::title( $id );
		return '' === $title ? $id : $title;
	}

	/**
	 * A firewall rule with its ID, for example "PHP code (rce.php_code)".
	 *
	 * @param string $id Rule ID.
	 * @return string
	 */
	public static function firewall_rule_with_id( $id ) {
		$title = self::firewall_rule( $id );
		return $title === $id ? $id : $title . ' (' . $id . ')';
	}

	/**
	 * What became of a firewall rule.
	 *
	 * @param string $state See RuleSet::weakened().
	 * @return string
	 */
	public static function weakened_rule( $state ) {
		$labels = array(
			'off'      => __( 'turned off', 'towerhound' ),
			'log'      => __( 'only records, does not block', 'towerhound' ),
			'unusable' => __( 'cannot be used on this site', 'towerhound' ),
		);
		return $labels[ $state ];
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
			'exploit' => __( 'Attack on a known hole', 'towerhound' ),
			'address' => __( 'Blocked address', 'towerhound' ),
			'list'    => __( 'Known bad address', 'towerhound' ),
			'country' => __( 'Blocked country', 'towerhound' ),
			'rate'    => __( 'Too many requests', 'towerhound' ),
			'login'   => __( 'Login lockout', 'towerhound' ),
			'limit'   => __( 'Too large to check completely, let through', 'towerhound' ),
		);
		return isset( $labels[ $category ] ) ? $labels[ $category ] : $category;
	}
}
