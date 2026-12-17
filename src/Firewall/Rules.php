<?php
/**
 * Firewall request rules.
 *
 * @package TowerHound
 */

namespace TowerHound\Firewall;

defined( 'ABSPATH' ) || exit;

/**
 * Basic request rules: SQL injection, cross-site scripting, path traversal / file inclusion, code injection,
 * known attack tools and probes for sensitive files.
 *
 * The rules are intentionally conservative: they target payloads that do not occur in normal form input, so
 * ordinary page views, searches and comments pass. This class has no WordPress dependency and is unit tested.
 */
final class Rules {

	const SQLI    = 'sqli';
	const XSS     = 'xss';
	const LFI     = 'lfi';
	const RCE     = 'rce';
	const SCANNER = 'scanner';
	const PROBE   = 'probe';

	/**
	 * Rules applied to request parameters (query string, form fields, JSON body).
	 *
	 * @return array[] List of {id, category, pattern}.
	 */
	public static function parameter_rules() {
		return array(
			// SQL injection.
			array( 'sqli.union_select', self::SQLI, '/\bunion(?:\s+(?:all|distinct))?[\s(]+select\b/i' ),
			array( 'sqli.tautology', self::SQLI, '/[\'"`)]\s*(?:or|and|\|\||&&)\s*\(?\s*([\'"`]?)(\w+)\1\s*(?:=|<=>|like)\s*[\'"`]?\2\b/i' ),
			array( 'sqli.numeric_tautology', self::SQLI, '/\b(?:or|and)\s+(\d+)\s*=\s*\1\s*(?:--|#|\/\*|;|$)/i' ),
			array( 'sqli.time_based', self::SQLI, '/\b(?:sleep|pg_sleep)\s*\(\s*\d+(?:\.\d+)?\s*\)|\bbenchmark\s*\(\s*\d+\s*,|\bwaitfor\s+delay\s+[\'"]\d/i' ),
			array( 'sqli.schema_probe', self::SQLI, '/\binformation_schema\b|\bmysql\.user\b|\bsys\.(?:schema|user)_/i' ),
			array( 'sqli.file_access', self::SQLI, '/\bload_file\s*\(|\binto\s+(?:out|dump)file\s/i' ),
			array( 'sqli.error_based', self::SQLI, '/\b(?:extractvalue|updatexml)\s*\(|\bconcat(?:_ws)?\s*\(\s*0x[0-9a-f]+/i' ),
			array( 'sqli.stacked_query', self::SQLI, '/;\s*(?:drop|truncate|alter)\s+table\b|;\s*(?:insert\s+into|delete\s+from)\s+[`"]?\w+[`"]?\s*(?:\(|where\b|values\b|select\b|;|$)|;\s*update\s+[`"]?\w+[`"]?\s+set\s+[`"]?\w+[`"]?\s*=/i' ),

			// Cross-site scripting.
			array( 'xss.script_tag', self::XSS, '/<\s*script\b/i' ),
			array( 'xss.event_handler', self::XSS, '/<[a-z][^>]*[\s\/"\']on(?:error|load|mouseover|mouseenter|focus|focusin|blur|click|toggle|begin|animationstart|pointerover|pageshow)\s*=/i' ),
			array( 'xss.js_uri', self::XSS, '/\b(?:java|vb)script\s*:\s*[\w.$\[\]\'"]+\s*[(`=]/i' ),
			array( 'xss.embed_tag', self::XSS, '/<\s*(?:iframe|frame|frameset|object|embed|applet)\b/i' ),
			array( 'xss.cookie_access', self::XSS, '/\bdocument\s*\.\s*cookie\b/i' ),

			// Path traversal and file inclusion.
			array( 'lfi.traversal', self::LFI, '/(?:\.\.[\\\\\/]){2,}/' ),
			array( 'lfi.config_file', self::LFI, '/\.\.[\\\\\/].{0,200}?(?:wp-config\.php|\.htaccess|\.env\b|\.git\/)/i' ),
			array( 'lfi.system_file', self::LFI, '/(?:^|[\\\\\/])(?:etc[\\\\\/](?:passwd|shadow|group|hosts)|proc[\\\\\/]self[\\\\\/]|windows[\\\\\/]win\.ini|boot\.ini)\b/i' ),
			array( 'lfi.stream_wrapper', self::LFI, '/\b(?:php|phar|zip|glob|expect|data|file):\/\//i' ),

			// Code and command injection.
			array( 'rce.php_code', self::RCE, '/<\?(?:php|=)/i' ),
			array( 'rce.php_function', self::RCE, '/\b(?:system|passthru|shell_exec|proc_open|popen|eval|assert|base64_decode)\s*\(\s*[\'"$]/i' ),
			array( 'rce.shell_command', self::RCE, '/(?:[;|`]|\$\()\s*(?:wget|curl|bash|sh|nc|ncat|python[23]?|perl|chmod|whoami|uname|id)\b(?:\s|$|;|\)|`)/i' ),
			array( 'rce.object_injection', self::RCE, '/\b[OC]:\d+:"[a-z_\\\\][\w\\\\]*":\d+:\{/i' ),
			array( 'rce.jndi', self::RCE, '/\$\{\s*jndi\s*:/i' ),
		);
	}

	/**
	 * Rules applied to the request path.
	 *
	 * @return array[]
	 */
	public static function path_rules() {
		return array(
			array( 'probe.sensitive_file', self::PROBE, '/\/(?:\.(?:git|svn|hg)\/|(?:\.env(?:\.\w+)?|\.DS_Store|\.htpasswd|wp-config\.php[\w.~-]+|(?:backup|dump|db|database)\.(?:sql|tar|tar\.gz|zip))$)/i' ),
			array( 'lfi.traversal', self::LFI, '/(?:\.\.[\\\\\/]){2,}/' ),
			array( 'xss.script_tag', self::XSS, '/<\s*script\b/i' ),
		);
	}

	/**
	 * Rules applied to the User-Agent header.
	 *
	 * @return array[]
	 */
	public static function agent_rules() {
		return array(
			array( 'scanner.attack_tool', self::SCANNER, '/\b(?:sqlmap|nikto|nmap|masscan|acunetix|netsparker|wpscan|dirbuster|gobuster|nuclei|zgrab|havij|w3af|fimap|commix|jaeles)\b/i' ),
		);
	}

	/**
	 * Normalizes a value before matching: repeated URL decoding, null bytes and SQL comments removed.
	 *
	 * @param string $value Raw value.
	 * @return string
	 */
	public static function normalize( $value ) {
		$value = (string) $value;
		for ( $i = 0; $i < 3; $i++ ) {
			$decoded = rawurldecode( $value );
			if ( $decoded === $value ) {
				break;
			}
			$value = $decoded;
		}
		$value = str_replace( "\0", '', $value );
		// "UNION/**/SELECT" style obfuscation: inline comments become spaces.
		$value = preg_replace( '#/\*.*?\*/#s', ' ', $value );
		return (string) $value;
	}

	/**
	 * Matches a value against rules. Returns the first match or null.
	 *
	 * @param string  $value Value.
	 * @param array[] $rules Rules.
	 * @return array|null {id, category, excerpt}
	 */
	public static function match( $value, array $rules ) {
		if ( ! is_string( $value ) || '' === $value ) {
			return null;
		}
		// Fast path: plain words, numbers, slugs and e-mail addresses cannot carry any payload these rules detect.
		if ( preg_match( '/^[\w@.,+\-]*$/', $value ) ) {
			return null;
		}
		$normalized = self::normalize( strlen( $value ) > 65536 ? substr( $value, 0, 65536 ) : $value );
		foreach ( $rules as $rule ) {
			if ( preg_match( $rule[2], $normalized, $m, PREG_OFFSET_CAPTURE ) ) {
				$start = max( 0, $m[0][1] - 30 );
				return array(
					'id'       => $rule[0],
					'category' => $rule[1],
					'excerpt'  => self::excerpt( substr( $normalized, $start, 120 ) ),
				);
			}
		}
		return null;
	}

	/**
	 * Single-line, valid UTF-8 excerpt.
	 *
	 * @param string $text Text.
	 * @return string
	 */
	private static function excerpt( $text ) {
		$text = (string) preg_replace( '/[\x00-\x1F\x7F]+/', ' ', $text );
		if ( function_exists( 'mb_convert_encoding' ) ) {
			$text = mb_convert_encoding( $text, 'UTF-8', 'UTF-8' );
		}
		return $text;
	}
}
