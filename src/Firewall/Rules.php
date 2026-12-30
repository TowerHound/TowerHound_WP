<?php
/**
 * Firewall request rules.
 *
 * @package TowerHound
 */

namespace TowerHound\Firewall;

if ( ! defined( 'TOWERHOUND_EARLY' ) ) {
	defined( 'ABSPATH' ) || exit;
}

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

	/** What a rule does with a request: refuse it, or only record it. */
	const BLOCK  = 'block';
	const RECORD = 'log';

	/** Category and rule of a request that was not checked completely. */
	const LIMIT      = 'limit';
	const LIMIT_RULE = 'request.limit';

	/** What separates two parts of a path: "/", but also "//" and "/./". */
	const SLASH = '[\\\\\/]++(?:\.[\\\\\/]++)*+';

	/** Longest path that a server opens, in bytes. */
	const MAX_PATH = 4096;

	/** Start of an encoded file, in bytes, that is searched for "<?=", and how much of what follows is read as PHP. */
	const CODE_START = 8192;
	const CODE_READ  = 16384;

	/**
	 * Steps that a pattern may take for each byte of a text. The limit of PHP is the same for every text, one million by
	 * default, and a pattern that goes through a tag of 1 MB twice needs more.
	 */
	const STEPS = 8;

	/** Rule that also looks for PHP in files that are encoded in a value. */
	const CODE_RULE = 'rce.php_code';

	/**
	 * Rules that come with the plugin. They are in use until TowerHound sends others, see RuleSet, and have the same form
	 * and the same IDs as those.
	 *
	 * The time a pattern takes may only grow in step with the text: "++", "*+" and "(?>" keep it from trying again what
	 * cannot match, and (*SKIP) from starting again where it was before. FirewallRulesTest measures every pattern.
	 *
	 * @return array[] List of {id, category, action, conditions}. A rule matches when all of its conditions
	 *                 {targets, name, pattern} are met by one request. Targets are path, agent, query and body.
	 */
	public static function built_in() {
		$fields = array( 'query', 'body' );
		$all    = array( 'query', 'body', 'path' );
		return array(
			// SQL injection.
			self::rule( 'sqli.union_select', self::SQLI, $fields, '/\bunion(?:\s+(?:all|distinct))?[\s(]+select\b/i' ),
			self::rule( 'sqli.tautology', self::SQLI, $fields, '/[\'"`)]\s*+(?:or|and|\|\||&&)\s*+(?:\(\s*+)?([\'"`]?)(\w++)\1\s*+(?:=|<=>|like)\s*+[\'"`]?\2\b/i' ),
			self::rule( 'sqli.numeric_tautology', self::SQLI, $fields, '/\b(?:or|and)\s+(\d+)\s*=\s*\1\s*(?:--|#|\/\*|;|$)/i' ),
			self::rule( 'sqli.time_based', self::SQLI, $fields, '/\b(?:sleep|pg_sleep)\s*\(\s*\d+(?:\.\d+)?\s*\)|\bbenchmark\s*\(\s*\d+\s*,|\bwaitfor\s+delay\s+[\'"]\d/i' ),
			self::rule( 'sqli.schema_probe', self::SQLI, $fields, '/\binformation_schema\b|\bmysql\.user\b|\bsys\.(?:schema|user)_/i' ),
			self::rule( 'sqli.file_access', self::SQLI, $fields, '/\bload_file\s*\(|\binto\s+(?:out|dump)file\s/i' ),
			self::rule( 'sqli.error_based', self::SQLI, $fields, '/\b(?:extractvalue|updatexml)\s*\(|\bconcat(?:_ws)?\s*\(\s*0x[0-9a-f]+/i' ),
			self::rule( 'sqli.stacked_query', self::SQLI, $fields, '/;\s*(?:drop|truncate|alter)\s+table\b|;\s*(?:insert\s+into|delete\s+from)\s+[`"]?\w+[`"]?\s*(?:\(|where\b|values\b|select\b|;|$)|;\s*update\s+[`"]?\w+[`"]?\s+set\s+[`"]?\w+[`"]?\s*=/i' ),

			// Cross-site scripting.
			self::rule( 'xss.script_tag', self::XSS, $all, '/<\s*script\b/i' ),
			self::rule( 'xss.event_handler', self::XSS, $fields, '/<[a-z](?:[^>]*[\s\/"\']on(?:error|load|mouseover|mouseenter|focus|focusin|blur|click|toggle|begin|animationstart|pointerover|pageshow)\s*+=|[^>]*+(*SKIP)(*FAIL))/i' ),
			self::rule( 'xss.js_uri', self::XSS, $fields, '/\b(?:java|vb)script\s*:\s*[\w.$\[\]\'"]+\s*[(`=]/i' ),
			self::rule( 'xss.embed_tag', self::XSS, $fields, '/<\s*(?:iframe|frame|frameset|object|embed|applet)\b/i' ),
			self::rule( 'xss.cookie_access', self::XSS, $fields, '/\bdocument\s*\.\s*cookie\b/i' ),

			// Path traversal and file inclusion.
			self::rule( 'lfi.traversal', self::LFI, $all, '/(?:\.\.' . self::SLASH . '){2}/' ),
			self::rule( 'lfi.config_file', self::LFI, $fields, '/\.\.[\\\\\/](?:(?!\.\.[\\\\\/]).){0,200}?(?:wp-config\.php|\.htaccess|\.env\b|\.git\/)/i' ),
			self::rule( 'lfi.system_file', self::LFI, $fields, '/(?:^|[\\\\\/])(?:etc' . self::SLASH . '(?:passwd|shadow|group|hosts)|proc' . self::SLASH . 'self[\\\\\/]|windows' . self::SLASH . 'win\.ini|boot\.ini)\b/i' ),
			self::rule( 'lfi.stream_wrapper', self::LFI, $fields, '/\b(?:php|phar|zip|glob|expect|data|file):\/\//i' ),

			// Code and command injection.
			self::rule( self::CODE_RULE, self::RCE, $fields, '/<\?(?:php|=)/i' ),
			self::rule( 'rce.php_function', self::RCE, $fields, '/\b(?:system|passthru|shell_exec|proc_open|popen|eval|assert|base64_decode)\s*\(\s*[\'"$]/i' ),
			self::rule( 'rce.shell_command', self::RCE, $fields, self::shell_command() ),
			self::rule( 'rce.object_injection', self::RCE, $fields, '/\b[OC]:\d+:"[a-z_\\\\][\w\\\\]*":\d+:\{/i' ),
			self::rule( 'rce.jndi', self::RCE, $fields, '/\$\{\s*jndi\s*:/i' ),

			// Probes and tools.
			self::rule( 'probe.sensitive_file', self::PROBE, array( 'path' ), '/\/(?:\.(?:git|svn|hg)\/|(?:\.env(?:\.\w+)?|\.DS_Store|\.htpasswd|wp-config\.php[\w.~-]+|(?:backup|dump|db|database)\.(?:sql|tar|tar\.gz|zip))$)/i' ),
			self::rule( 'scanner.attack_tool', self::SCANNER, array( 'agent' ), '/\b(?:sqlmap|nikto|nmap|masscan|acunetix|netsparker|wpscan|dirbuster|gobuster|nuclei|zgrab|havij|w3af|fimap|commix|jaeles)\b/i' ),
		);
	}

	/**
	 * A built-in rule: it blocks, and it has one condition for every field of its targets.
	 *
	 * @param string   $id       Rule ID.
	 * @param string   $category Category.
	 * @param string[] $targets  Targets.
	 * @param string   $pattern  Pattern.
	 * @return array
	 */
	private static function rule( $id, $category, array $targets, $pattern ) {
		return array(
			'id'         => $id,
			'category'   => $category,
			'action'     => self::BLOCK,
			'conditions' => array(
				array(
					'targets' => $targets,
					'name'    => null,
					'pattern' => $pattern,
				),
			),
		);
	}

	/**
	 * System commands. Their names are ordinary words ("Skills: Java; Python; Perl"), so what follows has to belong to a
	 * command as well.
	 *
	 * @return string
	 */
	private static function shell_command() {
		$start = '[;|`]\s*+';
		$names = '(?:wget|curl|bash|sh|nc|ncat|python[23]?|perl|chmod|whoami|uname|id)';
		return '/' . implode(
			'|',
			array(
				// With an option, an address, a path, a variable or a redirection.
				$start . $names . '\b(?:\s++(?:--?[a-z]|(?:https?|ftp):\/\/|["\\\']?(?:~|\.{1,2})?\/[\w.$]|["\\\']?\$[a-z({])|\s*+\d?[<>]{1,2}\s*+(?:[&(\/.~$]|[a-z_]\w*+\.\w)|\s*+#\s*+$)',
				$start . '(?:wget|curl|nc|ncat)\s++[\w-]++(?:(?:\.[\w-]++)++(?:[\/:\s?;|&<>()`"\']|$)|:\d)',
				$start . '(?:bash|sh|python[23]?|perl)\s++[\w-]++\.(?:sh|py|pl|php|txt)\b',
				$start . 'chmod\s++(?:[0-7]{3,4}|[ugoa]*+[+-][rwxst])',
				'\$\(\s*+' . $names . '\b',
				// "curl … | sh", and "; id" at the end of a short value.
				'(?:\s-[a-z]{1,10}|:\/\/[^\s|]{1,300})\s*+\|\s*+(?:ba)?sh\b',
				'^[^\s;|`]*+\s?+' . $start . '(?:id|whoami|uname)[^\S\n]*+(?:$|\n|[;|&`]++\s*+(?:$|["\'#]|(?:ls|cat|id|whoami|uname|echo|pwd|ps|sleep|wget|curl)\b))',
			)
		) . '/i';
	}

	/**
	 * Forms of a text that patterns are compared with: without URL encoding, null bytes and comments, which attackers put between
	 * words.
	 *
	 * A text with comments has a second form in which only their marks are gone, because they mean nothing in HTML or
	 * before "<?php". MySQL runs what is in a comment that starts with "!50000", or skips it, depending on its version,
	 * so with such a comment there is a third form in which it runs.
	 *
	 * @param string $text Raw text.
	 * @return string[] One to three.
	 */
	public static function texts( $text ) {
		for ( $i = 0; $i < 3; $i++ ) {
			$decoded = rawurldecode( $text );
			if ( $decoded === $text ) {
				break;
			}
			$text = $decoded;
		}
		$text = str_replace( "\0", '', $text );
		if ( false === strpos( $text, '/*' ) ) {
			return array( $text );
		}
		$texts = array( self::without_comments( $text ), self::without_marks( '~/\*(?:M?!(?:\d{5,6})?+)?|\*/~', $text ) );
		$run   = self::without_marks( '~/\*M?!(?:\d{5,6})?+~', $text );
		if ( $run !== $text ) {
			$texts[] = self::without_comments( $run );
		}
		return $texts;
	}

	/**
	 * Replaces every comment by a space.
	 *
	 * @param string $text Text.
	 * @return string
	 */
	private static function without_comments( $text ) {
		$out = '';
		$at  = 0;
		while ( true ) {
			$open  = strpos( $text, '/*', $at );
			$close = false === $open ? false : strpos( $text, '*/', $open + 2 );
			if ( false === $close ) {
				return $out . substr( $text, $at );
			}
			$out .= substr( $text, $at, $open - $at ) . ' ';
			$at   = $close + 2;
		}
	}

	/**
	 * Replaces the marks of comments by a space.
	 *
	 * @param string $marks Pattern.
	 * @param string $text  Text.
	 * @return string
	 */
	private static function without_marks( $marks, $text ) {
		$out = preg_replace( $marks, ' ', $text );
		return null === $out ? $text : $out;
	}

	/**
	 * What the rules that look at every field have to look at. Plain words, numbers, slugs, e-mail addresses and encoded
	 * files cannot carry any payload that these rules detect.
	 *
	 * @param string $value Raw value.
	 * @return string Empty when there is nothing to look at.
	 */
	public static function reduce( $value ) {
		if ( preg_match( '/^[\w@.,+\-]*+$/D', $value ) ) {
			return '';
		}
		// A shorter text of letters and slashes can be a path. A long file contains "/etc/" by chance.
		if ( ( strlen( $value ) > self::MAX_PATH || 0 === strncasecmp( $value, 'data:', 5 ) )
			&& preg_match( '/^(?:data:\w[\w.+-]*+\/[\w.+-]++;base64,)?[a-z0-9+\/]*+={0,2}$/iD', $value )
			&& ! preg_match( '/(?:^|\/)(?:etc\/++(?:passwd|shadow|group|hosts)|proc\/++self\/)/i', $value )
		) {
			return '';
		}
		if ( strlen( $value ) < 1000 ) {
			return $value;
		}
		// Editors put pictures into their HTML.
		$text = preg_replace( '/;base64,[a-z0-9+\/]{100,}+={0,2}/i', ';base64,', $value );
		return null === $text ? $value : $text;
	}

	/**
	 * Whether a value is a file with PHP in it. include() runs it from "data:image/png;base64,…" as well as from "data://".
	 *
	 * @param string $value Raw value.
	 * @return bool
	 */
	public static function has_code( $value ) {
		$at = 0 === strncasecmp( $value, 'data:', 5 ) ? stripos( $value, ';base64,' ) : false;
		if ( false === $at ) {
			return false;
		}
		$file = (string) base64_decode( substr( $value, $at + 8 ) ); // phpcs:ignore WordPress.PHP.DiscouragedPHPFunctions.obfuscation_base64_decode -- only compared with a pattern.
		return 1 === preg_match( '/<\?php\s/i', $file ) || self::has_short_code( $file );
	}

	/**
	 * Whether a file has "<?=" near its start with something after it that PHP can read. These three bytes are in every other
	 * large picture by chance, and near the start of one in 2,000. In a picture, control characters follow. PHP takes
	 * them only inside of a string or a comment. Anywhere else the whole file is an error and nothing in it runs, so the
	 * first "<?=" decides.
	 *
	 * @param string $file File.
	 * @return bool
	 */
	private static function has_short_code( $file ) {
		$at = strpos( substr( $file, 0, self::CODE_START ), '<?=' );
		if ( false === $at ) {
			return false;
		}
		// Before 7.4, PHP skipped these characters and went on.
		if ( PHP_VERSION_ID < 70400 || ! function_exists( 'token_get_all' ) ) {
			return true;
		}
		foreach ( @token_get_all( substr( $file, $at, self::CODE_READ ) ) as $token ) { // phpcs:ignore WordPress.PHP.NoSilencedErrors -- a comment may have no end here.
			if ( T_BAD_CHARACTER === $token[0] ) { // phpcs:ignore PHPCompatibility.Constants -- not reached before 7.4.
				return false;
			}
		}
		return true;
	}

	/**
	 * Compares a text with a pattern. When PHP stops because of the length of the text, it gets another try with a limit
	 * that fits.
	 *
	 * @param string $pattern Pattern.
	 * @param string $text    Text.
	 * @return int|null|false Position of the match, null without one. False when PHP gave up or cannot read the pattern,
	 *                        which is not the same as nothing found.
	 */
	public static function find( $pattern, $text ) {
		$at = self::attempt( $pattern, $text );
		if ( false !== $at || PREG_BACKTRACK_LIMIT_ERROR !== preg_last_error() || ! function_exists( 'ini_set' ) ) {
			return $at;
		}
		$steps  = self::STEPS * strlen( $text );
		$before = $steps > (int) ini_get( 'pcre.backtrack_limit' ) ? ini_set( 'pcre.backtrack_limit', (string) $steps ) : false; // phpcs:ignore WordPress.PHP.IniSet -- set back below.
		if ( false === $before ) {
			return false;
		}
		$at = self::attempt( $pattern, $text );
		ini_set( 'pcre.backtrack_limit', $before ); // phpcs:ignore WordPress.PHP.IniSet -- the value from before.
		return $at;
	}

	/**
	 * Compares a text with a pattern once, without the compiler of PCRE if that runs out of memory.
	 *
	 * @param string $pattern Pattern.
	 * @param string $text    Text.
	 * @return int|null|false See find().
	 */
	private static function attempt( $pattern, $text ) {
		// phpcs:disable WordPress.PHP.NoSilencedErrors -- the caller handles false.
		$found = @preg_match( $pattern, $text, $m, PREG_OFFSET_CAPTURE );
		if ( false === $found && PREG_JIT_STACKLIMIT_ERROR === preg_last_error() ) {
			$found = @preg_match( $pattern[0] . '(*NO_JIT)' . substr( $pattern, 1 ), $text, $m, PREG_OFFSET_CAPTURE );
		}
		// phpcs:enable
		return $found ? $m[0][1] : ( false === $found ? false : null );
	}

	/**
	 * Whether the name of a field says that it holds a secret. Words that only contain "pass", such as "passenger", do not.
	 *
	 * @param string $name Name.
	 * @return bool
	 */
	public static function is_secret( $name ) {
		$words = (string) preg_replace( '/(?<=[a-z0-9])(?=[A-Z])/', '_', $name ); // From newPass to new_Pass.
		return 1 === preg_match( '/passw(?:or)?[dt]|passphrase|passcode|(?:^|[^a-z])(?:user|login|new|old|re)?(?:pass|pwd|secret|token)(?:$|[^a-z])|(?:csrf|xsrf|access|refresh|auth|api|client)(?:token|secret)$/i', $words );
	}

	/**
	 * Result for something that was not checked completely.
	 *
	 * @param string $reason What was left out.
	 * @return array {id, category, action, excerpt}
	 */
	public static function limit( $reason ) {
		return array(
			'id'       => self::LIMIT_RULE,
			'category' => self::LIMIT,
			'action'   => self::LIMIT,
			'excerpt'  => $reason,
		);
	}

	/**
	 * Single-line, valid UTF-8 excerpt.
	 *
	 * @param string $text Text.
	 * @param int    $at   Position that it has to show.
	 * @return string
	 */
	public static function excerpt( $text, $at = 0 ) {
		$text = substr( $text, max( 0, $at - 30 ), 120 );
		$text = (string) preg_replace( '/[\x00-\x1F\x7F]+/', ' ', $text );
		if ( function_exists( 'mb_convert_encoding' ) ) {
			$text = mb_convert_encoding( $text, 'UTF-8', 'UTF-8' );
		}
		return $text;
	}
}
