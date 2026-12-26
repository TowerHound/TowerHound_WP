<?php
/**
 * Signature matching.
 *
 * @package TowerHound
 */

namespace TowerHound\Scanner;

use TowerHound\Rules\Package;

defined( 'ABSPATH' ) || exit;

/**
 * Matches files against signature rules: checksums of known files, byte strings and patterns.
 *
 * Signatures are data, never code. Each pattern has literal anchors that are checked with stripos() first; the
 * (more expensive) regular expression only runs when an anchor is present. A broken pattern disables its own
 * signature instead of stopping the scan.
 *
 * A signature with the "code" scope describes a function call, so it is matched against the PHP code view of
 * the file: comments, docblocks and the text of string literals are blanked out, which keeps documentation and
 * the rule descriptions of other security tools from being reported as live code. Signatures without a scope
 * ("raw") look at the bytes as they are, because what they look for usually sits inside strings.
 */
final class SignatureEngine {

	const SEVERITIES = array( 'critical', 'high', 'medium', 'low', 'info' );

	const SCOPE_RAW  = 'raw';
	const SCOPE_CODE = 'code';

	/** Goes up when the way files are matched changes, so that they are matched again. */
	const REVISION = 2;

	/** Rule of a file on which a signature gave up. "Not checked" must not look like "nothing found". */
	const INCOMPLETE = 'scan.incomplete';

	/**
	 * Files up to this size are always tokenized. Larger files are tokenized only when the memory limit leaves
	 * room for the token list (measured at 26 to 36 times the file size).
	 */
	const CODE_VIEW_MAX_BYTES = 524288;

	/**
	 * Memory reserved per byte of source when a large file is tokenized.
	 */
	const TOKEN_MEMORY_FACTOR = 48;

	/**
	 * Functions whose arguments are executed as PHP code. String literals passed to them stay in the code view.
	 */
	const CODE_RUNNERS = array( 'assert', 'create_function' );

	/**
	 * Valid patterns.
	 *
	 * @var array[]
	 */
	private $signatures = array();

	/**
	 * Byte strings: rule ID => bytes.
	 *
	 * @var string[]
	 */
	private $bytes = array();

	/**
	 * First 8 bytes of the checksums of known files, one after the other: family => bytes.
	 *
	 * @var string[]
	 */
	private $hashes = array();

	/**
	 * The same by checksum: 8 bytes => family. Made when it is needed first.
	 *
	 * @var string[]|null
	 */
	private $known = null;

	/**
	 * Version of the signature set.
	 *
	 * @var string
	 */
	private $version;

	/**
	 * IDs of signatures that were dropped because they are invalid.
	 *
	 * @var string[]
	 */
	private $invalid = array();

	/**
	 * Loads the bundled signature file.
	 *
	 * @param string $file JSON file.
	 * @return self
	 */
	public static function from_file( $file ) {
		$data = is_readable( $file ) ? json_decode( (string) file_get_contents( $file ), true ) : null; // phpcs:ignore WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents -- local bundled file.
		if ( ! is_array( $data ) ) {
			$data = array();
		}
		return new self( Package::rules( $data ) );
	}

	/**
	 * Constructor.
	 *
	 * @param array $data Signature set: {version, signatures: [{id, title, severity, targets, anchors, pattern, scope}],
	 *                    bytes: rule ID => bytes, hashes: family => first 8 bytes of each checksum}. See Package::rules().
	 */
	public function __construct( array $data ) {
		$this->version = isset( $data['version'] ) ? (string) $data['version'] : '0';
		$this->bytes   = isset( $data['bytes'] ) ? $data['bytes'] : array();
		$this->hashes  = isset( $data['hashes'] ) ? $data['hashes'] : array();
		$list          = isset( $data['signatures'] ) && is_array( $data['signatures'] ) ? $data['signatures'] : array();

		foreach ( $list as $sig ) {
			if ( ! is_array( $sig ) || empty( $sig['id'] ) || empty( $sig['pattern'] ) || empty( $sig['anchors'] ) || empty( $sig['targets'] ) ) {
				continue;
			}
			// preg_match returns false for an invalid pattern; such a signature is skipped.
			if ( false === @preg_match( $sig['pattern'], '' ) ) { // phpcs:ignore WordPress.PHP.NoSilencedErrors -- validating untrusted pattern data.
				$this->invalid[] = (string) $sig['id'];
				continue;
			}
			$this->signatures[] = array(
				'id'       => (string) $sig['id'],
				'title'    => isset( $sig['title'] ) ? (string) $sig['title'] : (string) $sig['id'],
				'severity' => in_array( isset( $sig['severity'] ) ? $sig['severity'] : '', self::SEVERITIES, true ) ? $sig['severity'] : 'medium',
				'targets'  => array_map( 'strval', (array) $sig['targets'] ),
				'anchors'  => array_map( 'strval', (array) $sig['anchors'] ),
				'pattern'  => (string) $sig['pattern'],
				'scope'    => isset( $sig['scope'] ) && self::SCOPE_CODE === $sig['scope'] ? self::SCOPE_CODE : self::SCOPE_RAW,
			);
		}
	}

	/**
	 * Version of the signature set.
	 *
	 * @return string
	 */
	public function version() {
		return $this->version;
	}

	/**
	 * Names the signatures that look into files. It changes only when files have to be read again; new checksums are
	 * compared with the file index.
	 *
	 * @return string 32 characters.
	 */
	public function code_version() {
		return md5( self::REVISION . serialize( array( $this->signatures, array_keys( $this->bytes ) ) ) ); // phpcs:ignore WordPress.PHP.DiscouragedPHPFunctions.serialize_serialize -- never read back.
	}

	/**
	 * Number of usable signatures.
	 *
	 * @return int
	 */
	public function count() {
		return $this->count_code() + $this->count_files();
	}

	/**
	 * Number of signatures that look into files.
	 *
	 * @return int
	 */
	public function count_code() {
		return count( $this->signatures ) + count( $this->bytes );
	}

	/**
	 * Number of known files.
	 *
	 * @return int
	 */
	public function count_files() {
		return (int) ( array_sum( array_map( 'strlen', $this->hashes ) ) / Package::PREFIX_BYTES );
	}

	/**
	 * Looks a file up by its checksum.
	 *
	 * @param string $sha256 Checksum in hexadecimal digits, may be empty.
	 * @return string Rule ID, empty when the file is not a known one.
	 */
	public function known_file( $sha256 ) {
		if ( null === $this->known ) {
			$this->known = array();
			foreach ( $this->hashes as $family => $packed ) {
				$this->known += array_fill_keys( str_split( $packed, Package::PREFIX_BYTES ), $family );
			}
		}
		$start  = substr( $sha256, 0, 2 * Package::PREFIX_BYTES );
		$prefix = 64 === strlen( $sha256 ) ? hex2bin( $start ) : false;
		return false !== $prefix && isset( $this->known[ $prefix ] ) ? $this->known[ $prefix ] . '.' . $start : '';
	}

	/**
	 * IDs of invalid signatures.
	 *
	 * @return string[]
	 */
	public function invalid() {
		return $this->invalid;
	}

	/**
	 * Returns the signature with the given ID, or null.
	 *
	 * @param string $id Signature ID.
	 * @return array|null
	 */
	public function get( $id ) {
		foreach ( $this->signatures as $sig ) {
			if ( $sig['id'] === $id ) {
				return $sig;
			}
		}
		return null;
	}

	/**
	 * Tells what a rule finds, wherever its ID comes from: a pattern, a byte string or the checksum of a file. A pattern can
	 * change and keep its ID.
	 *
	 * @param string $id Rule ID.
	 * @return string 32 characters, empty when the set does not have the rule.
	 */
	public function fingerprint( $id ) {
		$sig = $this->get( $id );
		if ( $sig ) {
			return md5( serialize( array( $sig['targets'], $sig['anchors'], $sig['pattern'], $sig['scope'] ) ) ); // phpcs:ignore WordPress.PHP.DiscouragedPHPFunctions.serialize_serialize -- never read back.
		}
		$is_known = isset( $this->bytes[ $id ] )
			|| ( preg_match( '/\.[0-9a-f]{16}$/D', $id ) && $this->known_file( str_pad( substr( $id, -16 ), 64, '0' ) ) === $id );
		return $is_known ? md5( $id ) : '';
	}

	/**
	 * Scans content and returns one match per matching signature, and INCOMPLETE when one of them gave up.
	 *
	 * @param string $content File content.
	 * @param string $target  File target (FileTypes constant).
	 * @param string $path    Stored path of the file.
	 * @return array[] List of {id, severity, line, excerpt}. INCOMPLETE also has the IDs of the "rules" that gave up.
	 */
	public function scan( $content, $target, $path = '' ) {
		$matches = array();
		if ( '' === $content ) {
			return $matches;
		}

		$is_php  = FileTypes::PHP === $target || FileTypes::UPLOADED === $target;
		$code    = false; // Not built yet; null when the file cannot be tokenized.
		$gave_up = array();

		foreach ( $this->signatures as $sig ) {
			if ( ! in_array( $target, $sig['targets'], true ) && ! in_array( 'any', $sig['targets'], true ) ) {
				continue;
			}
			if ( ! $this->has_anchor( $content, $sig['anchors'] ) ) {
				continue;
			}
			$subject  = $content;
			$fallback = false;
			if ( $is_php && self::SCOPE_CODE === $sig['scope'] ) {
				if ( false === $code ) {
					$code = self::code_view( $content );
				}
				if ( null === $code ) {
					$fallback = true;
				} else {
					$subject = $code;
				}
			}
			$m = self::first_match( $sig['pattern'], $subject, $fallback );
			if ( IniFile::RULE === $sig['id'] && ! $m && IniFile::is_ini( $path ) ) {
				$parsed = IniFile::find( $content, $path );
				$m      = null === $parsed ? $m : $parsed;
			}
			if ( false === $m ) {
				$gave_up[] = $sig['id'];
			} elseif ( null !== $m ) {
				// The code view has the same length and line breaks as the file, so the excerpt comes from the file.
				$matches[] = self::found( $sig['id'], $sig['severity'], $content, $m[1], strlen( $m[0] ) );
			}
		}
		foreach ( $this->bytes as $id => $bytes ) {
			$offset = strpos( $content, $bytes );
			if ( false !== $offset ) {
				$matches[] = self::found( $id, 'high', $content, $offset, strlen( $bytes ) );
			}
		}
		if ( $gave_up ) {
			$matches[] = array(
				'id'       => self::INCOMPLETE,
				'severity' => 'medium',
				'line'     => 0,
				'excerpt'  => '',
				'rules'    => $gave_up,
			);
		}
		return $matches;
	}

	/**
	 * Describes a match.
	 *
	 * @param string $id       Rule ID.
	 * @param string $severity Severity.
	 * @param string $content  File content.
	 * @param int    $offset   Where the match starts.
	 * @param int    $length   Bytes of the match.
	 * @return array See scan().
	 */
	private static function found( $id, $severity, $content, $offset, $length ) {
		return array(
			'id'       => $id,
			'severity' => $severity,
			'line'     => substr_count( $content, "\n", 0, $offset ) + 1,
			'excerpt'  => self::excerpt( (string) substr( $content, $offset, $length ) ),
		);
	}

	/**
	 * First match of a pattern as [text, offset], null without one, or false when the pattern gave up on the file.
	 *
	 * Compiled patterns have a small stack of their own. A few kilobytes of nested calls fill it, so such a file is matched
	 * again without compiling: that is slower, but only pcre.backtrack_limit ends it.
	 *
	 * In fallback mode (a PHP file that could not be tokenized) matches on comment lines, which start with
	 * "//", "#", "*" or a comment opener, are skipped.
	 *
	 * @param string $pattern       Pattern.
	 * @param string $subject       Subject.
	 * @param bool   $skip_comments Skip matches on comment lines.
	 * @return array|null|false
	 */
	private static function first_match( $pattern, $subject, $skip_comments ) {
		$match = self::try_match( $pattern, $subject, $skip_comments );
		if ( false === $match && PREG_JIT_STACKLIMIT_ERROR === preg_last_error() ) {
			$match = self::try_match( $pattern[0] . '(*NO_JIT)' . substr( $pattern, 1 ), $subject, $skip_comments );
		}
		return $match;
	}

	/**
	 * One attempt of first_match().
	 *
	 * @param string $pattern       Pattern.
	 * @param string $subject       Subject.
	 * @param bool   $skip_comments Skip matches on comment lines.
	 * @return array|null|false
	 */
	private static function try_match( $pattern, $subject, $skip_comments ) {
		if ( ! $skip_comments ) {
			$found = @preg_match( $pattern, $subject, $m, PREG_OFFSET_CAPTURE ); // phpcs:ignore WordPress.PHP.NoSilencedErrors -- an error is reported by scan().
			return false === $found ? false : ( $found ? $m[0] : null );
		}
		$found = @preg_match_all( $pattern, $subject, $all, PREG_OFFSET_CAPTURE ); // phpcs:ignore WordPress.PHP.NoSilencedErrors -- an error is reported by scan().
		if ( ! $found ) {
			return false === $found ? false : null;
		}
		foreach ( $all[0] as $m ) {
			$start  = 0 === $m[1] ? false : strrpos( $subject, "\n", $m[1] - strlen( $subject ) - 1 );
			$start  = false === $start ? 0 : $start + 1;
			$prefix = (string) substr( $subject, $start, $m[1] - $start );
			if ( ! preg_match( '~^\s*(?://|#|\*|/\*)~', $prefix ) ) {
				return $m;
			}
		}
		return null;
	}

	/**
	 * Whether a source of the given size can be tokenized within the memory limit.
	 *
	 * @param int    $size         Source size in bytes.
	 * @param string $memory_limit The memory_limit setting, such as "256M" or "-1".
	 * @param int    $usage        Memory in use.
	 * @return bool
	 */
	public static function fits_in_memory( $size, $memory_limit, $usage ) {
		if ( $size <= self::CODE_VIEW_MAX_BYTES ) {
			return true;
		}
		$limit = self::to_bytes( $memory_limit );
		if ( $limit <= 0 ) {
			return true; // No limit.
		}
		return $size * self::TOKEN_MEMORY_FACTOR < ( $limit - $usage ) / 2;
	}

	/**
	 * Converts a php.ini size ("128M", "1G", "-1") to bytes.
	 *
	 * @param string $value Value.
	 * @return int
	 */
	private static function to_bytes( $value ) {
		$value = strtolower( trim( (string) $value ) );
		$bytes = (int) $value;
		$unit  = substr( $value, -1 );
		if ( 'g' === $unit ) {
			$bytes *= 1073741824;
		} elseif ( 'm' === $unit ) {
			$bytes *= 1048576;
		} elseif ( 'k' === $unit ) {
			$bytes *= 1024;
		}
		return $bytes;
	}

	/**
	 * PHP source with comments and the text of string literals replaced by spaces.
	 *
	 * The result has exactly the same length and line breaks as the input, so offsets and line numbers stay
	 * valid. Kept as they are:
	 * - all code tokens, including variables interpolated into strings and backtick (shell) expressions;
	 * - string literals used as array keys, such as $_SERVER['HTTP_X'] or $_FILES['f']['name'] (but not the
	 *   first element of a short array literal);
	 * - string literals inside the argument list of a construct that runs PHP code (the eval language
	 *   construct, assert, create_function), because that text is executed;
	 * - text outside the PHP tags, because a server with short_open_tag enabled may execute it.
	 *
	 * Returns null without the tokenizer extension or when the memory limit leaves no room for a large file.
	 *
	 * @param string $source PHP source.
	 * @return string|null
	 */
	public static function code_view( $source ) {
		if ( false === strpos( $source, '<?' ) ) {
			return $source; // No PHP code at all.
		}
		if ( ! function_exists( 'token_get_all' ) || ! self::fits_in_memory( strlen( $source ), (string) ini_get( 'memory_limit' ), memory_get_usage() ) ) {
			return null;
		}

		$tokens       = @token_get_all( $source ); // phpcs:ignore WordPress.PHP.NoSilencedErrors -- broken or binary input only produces warnings.
		$out          = '';
		$depth        = 0;      // Parenthesis depth.
		$runner_depth = array(); // Depths at which a code-running argument list was opened.
		$runner_next  = false;  // The next "(" opens such an argument list.
		$prev         = '';     // Previous significant token text.
		$prev_name    = false;  // The previous significant token was a variable or a name.
		$index_open   = false;  // The last "[" indexes a value (not a short array literal).

		foreach ( $tokens as $token ) {
			if ( is_string( $token ) ) {
				if ( '(' === $token ) {
					++$depth;
					if ( $runner_next ) {
						$runner_depth[] = $depth;
					}
				} elseif ( '[' === $token ) {
					$index_open = $prev_name || in_array( $prev, array( ']', ')', '}' ), true );
				} elseif ( ')' === $token ) {
					if ( ! empty( $runner_depth ) && end( $runner_depth ) === $depth ) {
						array_pop( $runner_depth );
					}
					$depth = max( 0, $depth - 1 );
				}
				$runner_next = false;
				$prev        = $token;
				$prev_name   = false;
				$out        .= $token;
				continue;
			}

			list( $id, $text ) = $token;

			if ( T_WHITESPACE === $id ) {
				$out .= $text;
				continue;
			}
			if ( T_COMMENT === $id || T_DOC_COMMENT === $id ) {
				$out .= self::blank( $text );
				continue;
			}

			if ( T_CONSTANT_ENCAPSED_STRING === $id || T_ENCAPSED_AND_WHITESPACE === $id ) {
				$keep = ! empty( $runner_depth ) || ( T_CONSTANT_ENCAPSED_STRING === $id && '[' === $prev && $index_open );
				$out .= $keep ? $text : self::blank( $text );
			} else {
				$out .= $text;
			}

			$runner_next = T_EVAL === $id || self::is_runner_name( $id, $text );
			$prev        = $text;
			$prev_name   = T_VARIABLE === $id || T_STRING === $id;
		}

		unset( $tokens );
		// The tokenizer never drops bytes; if it did, the line-based fallback is used.
		return strlen( $out ) === strlen( $source ) ? $out : null;
	}

	/**
	 * Whether a token names a function that runs its argument as PHP code.
	 *
	 * @param int    $id   Token ID.
	 * @param string $text Token text.
	 * @return bool
	 */
	private static function is_runner_name( $id, $text ) {
		$names = array( T_STRING );
		if ( defined( 'T_NAME_FULLY_QUALIFIED' ) ) {
			$names[] = T_NAME_FULLY_QUALIFIED;
		}
		return in_array( $id, $names, true ) && in_array( strtolower( ltrim( $text, '\\' ) ), self::CODE_RUNNERS, true );
	}

	/**
	 * Replaces every byte except line breaks with a space.
	 *
	 * @param string $text Text.
	 * @return string
	 */
	private static function blank( $text ) {
		return (string) preg_replace( '/[^\n]/', ' ', $text );
	}

	/**
	 * Whether any anchor occurs in the content (case-insensitive).
	 *
	 * @param string   $content Content.
	 * @param string[] $anchors Literal anchors.
	 * @return bool
	 */
	private function has_anchor( $content, array $anchors ) {
		foreach ( $anchors as $anchor ) {
			if ( '' !== $anchor && false !== stripos( $content, $anchor ) ) {
				return true;
			}
		}
		return false;
	}

	/**
	 * Shortens matched text for display, keeping it single-line and valid UTF-8.
	 *
	 * @param string $text Matched text.
	 * @return string
	 */
	public static function excerpt( $text ) {
		$text = preg_replace( '/\s+/', ' ', $text );
		if ( strlen( $text ) > 160 ) {
			$text = substr( $text, 0, 160 ) . '...';
		}
		// Matched bytes can be binary; keep only valid UTF-8 so the database and the UI never choke on them.
		if ( function_exists( 'mb_convert_encoding' ) ) {
			$text = mb_convert_encoding( $text, 'UTF-8', 'UTF-8' );
		}
		return (string) $text;
	}
}
