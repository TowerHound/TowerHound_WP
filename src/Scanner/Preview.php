<?php
/**
 * Read-only preview of a reported file.
 *
 * @package TowerHound
 */

namespace TowerHound\Scanner;

defined( 'ABSPATH' ) || exit;

/**
 * Returns a few lines of a reported file for the admin screen.
 *
 * Files that usually hold credentials are never shown, and values that look like credentials are masked in every
 * other file. The lines are plain text; whoever prints them has to escape them.
 */
final class Preview {

	const LINES     = 6;       // Lines shown.
	const BEFORE    = 2;       // Lines shown before the reported line.
	const WIDTH     = 240;     // Characters shown per line.
	const MAX_BYTES = 2097152; // Bytes read while looking for the reported line.

	const MASK = '********';

	/**
	 * Names of values that are credentials, as part of a regular expression without regard to upper and lower case. "pass" counts
	 * only as a word of its own, because it is also in words such as "passed" and "compass".
	 */
	const NAMES = '(?:passw(?:or)?d|passwort|passphrase|pwd|secret|token|api_?-?key|private_?-?key|access_?-?key|auth_?-?key|salt|credential|(?<![a-z])pass(?![a-z])|(?:user|db|smtp|ftp|sql|mail|admin|root|my)pass(?![a-z])|(?-i:Pass(?![a-z])))[\w.-]{0,100}+';

	/**
	 * Lines around the reported line, or the first lines.
	 *
	 * @param string $abs  Absolute path.
	 * @param int    $line Reported line, 0 for none.
	 * @param string $find Without a reported line: show the first line that contains this text.
	 * @return array {status: ok|secret|unavailable, first: int, mark: int, lines: string[]}
	 */
	public static function read( $abs, $line = 0, $find = '' ) {
		if ( self::is_secret_path( $abs ) ) {
			return self::result( 'secret' );
		}
		if ( ! is_file( $abs ) || ! is_readable( $abs ) ) {
			return self::result( 'unavailable' );
		}
		$content = @file_get_contents( $abs, false, null, 0, self::MAX_BYTES ); // phpcs:ignore WordPress.PHP.NoSilencedErrors,WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents -- local file, may vanish.
		if ( ! is_string( $content ) || '' === $content ) {
			return self::result( 'unavailable' );
		}
		return self::excerpt( $content, $line, $find );
	}

	/**
	 * Preview of the given content.
	 *
	 * @param string $content File content.
	 * @param int    $line    Reported line, 0 for none.
	 * @param string $find    Text to look for when there is no reported line.
	 * @return array See read().
	 */
	public static function excerpt( $content, $line = 0, $find = '' ) {
		if ( self::has_credentials( $content ) ) {
			return self::result( 'secret' );
		}
		$lines = preg_split( '/\r\n|\n|\r/', $content );
		if ( $line <= 0 && '' !== $find ) {
			$pos  = stripos( $content, $find );
			$line = false === $pos ? 0 : count( preg_split( '/\r\n|\n|\r/', substr( $content, 0, $pos ) ) );
		}
		if ( $line > count( $lines ) ) {
			$line = 0; // The file changed since the scan.
		}
		$mark  = max( 1, $line );
		$first = max( 1, $mark - self::BEFORE );
		$shown = array();
		foreach ( array_slice( $lines, $first - 1, self::LINES ) as $text ) {
			$shown[] = self::clean( $text, $find );
		}
		$last = $first + count( $shown ) - 1;
		while ( $last > $mark && '' === trim( end( $shown ) ) ) {
			array_pop( $shown );
			--$last;
		}
		return array(
			'status' => 'ok',
			'first'  => $first,
			'mark'   => $mark,
			'lines'  => $shown,
		);
	}

	/**
	 * Whether the file name says that the file holds credentials: configuration files and their backup copies,
	 * environment files, password files, keys and database dumps.
	 *
	 * @param string $path Path.
	 * @return bool
	 */
	public static function is_secret_path( $path ) {
		$name = strtolower( basename( str_replace( '\\', '/', $path ) ) );
		return (bool) preg_match(
			'/wp-?config|^\.env|\.env(?:\.|$)|^\.(?:htpasswd|my\.cnf|pgpass|netrc|npmrc|git-credentials)|^(?:auth|secrets?|credentials?)\b|^(?:local-?|db-?|database-?)?(?:config|configuration|settings)(?:[._-].*)?\.(?:php|inc|ini|ya?ml|json)|\.(?:sql|pem|key|p12|pfx|ppk|kdbx)(?:\.|$)|^id_(?:rsa|dsa|ecdsa|ed25519)/',
			$name
		);
	}

	/**
	 * Whether the content is a WordPress style configuration (database credentials, keys and salts) or a private
	 * key, whatever the file is called.
	 *
	 * @param string $content Content.
	 * @return bool
	 */
	public static function has_credentials( $content ) {
		// An error counts as yes.
		return 0 !== preg_match( '/[\'"](?:DB_(?:PASSWORD|USER|HOST)|(?:SECURE_)?AUTH_(?:KEY|SALT)|LOGGED_IN_(?:KEY|SALT)|NONCE_(?:KEY|SALT))[\'"]\s*+,|-----BEGIN [A-Z ]{0,40}PRIVATE KEY(?: BLOCK)?-----/', $content );
	}

	/**
	 * Replaces values that look like credentials, and says how long they were: whoever changed a file can make code look like one.
	 * The number of lines stays the same.
	 *
	 * Lines can be made to keep the server busy or to exceed the limits of regular expressions. That is why every repetition in
	 * the patterns is short or is never given back, and why PHP looks for the end of a value in quotes.
	 *
	 * @param string $text One or more lines.
	 * @return string|null Null if the text could not be checked. It must not be shown then.
	 */
	public static function mask( $text ) {
		$text = self::mask_quoted( $text );
		// Values without quotes, as in environment files. Not the name of a function that is called, or what follows "Token::".
		$text = null === $text ? null : self::mask_matches( '/(' . self::NAMES . '\s*+[=:]\s*+)(?![\'"$>=:]|[a-z_\\\\][\w\\\\]{0,100}+\((?:[\s\'"$)]|$))([^\s;,&]++)/i', $text );
		// user:password@host in URLs.
		return null === $text ? null : self::mask_matches( '~(://[^/\s:@]++:)([^@\s/]++)(?=@)~', $text );
	}

	/**
	 * Masks values in quotes, as in PHP arrays, assignments, constants, calls and JSON. A value ends at the end of its line.
	 *
	 * @param string $text Text.
	 * @return string|null Null on an error.
	 */
	private static function mask_quoted( $text ) {
		// The name, what is between it and the value, e.g. "' => " or "(", and perhaps a function around the value.
		$pattern = '/' . self::NAMES . '[\'"]?\s*+\]?\s*+(?:=>|[=:,(])\s*+(?:[a-z_\\\\][\w\\\\]{0,100}+\s*+\(\s*+)?([\'"])/i';
		$size    = strlen( $text );
		$result  = '';
		$done    = 0;
		while ( true ) {
			$found = preg_match( $pattern, $text, $match, PREG_OFFSET_CAPTURE, $done );
			if ( false === $found ) {
				return null;
			}
			if ( 0 === $found ) {
				return $result . substr( $text, $done );
			}
			$start = $match[1][1] + 1;
			$end   = $start + strcspn( $text, $match[1][0] . "\\\r\n", $start );
			while ( $end < $size && '\\' === $text[ $end ] ) {
				// The character after a backslash does not end the value, except for the end of the line.
				$end += 1 + ( $end + 1 < $size && false === strpos( "\r\n", $text[ $end + 1 ] ) ? 1 : 0 );
				$end += strcspn( $text, $match[1][0] . "\\\r\n", $end );
			}
			$result .= substr( $text, $done, $start - $done ) . ( $end > $start ? self::masked( substr( $text, $start, $end - $start ) ) : '' );
			$done    = $end;
			if ( $done < $size && $text[ $done ] === $match[1][0] ) {
				$result .= $text[ $done ];
				++$done;
			}
		}
	}

	/**
	 * Masks the second group of every match and keeps the first.
	 *
	 * @param string $pattern Regular expression that matches nothing but the two groups.
	 * @param string $text    Text.
	 * @return string|null Null on an error.
	 */
	private static function mask_matches( $pattern, $text ) {
		return preg_replace_callback(
			$pattern,
			function ( $found ) {
				return $found[1] . self::masked( $found[2] );
			},
			$text
		);
	}

	/**
	 * What is shown instead of a value.
	 *
	 * @param string $value Value.
	 * @return string
	 */
	private static function masked( $value ) {
		$length = function_exists( 'mb_strlen' ) ? mb_strlen( $value, 'UTF-8' ) : strlen( $value );
		/* translators: %s: number of characters of a password, which are not shown. */
		return self::MASK . ' ' . sprintf( _n( '[%s character masked]', '[%s characters masked]', $length, 'towerhound' ), $length );
	}

	/**
	 * What is shown instead of a line that mask() could not check.
	 *
	 * @return string
	 */
	public static function unchecked() {
		return __( '[This line could not be checked for passwords, so it is not shown. Open the file over SFTP to see it.]', 'towerhound' );
	}

	/**
	 * Makes one line safe to display: valid UTF-8, no control characters, limited width, credentials masked.
	 *
	 * @param string $text Line.
	 * @param string $find Text that has to stay visible in a long line.
	 * @return string
	 */
	private static function clean( $text, $find ) {
		$text = self::mask( (string) $text );
		if ( null === $text ) {
			return self::unchecked();
		}
		$pos = '' === $find ? false : stripos( $text, $find );
		if ( false !== $pos && $pos > 40 ) {
			$text = '...' . substr( $text, $pos - 20 ); // Code appended to binary data.
		}
		return self::printable( substr( $text, 0, self::WIDTH * 4 ), self::WIDTH );
	}

	/**
	 * Makes text safe to display: valid UTF-8, no control characters, limited width. It masks nothing.
	 *
	 * @param string $text  Text.
	 * @param int    $width Characters.
	 * @return string
	 */
	public static function printable( $text, $width ) {
		$text = str_replace( "\t", '    ', $text );
		if ( function_exists( 'mb_convert_encoding' ) ) {
			$text = mb_convert_encoding( $text, 'UTF-8', 'UTF-8' );
			$text = mb_strlen( $text, 'UTF-8' ) > $width ? mb_substr( $text, 0, $width, 'UTF-8' ) . '...' : $text;
		} else {
			$text = (string) preg_replace( '/[^\x20-\x7E]/', '?', $text );
			$text = strlen( $text ) > $width ? substr( $text, 0, $width ) . '...' : $text;
		}
		// Control characters and bidirectional overrides, which can make code look different from what it is.
		$clean = preg_replace( '/[\x00-\x1F\x7F]|\xC2[\x80-\x9F]|\xE2\x80[\xAA-\xAE]|\xE2\x81[\xA6-\xA9]/', '?', $text );
		return (string) $clean;
	}

	/**
	 * Result without lines.
	 *
	 * @param string $status Status.
	 * @return array
	 */
	private static function result( $status ) {
		return array(
			'status' => $status,
			'first'  => 1,
			'mark'   => 0,
			'lines'  => array(),
		);
	}
}
