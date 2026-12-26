<?php
/**
 * PHP configuration files.
 *
 * @package TowerHound
 */

namespace TowerHound\Scanner;

use TowerHound\Support\Paths;

defined( 'ABSPATH' ) || exit;

/**
 * Finds out which file a .user.ini or php.ini makes PHP run before or after every page.
 *
 * A pattern sees only the text. PHP puts a path together from several strings, constants and variables, so the file is read
 * with PHP's own parser here. The parser returns one value per name and nothing at all for a file with a mistake in it, while
 * PHP uses every line up to the mistake, and the lines of each section. That is why each directive gets a name of its own
 * before the file is parsed, and why a file that cannot be parsed counts as not checked.
 */
final class IniFile {

	/** The signature that looks for the same thing in the text. */
	const RULE = 'server.prepend_from_uploads';

	/** Larger files are not parsed. The php.ini that comes with PHP has 70 KB. */
	const MAX_BYTES = 1048576;

	/** Places where no code should be, the same ones that the signature looks for. */
	const UNUSUAL = '~/tmp/|/uploads/|/dev/shm/|\.(?:jpe?g|png|gif|ico|txt|log)\b~i';

	/** Not a plain file, such as "php://filter/..." or "data:...". */
	const STREAM = '~^(?:[a-z][a-z0-9+.-]++://|data:)~i';

	/** Settings that decide which file PHP runs. */
	const NAMES = 'auto_prepend_file|auto_append_file|include_path';

	/**
	 * Whether PHP reads settings from a file with this name.
	 *
	 * @param string $path Stored path.
	 * @return bool
	 */
	public static function is_ini( $path ) {
		return in_array( strtolower( basename( $path ) ), array( '.user.ini', 'php.ini' ), true );
	}

	/**
	 * Looks for a directive that runs a file from an unusual place.
	 *
	 * @param string $content File content.
	 * @param string $path    Stored path of the file.
	 * @return array|null|false [text, offset] of the directive, null without one, or false when it is not certain what PHP
	 *                          makes of the file.
	 */
	public static function find( $content, $path ) {
		if ( ! preg_match( '/auto_(?:prepend|append)_file/', $content ) ) {
			return null;
		}
		// The parser stops at a null byte when it reads a string, but not when it reads a file.
		if ( strlen( $content ) > self::MAX_BYTES || false !== strpos( $content, "\0" ) || ! function_exists( 'parse_ini_string' ) ) {
			return false;
		}

		// Labels that cannot be in the file: one for the number of a directive, one for a variable and one for a constant.
		$mark    = '_' . md5( $content );
		$offsets = array();
		$text    = self::label( $content, $mark, $offsets );
		$values  = null === $text ? false : @parse_ini_string( $text, false, INI_SCANNER_NORMAL ); // phpcs:ignore WordPress.PHP.NoSilencedErrors -- a file with a mistake produces a warning.
		if ( ! is_array( $values ) ) {
			return false;
		}

		$run      = array();
		$includes = '';
		foreach ( $values as $name => $value ) {
			if ( ! is_string( $value ) || '' === $value || ! preg_match( '/^(' . self::NAMES . ')' . $mark . 'n(\d+)$/D', $name, $m ) ) {
				continue;
			}
			$value = preg_replace( '/' . $mark . '(?:n\d+|c)/', '', $value );
			if ( 'include_path' === $m[1] ) {
				$includes .= $value . PATH_SEPARATOR;
			} else {
				$run[ $offsets[ (int) $m[2] ] ] = $value;
			}
		}

		$is_certain = true;
		$relative   = null;
		foreach ( $run as $offset => $value ) {
			$file = str_replace( $mark . 'v', '', $value );
			if ( self::is_unusual( $file, $path ) ) {
				return self::directive( $content, $offset );
			}
			// A variable can have another value when a visitor opens the site than it has now.
			$is_certain = $is_certain && $file === $value;
			if ( null === $relative && ! Paths::is_absolute( $file ) ) {
				$relative = $offset;
			}
		}
		if ( null !== $relative ) {
			foreach ( array_unique( explode( PATH_SEPARATOR, $includes ) ) as $value ) {
				$dir = str_replace( $mark . 'v', '', $value );
				if ( self::is_unusual( $dir . '/file', $path ) ) {
					return self::directive( $content, $relative );
				}
				$is_certain = $is_certain && $dir === $value;
			}
		}
		return $is_certain ? null : false;
	}

	/**
	 * Numbers the directives, so that the parser keeps each of them, and labels what depends on more than the file: variables,
	 * and constants that WordPress and plugins define. PHP does not know those constants yet when it reads the file, so to PHP
	 * their names are plain text.
	 *
	 * @param string $content File content.
	 * @param string $mark    Start of the labels.
	 * @param int[]  $offsets Filled with the offset of each directive.
	 * @return string|null Null when the file could not be processed.
	 */
	private static function label( $content, $mark, array &$offsets ) {
		$constants = get_defined_constants( true );
		$constants = isset( $constants['user'] ) ? $constants['user'] : array();
		$offset    = 0;
		// The pieces cover all of the file. PHP skips a byte order mark, so it is no part of a name, and "${include_path}" is
		// the value of a setting, not a directive.
		return preg_replace_callback(
			'/\xEF\xBB\xBF|\$(?:\{(?:(?:' . self::NAMES . ')\})?)?|[a-z_\x7f-\xff][a-z0-9_\x7f-\xff]*+|[^a-z_\x7f-\xff$]++/i',
			function ( $m ) use ( $mark, $constants, &$offsets, &$offset ) {
				$piece   = $m[0];
				$start   = $offset;
				$offset += strlen( $piece );
				if ( 0 === strpos( $piece, '${' ) ) {
					return $mark . 'v' . $piece;
				}
				if ( preg_match( '/^(?:' . self::NAMES . ')$/D', $piece ) ) {
					$offsets[] = $start;
					return $piece . $mark . 'n' . ( count( $offsets ) - 1 );
				}
				return array_key_exists( $piece, $constants ) ? $piece . $mark . 'c' : $piece;
			},
			$content
		);
	}

	/**
	 * Whether a file is in a place where no code should be.
	 *
	 * @param string $file Value of a directive.
	 * @param string $path Stored path of the configuration file. A relative value starts in its directory.
	 * @return bool
	 */
	private static function is_unusual( $file, $path ) {
		if ( preg_match( self::STREAM, $file ) ) {
			return true;
		}
		$file  = wp_normalize_path( Paths::is_absolute( $file ) ? $file : dirname( Paths::abs( $path ) ) . '/' . $file );
		$parts = array();
		foreach ( explode( '/', $file ) as $part ) {
			if ( '..' === $part ) {
				array_pop( $parts );
			} elseif ( '' !== $part && '.' !== $part ) {
				$parts[] = $part;
			}
		}
		$file = ( '/' === $file[0] ? '/' : '' ) . implode( '/', $parts );
		// The place of the site itself says nothing, so a path below it is seen from there.
		return 1 === preg_match( self::UNUSUAL, '/' . ltrim( Paths::rel( $file ), '/' ) );
	}

	/**
	 * The directive at an offset, up to the end of its line.
	 *
	 * @param string $content File content.
	 * @param int    $offset  Offset.
	 * @return array [text, offset]
	 */
	private static function directive( $content, $offset ) {
		return array( substr( $content, $offset, strcspn( $content, "\r\n", $offset ) ), $offset );
	}
}
