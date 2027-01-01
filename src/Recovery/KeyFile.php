<?php
/**
 * Security keys in the code of wp-config.php.
 *
 * @package TowerHound
 */

namespace TowerHound\Recovery;

defined( 'ABSPATH' ) || exit;

/**
 * Finds and replaces the values of constants in PHP code. It reads the code the way PHP does, so what looks like a key in a comment
 * or in a text is left alone, and everything except the values stays the same to the byte.
 */
final class KeyFile {

	/**
	 * Values that the code gives to constants with define( 'NAME', 'value' ).
	 *
	 * @param string   $code  PHP code.
	 * @param string[] $names Names of the constants.
	 * @return array[] Name => values in the order of the code. Names without such a line are left out.
	 */
	public static function values( $code, array $names ) {
		$found = array();
		foreach ( self::places( token_get_all( $code ), $names ) as $place ) {
			$found[ $place['name'] ][] = $place['value'];
		}
		return $found;
	}

	/**
	 * Gives constants new values. A constant that is defined several times, for example once for each environment, gets the same one
	 * everywhere.
	 *
	 * @param string   $code       PHP code.
	 * @param string[] $new_values Name => value: letters and digits only.
	 * @return string|null New code, or null if it cannot be changed safely.
	 */
	public static function replace( $code, array $new_values ) {
		$tokens = token_get_all( $code );
		if ( self::text( $tokens ) !== $code || ! ctype_alnum( implode( '', $new_values ) ) ) {
			return null;
		}
		$done = array();
		foreach ( self::places( $tokens, array_keys( $new_values ) ) as $index => $place ) {
			$tokens[ $index ]       = "'" . $new_values[ $place['name'] ] . "'";
			$done[ $place['name'] ] = true;
		}
		$changed = self::text( $tokens );
		if ( count( $done ) !== count( $new_values ) ) {
			return null;
		}
		try {
			token_get_all( $changed, TOKEN_PARSE );
		} catch ( \ParseError $error ) {
			return null;
		}
		return $changed;
	}

	/**
	 * Finds the values.
	 *
	 * @param array    $tokens See token_get_all().
	 * @param string[] $names  Names of the constants.
	 * @return array[] Index of the token with the value => {name, value: null if it is written in an unusual way}.
	 */
	private static function places( array $tokens, array $names ) {
		$seen = array(); // Indexes of the tokens that mean something.
		foreach ( $tokens as $index => $token ) {
			if ( ! is_array( $token ) || ! in_array( $token[0], array( T_WHITESPACE, T_COMMENT, T_DOC_COMMENT ), true ) ) {
				$seen[] = $index;
			}
		}
		$places = array();
		$count  = count( $seen );
		for ( $i = 0; $i + 5 < $count; $i++ ) {
			$part = array();
			foreach ( array_slice( $seen, $i, 6 ) as $index ) {
				$part[] = $tokens[ $index ];
			}
			if (
				! is_array( $part[0] ) || 'define' !== strtolower( ltrim( $part[0][1], '\\' ) ) || '(' !== $part[1]
				|| ! self::is_text( $part[2] ) || ',' !== $part[3] || ! self::is_text( $part[4] ) || ! in_array( $part[5], array( ')', ',' ), true )
			) {
				continue;
			}
			$name = self::decode( $part[2][1] );
			if ( null !== $name && in_array( $name, $names, true ) ) {
				$places[ $seen[ $i + 4 ] ] = array(
					'name'  => $name,
					'value' => self::decode( $part[4][1] ),
				);
			}
		}
		return $places;
	}

	/**
	 * Whether a token is a text without variables in it.
	 *
	 * @param array|string $token Token.
	 * @return bool
	 */
	private static function is_text( $token ) {
		return is_array( $token ) && T_CONSTANT_ENCAPSED_STRING === $token[0];
	}

	/**
	 * Value of a text in PHP code.
	 *
	 * @param string $literal Text with its quotes.
	 * @return string|null Null for escape sequences that do not occur in keys, such as "\n".
	 */
	private static function decode( $literal ) {
		$quote = $literal[0];
		$inner = (string) substr( $literal, 1, -1 );
		if ( "'" === $quote ) {
			return preg_replace( "/\\\\([\\\\'])/", '$1', $inner );
		}
		if ( '"' !== $quote || preg_match( '/^(?:[^\\\\]|\\\\[\\\\"$])*+(.)/s', $inner, $rest ) ) {
			return null;
		}
		return preg_replace( '/\\\\([\\\\"$])/', '$1', $inner );
	}

	/**
	 * Puts tokens together.
	 *
	 * @param array $tokens Tokens.
	 * @return string
	 */
	private static function text( array $tokens ) {
		$text = '';
		foreach ( $tokens as $token ) {
			$text .= is_array( $token ) ? $token[1] : $token;
		}
		return $text;
	}
}
