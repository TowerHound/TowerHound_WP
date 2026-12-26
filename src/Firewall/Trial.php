<?php
/**
 * Test of a firewall pattern before it is used.
 *
 * @package TowerHound
 */

namespace TowerHound\Firewall;

defined( 'ABSPATH' ) || exit;

/**
 * Finds out whether PHP on this server can read a pattern and how long it keeps a pattern busy.
 *
 * TowerHound tests its rules before it signs a package, but PHP and its PCRE library differ from site to site. A rule runs
 * with every request, so one that is slow here is worse than none.
 */
final class Trial {

	/**
	 * Bytes of the texts. A pattern that is slow with a short one is not tried with the next. Each is only twice as long as
	 * the one before, because PHP cannot stop a pattern: with a much longer text a very slow one would run for so long that
	 * the event which gets new rules ends with it, every day again.
	 */
	const SIZES = array( 1024, 2048, 4096, 8192, 16384, 32768, 65536 );

	/** Milliseconds that a pattern may take for one text. Ordinary ones take less than two. */
	const MAX_MS = 100;

	/**
	 * A pattern that took this many milliseconds for the longest text is also tried with one that is this many times as
	 * long. When the time grows faster than the text, it is too long there.
	 */
	const DOUBT_MS     = 5;
	const DOUBT_FACTOR = 8;

	/** Parts of requests that patterns look for. */
	const PARTS = array( ' ', "\n", 'a', '1', '/', '.', '../', '/.', '<a ', '<', "'", '"', ';', '(', '$(', '=', ',', '{', '%', ':', '://', '-', '[', '\\', '|', '&', '/*', "\xff" );

	/**
	 * Words of the pattern itself are used in the same way: with the characters around them, such as '"role":', and the first
	 * few of them also alone and behind what often stands before a word.
	 */
	const MAX_MARKED = 32;
	const MAX_WORDS  = 8;
	const BEFORE     = array( '', "'", ';', '<', '/', '(' );

	/** What a part is repeated with, and what follows it once in a long row. */
	const AFTER = array( ' ', 'a', '1', '(' );

	/**
	 * Whether a pattern can be used.
	 *
	 * @param string    $pattern Pattern.
	 * @param int|float $ends_at Time in nanoseconds (hrtime()) after which it only has to be readable.
	 * @return bool
	 */
	public static function passes( $pattern, $ends_at ) {
		if ( false === Rules::find( $pattern, '' ) ) {
			return false;
		}
		// Every character is in the end, because PHP stops right away when one that a match needs is missing.
		$end = "\x01" . strrev( implode( '', range( '!', '~' ) ) );
		foreach ( self::units( $pattern ) as $unit ) {
			$took = 0;
			foreach ( self::SIZES as $size ) {
				if ( hrtime( true ) > $ends_at ) {
					return true;
				}
				$took = self::time( $pattern, self::text( $unit, $size ) . $end, self::MAX_MS );
				if ( null === $took ) {
					return false;
				}
			}
			if ( $took > self::DOUBT_MS && null === self::time( $pattern, self::text( $unit, $size * self::DOUBT_FACTOR ) . $end, self::MAX_MS * self::DOUBT_FACTOR ) ) {
				return false;
			}
		}
		return true;
	}

	/**
	 * Texts that keep a pattern busy.
	 *
	 * @param string $pattern Pattern.
	 * @return array[] List of {start, what is repeated after it}.
	 */
	private static function units( $pattern ) {
		$words = self::words( $pattern );
		$parts = array_merge( self::PARTS, array_slice( $words, 0, self::MAX_MARKED ) );
		$alone = array_values( array_unique( preg_replace( '/^\W+|\W+$/', '', $words ) ) );
		foreach ( array_slice( $alone, 0, self::MAX_WORDS ) as $word ) {
			foreach ( self::BEFORE as $before ) {
				$parts[] = $before . $word;
			}
		}
		$parts = array_unique( $parts );
		$units = array();
		foreach ( $parts as $part ) {
			$units[] = array( '', $part );
			foreach ( self::AFTER as $after ) {
				$units[] = array( '', $part . $after );
				$units[] = array( $part, $after );
			}
		}
		return $units;
	}

	/**
	 * Words that a pattern looks for, with up to three other characters on each side of them.
	 *
	 * @param string $pattern Pattern.
	 * @return string[]
	 */
	private static function words( $pattern ) {
		// What has a meaning in a pattern goes, and a character behind a backslash stands for itself unless it is a letter.
		$text = (string) preg_replace_callback(
			'/\\\\(.)|\[\^?+\]?+(?:\\\\.|[^\]\\\\])*+\]|\(\?[a-zA-Z<!=:>]*+|\(\*[^)]*+\)|[()|*+?{}^$.]/s',
			function ( $found ) {
				return isset( $found[1] ) && ! ctype_alnum( $found[1] ) ? $found[1] : ' ';
			},
			substr( $pattern, 1, (int) strrpos( $pattern, '/' ) - 1 )
		);
		preg_match_all( '/[^\w\s]{0,3}\w{2,}[^\w\s]{0,3}/', $text, $found );
		return array_values( array_unique( $found[0] ) );
	}

	/**
	 * Text of a certain size.
	 *
	 * @param string[] $unit See units().
	 * @param int      $size Bytes.
	 * @return string
	 */
	private static function text( array $unit, $size ) {
		return substr( $unit[0] . str_repeat( $unit[1], (int) ceil( $size / strlen( $unit[1] ) ) ), 0, $size );
	}

	/**
	 * Time that a pattern takes for a text. The computer may be busy with something else, so there are three attempts, unless
	 * the first one took far too long.
	 *
	 * @param string $pattern Pattern.
	 * @param string $text    Text.
	 * @param int    $max     Milliseconds that it may take.
	 * @return float|null Milliseconds, null when it is too slow or PHP gave up.
	 */
	private static function time( $pattern, $text, $max ) {
		for ( $i = 0; $i < 3; $i++ ) {
			$began = hrtime( true );
			if ( false === Rules::find( $pattern, $text ) ) {
				return null;
			}
			$took = ( hrtime( true ) - $began ) / 1000000;
			if ( $took <= $max ) {
				return $took;
			}
			if ( $took > 10 * $max ) {
				return null;
			}
		}
		return null;
	}
}
