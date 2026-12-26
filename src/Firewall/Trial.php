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
 * TowerHound does the same before it signs a package, but PHP and its PCRE library differ from site to site. A rule runs
 * with every request, so one that is slow here is worse than none.
 */
final class Trial {

	/** Bytes of the texts. A pattern that is slow with a short one is not tried with the next. */
	const SIZES = array( 1024, 8192, 65536 );

	/** Milliseconds that a pattern may take for one text. Ordinary ones take less than two. */
	const MAX_MS = 100;

	/** Parts of requests that patterns look for. */
	const PARTS = array( ' ', "\n", 'a', '1', '/', '.', '../', '/.', '<a ', '<', "'", '"', ';', '(', '$(', '=', ',', '{', '%', ':', '://', '-', '[', '\\', '|', '&', '/*', "\xff" );

	/** Words of the pattern itself that are used in the same way, alone and behind what often stands before a word. */
	const MAX_WORDS = 8;
	const BEFORE    = array( '', "'", ';', '<', '/', '(' );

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
			foreach ( self::SIZES as $size ) {
				if ( hrtime( true ) > $ends_at ) {
					return true;
				}
				$text = $unit[0] . str_repeat( $unit[1], (int) ceil( $size / strlen( $unit[1] ) ) );
				if ( ! self::is_quick( $pattern, substr( $text, 0, $size ) . $end ) ) {
					return false;
				}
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
		$text = (string) preg_replace( '/\\\\[a-z]|\(\?[a-zA-Z<!=]*/', ' ', $pattern );
		preg_match_all( '/[a-z0-9_]{2,}/i', $text, $found );
		$parts = self::PARTS;
		foreach ( array_slice( array_unique( $found[0] ), 0, self::MAX_WORDS ) as $word ) {
			foreach ( self::BEFORE as $before ) {
				$parts[] = $before . $word;
			}
		}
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
	 * Whether a pattern gets through a text in time. The computer may be busy with something else, so there are three attempts.
	 *
	 * @param string $pattern Pattern.
	 * @param string $text    Text.
	 * @return bool
	 */
	private static function is_quick( $pattern, $text ) {
		for ( $i = 0; $i < 3; $i++ ) {
			$began = hrtime( true );
			if ( false === Rules::find( $pattern, $text ) ) {
				return false;
			}
			if ( hrtime( true ) - $began <= 1000000 * self::MAX_MS ) {
				return true;
			}
		}
		return false;
	}
}
