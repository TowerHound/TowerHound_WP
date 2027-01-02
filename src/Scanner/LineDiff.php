<?php
/**
 * Differences between two texts.
 *
 * @package TowerHound
 */

namespace TowerHound\Scanner;

defined( 'ABSPATH' ) || exit;

/**
 * Finds the lines in which two texts differ.
 *
 * WordPress has classes for this too. They are not used, because their files are part of what is compared here: looking at
 * such a file must not run it. They also take very long for some texts, and whoever changed a file chooses its text.
 *
 * Lines that both texts have exactly once are matched first, as long as they are in the same order. What is between two of
 * them is compared in the same way, and short rests line by line. The result is always right, but not always the shortest
 * one: where a long part has no such lines, all of it counts as replaced.
 */
final class LineDiff {

	/**
	 * Rests are compared line by line up to this number of pairs.
	 */
	const MAX_PAIRS = 10000;

	/**
	 * How often a part is divided further.
	 */
	const MAX_DEPTH = 40;

	/**
	 * Parts that differ, in order. All positions start at 0.
	 *
	 * @param string[] $original Lines.
	 * @param string[] $current  Lines.
	 * @return array[] List of {position in the old text, number of its lines, position in the new text, number of its lines}.
	 */
	public static function blocks( array $original, array $current ) {
		// Every line gets a number, equal ones the same. Lines are never keys of an array: they can be made so that PHP takes very
		// long to tell them apart. The prefix is not known to whoever makes them.
		$prefix   = random_bytes( 16 );
		$numbers  = array();
		$original = self::numbers( $original, $prefix, $numbers );
		$current  = self::numbers( $current, $prefix, $numbers );
		unset( $numbers );

		$blocks = array();
		$parts  = array( array( 0, count( $original ), 0, count( $current ), 0 ) ); // The next one is at the end.
		while ( $parts ) {
			list( $a, $a_end, $b, $b_end, $depth ) = array_pop( $parts );
			while ( $a < $a_end && $b < $b_end && $original[ $a ] === $current[ $b ] ) {
				++$a;
				++$b;
			}
			while ( $a < $a_end && $b < $b_end && $original[ $a_end - 1 ] === $current[ $b_end - 1 ] ) {
				--$a_end;
				--$b_end;
			}
			if ( $a === $a_end || $b === $b_end ) {
				self::add( $blocks, $a, $a_end - $a, $b, $b_end - $b );
				continue;
			}
			if ( ( $a_end - $a ) * ( $b_end - $b ) <= self::MAX_PAIRS ) {
				$matches = self::longest( $original, $a, $a_end, $current, $b, $b_end );
				$depth   = self::MAX_DEPTH; // What is between these has nothing in common.
			} else {
				$matches = $depth < self::MAX_DEPTH ? self::unique( $original, $a, $a_end, $current, $b, $b_end ) : array();
			}
			if ( ! $matches ) {
				self::add( $blocks, $a, $a_end - $a, $b, $b_end - $b );
				continue;
			}
			$between = array();
			foreach ( $matches as $match ) {
				$between[] = array( $a, $match[0], $b, $match[1], $depth + 1 );
				$a         = $match[0] + 1;
				$b         = $match[1] + 1;
			}
			$between[] = array( $a, $a_end, $b, $b_end, $depth + 1 );
			foreach ( array_reverse( $between ) as $part ) {
				$parts[] = $part;
			}
		}
		return $blocks;
	}

	/**
	 * Replaces lines by numbers.
	 *
	 * @param string[] $lines   Lines.
	 * @param string   $prefix  Secret text that is hashed with every line.
	 * @param int[]    $numbers Numbers by hash. New ones are added.
	 * @return int[]
	 */
	private static function numbers( array $lines, $prefix, array &$numbers ) {
		$result = array();
		foreach ( $lines as $line ) {
			$hash = md5( $prefix . $line, true );
			if ( ! isset( $numbers[ $hash ] ) ) {
				$numbers[ $hash ] = count( $numbers );
			}
			$result[] = $numbers[ $hash ];
		}
		return $result;
	}

	/**
	 * Adds a part, or makes the last one longer if this one follows it directly.
	 *
	 * @param array[] $blocks  See blocks().
	 * @param int     $a       Position in the old text.
	 * @param int     $a_count Number of its lines.
	 * @param int     $b       Position in the new text.
	 * @param int     $b_count Number of its lines.
	 */
	private static function add( array &$blocks, $a, $a_count, $b, $b_count ) {
		if ( 0 === $a_count + $b_count ) {
			return;
		}
		$last = count( $blocks ) - 1;
		if ( $last >= 0 && $blocks[ $last ][0] + $blocks[ $last ][1] === $a && $blocks[ $last ][2] + $blocks[ $last ][3] === $b ) {
			$blocks[ $last ][1] += $a_count;
			$blocks[ $last ][3] += $b_count;
			return;
		}
		$blocks[] = array( $a, $a_count, $b, $b_count );
	}

	/**
	 * Lines that are in both parts exactly once: the longest series that has the same order in both.
	 *
	 * @param int[] $original Numbers of the lines.
	 * @param int   $a        Start of the part.
	 * @param int   $a_end    End of the part.
	 * @param int[] $current  Numbers of the lines.
	 * @param int   $b        Start of the part.
	 * @param int   $b_end    End of the part.
	 * @return array[] List of {position in the old text, position in the new text}.
	 */
	private static function unique( array $original, $a, $a_end, array $current, $b, $b_end ) {
		$in_old = array();
		$in_new = array();
		for ( ; $a < $a_end; $a++ ) {
			$in_old[ $original[ $a ] ] = isset( $in_old[ $original[ $a ] ] ) ? -1 : $a;
		}
		for ( ; $b < $b_end; $b++ ) {
			$in_new[ $current[ $b ] ] = isset( $in_new[ $current[ $b ] ] ) ? -1 : $b;
		}

		$pairs    = array();
		$before   = array(); // For every pair the one before it in the longest series that ends with it.
		$shortest = array(); // For every length the pair with which a series of this length ends earliest.
		foreach ( $in_old as $line => $position ) {
			if ( $position < 0 || ! isset( $in_new[ $line ] ) || $in_new[ $line ] < 0 ) {
				continue;
			}
			$pair = array( $position, $in_new[ $line ] );
			$low  = 0;
			$high = count( $shortest );
			while ( $low < $high ) {
				$middle = ( $low + $high ) >> 1;
				if ( $pairs[ $shortest[ $middle ] ][1] < $pair[1] ) {
					$low = $middle + 1;
				} else {
					$high = $middle;
				}
			}
			$before[]         = $low > 0 ? $shortest[ $low - 1 ] : -1;
			$shortest[ $low ] = count( $pairs );
			$pairs[]          = $pair;
		}

		$series = array();
		for ( $i = $shortest ? end( $shortest ) : -1; $i >= 0; $i = $before[ $i ] ) {
			$series[] = $pairs[ $i ];
		}
		return array_reverse( $series );
	}

	/**
	 * The longest series of equal lines in two short parts.
	 *
	 * @param int[] $original Numbers of the lines.
	 * @param int   $a        Start of the part.
	 * @param int   $a_end    End of the part.
	 * @param int[] $current  Numbers of the lines.
	 * @param int   $b        Start of the part.
	 * @param int   $b_end    End of the part.
	 * @return array[] See unique().
	 */
	private static function longest( array $original, $a, $a_end, array $current, $b, $b_end ) {
		// Length of the longest series from a pair of positions to the end of both parts.
		$length = array( $a_end => array_fill( $b, $b_end - $b + 1, 0 ) );
		for ( $i = $a_end - 1; $i >= $a; $i-- ) {
			$length[ $i ] = array( $b_end => 0 );
			for ( $j = $b_end - 1; $j >= $b; $j-- ) {
				$length[ $i ][ $j ] = $original[ $i ] === $current[ $j ] ? $length[ $i + 1 ][ $j + 1 ] + 1 : max( $length[ $i + 1 ][ $j ], $length[ $i ][ $j + 1 ] );
			}
		}
		$series = array();
		while ( $a < $a_end && $b < $b_end ) {
			if ( $original[ $a ] === $current[ $b ] ) {
				$series[] = array( $a++, $b++ );
			} elseif ( $length[ $a + 1 ][ $b ] >= $length[ $a ][ $b + 1 ] ) {
				++$a;
			} else {
				++$b;
			}
		}
		return $series;
	}
}
