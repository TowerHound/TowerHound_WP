<?php
/**
 * Comparison of an installed version with a known vulnerability.
 *
 * @package TowerHound
 */

namespace TowerHound\Vulnerabilities;

defined( 'ABSPATH' ) || exit;

/**
 * Compares versions like WordPress does. This has no WordPress dependency.
 */
final class Versions {

	/** Stands for "no limit" in a range. */
	const ANY = '*';

	/**
	 * The range that a version is in, as text. A range that cannot be read does not count.
	 *
	 * @param string $version Installed version.
	 * @param mixed  $ranges  List of {from, 1 if from is affected itself, to, 1 if to is affected itself}.
	 * @return string For example "<= 2.3" or ">= 2.0, < 2.4", "*" for all versions; empty when the version is not affected.
	 */
	public static function affected( $version, $ranges ) {
		foreach ( is_array( $ranges ) ? $ranges : array() as $range ) {
			if ( ! is_array( $range ) || ! isset( $range[0], $range[1], $range[2], $range[3] ) || ! is_string( $range[0] ) || ! is_string( $range[2] ) ) {
				continue;
			}
			if ( ( self::ANY === $range[0] || version_compare( $version, $range[0], $range[1] ? '>=' : '>' ) )
				&& ( self::ANY === $range[2] || version_compare( $version, $range[2], $range[3] ? '<=' : '<' ) )
			) {
				return self::text( $range );
			}
		}
		return '';
	}

	/**
	 * Describes a range.
	 *
	 * @param array $range See affected().
	 * @return string
	 */
	private static function text( array $range ) {
		if ( $range[0] === $range[2] ) {
			return $range[0];
		}
		$parts = array();
		if ( self::ANY !== $range[0] ) {
			$parts[] = ( $range[1] ? '>= ' : '> ' ) . $range[0];
		}
		if ( self::ANY !== $range[2] ) {
			$parts[] = ( $range[3] ? '<= ' : '< ' ) . $range[2];
		}
		return implode( ', ', $parts );
	}

	/**
	 * The lowest version above the installed one that fixes a vulnerability: WordPress gets fixes for old branches as well.
	 *
	 * @param string $version Installed version.
	 * @param mixed  $fixed   Versions with the fix.
	 * @return string Empty when none is known.
	 */
	public static function fix_for( $version, $fixed ) {
		$fixed = array_filter(
			is_array( $fixed ) ? $fixed : array(),
			function ( $candidate ) use ( $version ) {
				return is_string( $candidate ) && version_compare( $candidate, $version, '>' );
			}
		);
		usort( $fixed, 'version_compare' );
		return $fixed ? $fixed[0] : '';
	}

	/**
	 * The version that fixes several vulnerabilities at once.
	 *
	 * @param string[] $fixes Results of fix_for().
	 * @return string Empty when one of them has no known fix.
	 */
	public static function fix_for_all( array $fixes ) {
		if ( ! $fixes || in_array( '', $fixes, true ) ) {
			return '';
		}
		usort( $fixes, 'version_compare' );
		return end( $fixes );
	}
}
