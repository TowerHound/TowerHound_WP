<?php
/**
 * Dates, times and sizes for display.
 *
 * @package TowerHound
 */

namespace TowerHound\Admin;

use TowerHound\Connect\Connection;
use TowerHound\Plugin;
use TowerHound\Support\Schedule;
use TowerHound\Support\Settings;

defined( 'ABSPATH' ) || exit;

/**
 * Formats values in the site's time zone, language and time format.
 */
final class Format {

	/**
	 * Formats a Unix time with a date format, translated and in the site's time zone.
	 *
	 * @param string $format    Date format.
	 * @param int    $timestamp Unix time.
	 * @return string
	 */
	public static function date( $format, $timestamp ) {
		if ( function_exists( 'wp_date' ) ) {
			return (string) wp_date( $format, $timestamp );
		}
		// Before WordPress 5.3 date_i18n() expects the local time as if it were a Unix time.
		return date_i18n( $format, strtotime( get_date_from_gmt( gmdate( 'Y-m-d H:i:s', $timestamp ) ) . ' UTC' ) );
	}

	/**
	 * Time of day in the site's format.
	 *
	 * @param int $timestamp Unix time.
	 * @return string
	 */
	public static function time( $timestamp ) {
		return self::date( (string) get_option( 'time_format', 'g:i a' ), $timestamp );
	}

	/**
	 * Short date such as "Dec 19", with the year when it is not the current one.
	 *
	 * @param int $timestamp Unix time.
	 * @return string
	 */
	public static function day( $timestamp ) {
		$same_year = self::date( 'Y', $timestamp ) === self::date( 'Y', time() );
		/* translators: short date format without and with the year, see https://www.php.net/date. */
		return self::date( $same_year ? _x( 'M j', 'short date', 'towerhound' ) : _x( 'M j, Y', 'short date with year', 'towerhound' ), $timestamp );
	}

	/**
	 * Full date and time such as "Dec 18, 2026 11:20 am".
	 *
	 * @param int $timestamp Unix time.
	 * @return string
	 */
	public static function full( $timestamp ) {
		return self::date( _x( 'M j, Y', 'short date with year', 'towerhound' ), $timestamp ) . ' ' . self::time( $timestamp );
	}

	/**
	 * Days between today and the given time in the site's time zone: 0 today, -1 yesterday, 1 tomorrow.
	 *
	 * @param int $timestamp Unix time.
	 * @return int
	 */
	public static function day_offset( $timestamp ) {
		$day   = strtotime( self::date( 'Y-m-d', $timestamp ) . ' 00:00:00 UTC' );
		$today = strtotime( self::date( 'Y-m-d', time() ) . ' 00:00:00 UTC' );
		return (int) round( ( $day - $today ) / DAY_IN_SECONDS );
	}

	/**
	 * Day and time at the start of a text: "Today, 2:43 pm".
	 *
	 * @param int $timestamp Unix time.
	 * @return string
	 */
	public static function when( $timestamp ) {
		$time = self::time( $timestamp );
		switch ( self::day_offset( $timestamp ) ) {
			case 0:
				/* translators: %s: time of day. */
				return sprintf( __( 'Today, %s', 'towerhound' ), $time );
			case -1:
				/* translators: %s: time of day. */
				return sprintf( __( 'Yesterday, %s', 'towerhound' ), $time );
			default:
				/* translators: 1: short date, 2: time of day. */
				return sprintf( __( '%1$s, %2$s', 'towerhound' ), self::day( $timestamp ), $time );
		}
	}

	/**
	 * Day and time of the next automatic scan inside a sentence: "tomorrow, 2:43 pm".
	 *
	 * @param bool $about Whether to write "tomorrow at about 2:43 pm" instead.
	 * @return string Empty when no automatic scan is planned.
	 */
	public static function next_scan( $about = false ) {
		$timestamp = 'daily' === Settings::get( 'scan_schedule' ) && Connection::can_scan() ? (int) Schedule::next( Plugin::DAILY_HOOK ) : 0;
		if ( 0 === $timestamp ) {
			return '';
		}
		$time = self::time( $timestamp );
		switch ( self::day_offset( $timestamp ) ) {
			case 0:
				/* translators: %s: time of day. */
				return sprintf( $about ? __( 'today at about %s', 'towerhound' ) : __( 'today, %s', 'towerhound' ), $time );
			case 1:
				/* translators: %s: time of day. */
				return sprintf( $about ? __( 'tomorrow at about %s', 'towerhound' ) : __( 'tomorrow, %s', 'towerhound' ), $time );
			default:
				/* translators: 1: short date, 2: time of day. */
				return sprintf( $about ? __( 'on %1$s at about %2$s', 'towerhound' ) : __( '%1$s, %2$s', 'towerhound' ), self::day( $timestamp ), $time );
		}
	}

	/**
	 * Names an earlier scan at the end of a sentence: "yesterday’s scan".
	 *
	 * @param int $timestamp Unix time the scan finished.
	 * @return string
	 */
	public static function scan_name( $timestamp ) {
		switch ( self::day_offset( $timestamp ) ) {
			case 0:
				/* translators: %s: time of day. */
				return sprintf( __( 'today’s scan at %s', 'towerhound' ), self::time( $timestamp ) );
			case -1:
				return __( 'yesterday’s scan', 'towerhound' );
			default:
				/* translators: %s: short date. */
				return sprintf( __( 'the scan on %s', 'towerhound' ), self::day( $timestamp ) );
		}
	}

	/**
	 * Hour label for charts, such as "3 pm" or "15:00", following the site's time format.
	 *
	 * @param int $timestamp Unix time.
	 * @return string
	 */
	public static function hour( $timestamp ) {
		$twelve = (bool) preg_match( '/(?<!\\\\)[aA]/', (string) get_option( 'time_format', 'g:i a' ) );
		return self::date( $twelve ? 'g a' : 'H:i', $timestamp );
	}

	/**
	 * Start of the local hour that began the given number of hours ago.
	 *
	 * @param int $hours Hours.
	 * @return int Unix time.
	 */
	public static function hour_start( $hours ) {
		$now = time();
		return $now - (int) self::date( 'i', $now ) * MINUTE_IN_SECONDS - (int) self::date( 's', $now ) - $hours * HOUR_IN_SECONDS;
	}

	/**
	 * File size.
	 *
	 * @param int $bytes    Bytes.
	 * @param int $decimals Decimals.
	 * @return string
	 */
	public static function size( $bytes, $decimals = 0 ) {
		$text = size_format( $bytes, $bytes < KB_IN_BYTES ? 0 : $decimals );
		return $text ? $text : '0 B';
	}

	/**
	 * Number in the site's language.
	 *
	 * @param int $number Number.
	 * @return string
	 */
	public static function number( $number ) {
		return number_format_i18n( $number );
	}
}
