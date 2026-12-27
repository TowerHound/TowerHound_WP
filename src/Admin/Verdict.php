<?php
/**
 * The one-sentence status of the dashboard.
 *
 * @package TowerHound
 */

namespace TowerHound\Admin;

defined( 'ABSPATH' ) || exit;

/**
 * Decides which message the dashboard opens with.
 *
 * "Nothing needs your attention" is a promise, so it is only given when the most recent scan ran to the end and
 * left nothing open and no installed version has a known vulnerability.
 */
final class Verdict {

	const HIGH       = 'high';      // Open findings that need a review now.
	const VULNERABLE = 'vulnerable'; // Installed versions with a known vulnerability.
	const NEVER      = 'never';     // No scan has completed yet.
	const FIRST_RUN  = 'first_run'; // The first scan is running.
	const FAILED     = 'failed';    // The most recent scan failed.
	const STOPPED    = 'stopped';   // The most recent scan was stopped by someone.
	const CHECK      = 'check';     // Only findings that can wait.
	const CLEAR      = 'clear';     // Nothing open.

	/**
	 * Picks the message.
	 *
	 * @param int    $high        Open findings of high severity.
	 * @param int    $other       Other open findings.
	 * @param bool   $completed   Whether any scan has completed.
	 * @param string $last_status Status of the most recent scan that is not running, empty for none.
	 * @param bool   $running     Whether a scan is running.
	 * @param int    $vulnerable  Installed plugins, themes and WordPress with a known vulnerability.
	 * @return string Class constant.
	 */
	public static function decide( $high, $other, $completed, $last_status, $running, $vulnerable = 0 ) {
		if ( $high > 0 ) {
			return self::HIGH;
		}
		if ( $vulnerable > 0 ) {
			return self::VULNERABLE;
		}
		if ( ! $completed && $running ) {
			return self::FIRST_RUN;
		}
		if ( 'failed' === $last_status ) {
			return self::FAILED;
		}
		if ( ! $completed ) {
			return self::NEVER;
		}
		if ( 'completed' !== $last_status ) {
			return self::STOPPED;
		}
		return $other > 0 ? self::CHECK : self::CLEAR;
	}
}
