<?php
/**
 * WP-CLI commands.
 *
 * @package TowerHound
 */

namespace TowerHound\Cli;

use TowerHound\Connect\Connection;
use TowerHound\Connect\CountryUpdates;
use TowerHound\Connect\IpUpdates;
use TowerHound\Connect\KnownUpdates;
use TowerHound\Connect\RuleUpdates;
use TowerHound\Early\Setup;
use TowerHound\Firewall\CountryList;
use TowerHound\Firewall\IpList;
use TowerHound\Firewall\Log;
use TowerHound\Firewall\RuleSet;
use TowerHound\Login\TwoFactor;
use TowerHound\Scanner\Findings;
use TowerHound\Scanner\ScanRunner;
use TowerHound\Scanner\Scans;
use TowerHound\Support\Settings;
use TowerHound\Vulnerabilities\KnownList;
use TowerHound\Vulnerabilities\Warnings;

defined( 'ABSPATH' ) || exit;

/**
 * Runs TowerHound scans and shows the site status.
 */
final class Command {

	/**
	 * Runs a full scan in the foreground and prints a summary.
	 *
	 * ## EXAMPLES
	 *
	 *     wp towerhound scan
	 *
	 * @param array $args       Positional arguments.
	 * @param array $assoc_args Named arguments.
	 */
	public function scan( $args, $assoc_args ) { // phpcs:ignore Generic.CodeAnalysis.UnusedFunctionParameter.FoundAfterLastUsed -- WP-CLI signature.
		$scan = ScanRunner::start( 'cli' );
		if ( ! $scan ) {
			\WP_CLI::error( 'Scans need a free TowerHound key. Open TowerHound in the WordPress admin to connect this site.' );
		}
		\WP_CLI::log( sprintf( 'Scan #%d started.', $scan['id'] ) );
		while ( $scan && 'running' === $scan['status'] ) {
			$scan = ScanRunner::tick( 30 );
			if ( $scan && 'running' === $scan['status'] ) {
				\WP_CLI::log( sprintf( 'Stage %s: %d files indexed, %d files scanned.', $scan['stage'], $scan['files_indexed'], $scan['files_scanned'] ) );
			}
		}
		if ( ! $scan || 'completed' !== $scan['status'] ) {
			\WP_CLI::error( sprintf( 'Scan ended with status "%s".', $scan ? $scan['status'] : 'unknown' ) );
		}
		\WP_CLI::success(
			sprintf(
				'Scan #%d completed: %d files indexed, %d scanned, %d added, %d modified, %d deleted, %d new findings.',
				$scan['id'],
				$scan['files_indexed'],
				$scan['files_scanned'],
				$scan['files_added'],
				$scan['files_modified'],
				$scan['files_deleted'],
				$scan['findings_new']
			)
		);
		if ( '' !== (string) $scan['notes'] ) {
			\WP_CLI::warning( $scan['notes'] );
		}
	}

	/**
	 * Shows the last scan, open findings and firewall activity.
	 *
	 * ## EXAMPLES
	 *
	 *     wp towerhound status
	 *
	 * @param array $args       Positional arguments.
	 * @param array $assoc_args Named arguments.
	 */
	public function status( $args, $assoc_args ) { // phpcs:ignore Generic.CodeAnalysis.UnusedFunctionParameter.FoundAfterLastUsed -- WP-CLI signature.
		$states = array(
			Connection::NONE    => 'not connected, scans do not start',
			Connection::PENDING => 'waiting for the confirmation by email',
			Connection::ACTIVE  => 'connected',
		);
		\WP_CLI::log( sprintf( 'Connection: %s.', $states[ Connection::get()['state'] ] ) );
		$engine  = ScanRunner::engine();
		$problem = RuleUpdates::state()['problem'];
		\WP_CLI::log( sprintf( 'Signatures: set %s with %d signatures%s.', $engine->version(), $engine->count(), '' === $problem ? '' : ', last update failed (' . $problem . ')' ) );
		$rules = RuleSet::active();
		\WP_CLI::log( sprintf( 'Firewall rules: %s with %d rules.', 0 === $rules['version'] ? 'built-in set' : 'set ' . $rules['version'], count( $rules['rules'] ) ) );
		$weakened = array(
			'off'      => 'turned off',
			'log'      => 'only records, does not block',
			'unusable' => 'cannot be used on this site',
		);
		foreach ( RuleSet::weakened() as $id => $state ) {
			\WP_CLI::log( sprintf( '  %s: %s', $id, $weakened[ $state ] ) );
		}
		if ( Settings::get( 'ip_list_enabled' ) ) {
			\WP_CLI::log( 'Known bad addresses: ' . self::list_state( IpList::head(), IpUpdates::state(), IpList::counted() ) );
		}
		if ( '' !== Settings::get( 'country_scope' ) ) {
			$countries = (array) Settings::get( 'country_list' );
			\WP_CLI::log( sprintf( 'Blocked countries (%s): %s.', 'login' === Settings::get( 'country_scope' ) ? 'login only' : 'whole site', $countries ? implode( ', ', $countries ) : 'none selected' ) );
			\WP_CLI::log( 'Country data: ' . self::list_state( CountryList::head(), CountryUpdates::state(), CountryList::counted() ) );
		}
		Warnings::refresh();
		$head    = KnownList::head();
		$problem = KnownUpdates::state()['problem'];
		\WP_CLI::log( sprintf( 'Known vulnerabilities: %s%s.', $head ? 'list ' . $head['version'] . ', ' . $head['copyright'] : 'no list yet', '' === $problem ? '' : ' Last update failed (' . $problem . ')' ) );
		foreach ( Warnings::all() as $item ) {
			\WP_CLI::log( sprintf( '  %s %s: %d known, %s', $item['name'], $item['version'], count( $item['records'] ), '' === $item['fix'] ? 'not all of them fixed' : 'fixed in ' . $item['fix'] ) );
			foreach ( $item['records'] as $record ) {
				\WP_CLI::log( sprintf( '    %s %s', $record['title'], $head['record_url'] . $record['id'] ) );
			}
		}
		$last = Scans::latest();
		if ( $last ) {
			\WP_CLI::log( sprintf( 'Last scan: #%d %s, started %s UTC.', $last['id'], $last['status'], gmdate( 'Y-m-d H:i:s', $last['started_at'] ) ) );
		} else {
			\WP_CLI::log( 'Last scan: none.' );
		}
		foreach ( Findings::by_severity() as $severity => $count ) {
			\WP_CLI::log( sprintf( 'Open findings (%s): %d', $severity, $count ) );
		}
		Setup::collect();
		\WP_CLI::log( sprintf( 'Firewall log entries in the last 24 hours: %d', Log::count( time() - DAY_IN_SECONDS ) ) );
	}

	/**
	 * Lists open findings.
	 *
	 * ## OPTIONS
	 *
	 * [--format=<format>]
	 * : table, csv or json.
	 * ---
	 * default: table
	 * ---
	 *
	 * @subcommand findings
	 *
	 * @param array $args       Positional arguments.
	 * @param array $assoc_args Named arguments.
	 */
	public function findings( $args, $assoc_args ) {
		$rows = Findings::query( 'open', 1000, 0 );
		$out  = array();
		foreach ( $rows as $row ) {
			$out[] = array(
				'severity' => $row['severity'],
				'rule'     => $row['rule_id'],
				'path'     => $row['path'],
				'line'     => $row['line'],
			);
		}
		\WP_CLI\Utils\format_items( isset( $assoc_args['format'] ) ? $assoc_args['format'] : 'table', $out, array( 'severity', 'rule', 'path', 'line' ) );
	}

	/**
	 * Shows whether a user has two-factor login, or resets it when they lost their phone and their backup codes.
	 *
	 * After a reset the password alone is enough, until the user sets it up again. If their role requires it, they have to do so
	 * after the next login.
	 *
	 * ## OPTIONS
	 *
	 * <action>
	 * : What to do.
	 * ---
	 * options:
	 *   - status
	 *   - reset
	 * ---
	 *
	 * <user>
	 * : User name, email address or ID.
	 *
	 * ## EXAMPLES
	 *
	 *     wp towerhound two-factor status anna
	 *     wp towerhound two-factor reset anna
	 *
	 * @subcommand two-factor
	 *
	 * @param array $args       Positional arguments.
	 * @param array $assoc_args Named arguments.
	 */
	public function two_factor( $args, $assoc_args ) { // phpcs:ignore Generic.CodeAnalysis.UnusedFunctionParameter.FoundAfterLastUsed -- WP-CLI signature.
		list( $action, $name ) = $args;
		$user                  = get_user_by( 'login', $name );
		$user                  = $user ? $user : get_user_by( 'email', $name );
		$user                  = $user || ! ctype_digit( $name ) ? $user : get_user_by( 'id', (int) $name );
		if ( ! $user ) {
			\WP_CLI::error( sprintf( 'There is no user "%s".', $name ) );
		}
		$since = TwoFactor::since( $user->ID );
		if ( 'reset' === $action && $since > 0 ) {
			TwoFactor::reset( $user->ID );
			\WP_CLI::success( sprintf( 'Two-factor login of %s was reset.', $user->user_login ) );
			return;
		}
		if ( ! TwoFactor::is_active() ) {
			\WP_CLI::warning( 'Two-factor login is suspended for everybody by TOWERHOUND_DISABLE_TWO_FACTOR in wp-config.php.' );
		}
		\WP_CLI::log( $since > 0 ? sprintf( '%s has two-factor login since %s UTC, %d backup codes left.', $user->user_login, gmdate( 'Y-m-d H:i:s', $since ), TwoFactor::backup_codes_left( $user->ID ) ) : sprintf( '%s does not have two-factor login%s.', $user->user_login, TwoFactor::is_required( $user ) ? ', but the role requires it' : '' ) );
	}

	/**
	 * Describes a list of TowerHound.
	 *
	 * @param array|null $head    See SignedList::head().
	 * @param array      $state   See SignedListUpdates::state().
	 * @param int        $refused Requests that were refused because of it.
	 * @return string
	 */
	private static function list_state( $head, array $state, $refused ) {
		$text = $head ? sprintf( 'list %d of %s UTC with %d entries%s, %d requests refused in the last %d days', $head['version'], gmdate( 'Y-m-d H:i:s', $head['issued_at'] ), $head['ipv4'] + $head['ipv6'], IpList::is_recent( $head ) ? '' : ', too old to be used', $refused, IpList::DAYS ) : 'no list yet';
		return $text . ( $state['included'] ? '' : ', not part of the plan' ) . ( '' === $state['problem'] ? '' : ', last update failed (' . $state['problem'] . ')' ) . '.';
	}
}
