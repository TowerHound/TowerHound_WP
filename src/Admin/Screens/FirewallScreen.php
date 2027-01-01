<?php
/**
 * Firewall tab.
 *
 * @package TowerHound
 */

namespace TowerHound\Admin\Screens;

use TowerHound\Admin\AdminPage;
use TowerHound\Admin\Format;
use TowerHound\Admin\Labels;
use TowerHound\Admin\Ui;
use TowerHound\Connect\Connection;
use TowerHound\Connect\IpUpdates;
use TowerHound\Connect\Trust;
use TowerHound\Firewall\Blocks;
use TowerHound\Firewall\Exceptions;
use TowerHound\Firewall\IpList;
use TowerHound\Firewall\Log;
use TowerHound\Firewall\RateLimit;
use TowerHound\Firewall\RuleSet;
use TowerHound\Login\LoginGuard;
use TowerHound\Support\Cloudflare;
use TowerHound\Support\Ip;
use TowerHound\Support\Network;
use TowerHound\Support\Settings;

defined( 'ABSPATH' ) || exit;

/**
 * The firewall log and lockouts, and the settings of both.
 */
final class FirewallScreen {

	const ROWS = 6;
	const MORE = 25;

	/** Kinds of requests in the log that were let through, see Log::KINDS. */
	const LET_THROUGH = array( 'log_only', 'recorded' );

	/**
	 * Prints the tab.
	 */
	public static function render() {
		$views   = array(
			''           => __( 'Activity', 'towerhound' ),
			'live'       => __( 'Live traffic', 'towerhound' ),
			'blocked'    => __( 'Blocked addresses', 'towerhound' ),
			'exceptions' => __( 'Exceptions', 'towerhound' ),
			'two-factor' => __( 'Two-factor login', 'towerhound' ),
			'settings'   => __( 'Firewall settings', 'towerhound' ),
		);
		$current = AdminPage::arg( 'view' );
		$current = isset( $views[ $current ] ) ? $current : '';

		echo '<div class="th-page-head"><div><h1 class="th-h1-page">' . esc_html__( 'Firewall', 'towerhound' ) . '</h1><p class="th-muted">' . esc_html( 'live' === $current ? __( 'Requests that reach WordPress, as they arrive.', 'towerhound' ) : __( 'Requests and logins TowerHound stopped before they reached WordPress.', 'towerhound' ) ) . '</p></div></div>';
		echo '<nav class="th-subnav" aria-label="' . esc_attr__( 'Firewall', 'towerhound' ) . '">';
		foreach ( $views as $view => $label ) {
			echo '<a href="' . esc_url( AdminPage::url( 'firewall', array( 'view' => $view ) ) ) . '"' . ( $view === $current ? ' aria-current="page"' : '' ) . '>' . esc_html( $label ) . '</a>';
		}
		echo '</nav>';

		if ( defined( 'TOWERHOUND_DISABLE_FIREWALL' ) && TOWERHOUND_DISABLE_FIREWALL ) {
			Ui::note( 'medium', __( 'The firewall is disabled by the TOWERHOUND_DISABLE_FIREWALL constant in wp-config.php. Blocked addresses are not refused either.', 'towerhound' ) );
		}
		if ( defined( 'TOWERHOUND_DISABLE_LOGIN_GUARD' ) && TOWERHOUND_DISABLE_LOGIN_GUARD ) {
			Ui::note( 'medium', __( 'Login protection is disabled by the TOWERHOUND_DISABLE_LOGIN_GUARD constant in wp-config.php.', 'towerhound' ) );
		}

		if ( 'settings' !== $current && Settings::firewall_log_only() ) {
			echo '<div class="th-note" id="th-log-only">';
			Ui::icon( 'medium', 20 );
			echo '<p>' . esc_html__( 'The firewall is in log only mode. Attacks, requests over the limit and known bad addresses are recorded, but not stopped.', 'towerhound' ) . ' <a class="th-link" href="' . esc_url( AdminPage::url( 'firewall', array( 'view' => 'settings' ) ) . '#th-firewall_log_only' ) . '">' . esc_html__( 'Change', 'towerhound' ) . '</a></p></div>';
		}
		self::source_problem( 'settings' === $current );
		if ( '' === $current || 'settings' === $current ) {
			self::weakened_rules();
		}

		switch ( $current ) {
			case 'live':
				TrafficScreen::render();
				break;
			case 'blocked':
				BlocksScreen::render();
				break;
			case 'exceptions':
				ExceptionsScreen::render();
				break;
			case 'two-factor':
				TwoFactorScreen::render();
				break;
			case 'settings':
				self::settings();
				break;
			default:
				self::numbers();
				self::requests();
				self::lockouts();
		}
	}

	/**
	 * Warns when the addresses of visitors are probably not right. Blocking would then hit the wrong people.
	 *
	 * @param bool $is_settings Whether the setting is on the current view.
	 */
	private static function source_problem( $is_settings ) {
		$problem = BlocksScreen::source_problem();
		if ( '' === $problem ) {
			return;
		}
		echo '<div class="th-note" id="th-source-problem">';
		Ui::icon( 'medium', 20 );
		echo '<p>' . esc_html( $problem ) . ' ';
		if ( $is_settings ) {
			echo esc_html__( 'Check “Where to read the visitor’s IP” below.', 'towerhound' );
		} else {
			echo '<a class="th-link" href="' . esc_url( AdminPage::url( 'firewall', array( 'view' => 'settings' ) ) . '#th-ip_source' ) . '">' . esc_html__( 'Change where the address is read', 'towerhound' ) . '</a>';
		}
		echo '</p></div>';
	}

	/**
	 * Lists the rules that a rule set from TowerHound turned off or lets only record, and those that cannot be used here.
	 */
	private static function weakened_rules() {
		$rules = RuleSet::weakened();
		if ( ! $rules ) {
			return;
		}
		echo '<div class="th-note" id="th-weakened-rules">';
		Ui::icon( 'info', 20 );
		echo '<div><p>';
		/* translators: 1: version of the rule set, 2: number of rules. */
		echo esc_html( sprintf( _n( 'With rule set %1$s from TowerHound, %2$s firewall rule does not block:', 'With rule set %1$s from TowerHound, %2$s firewall rules do not block:', count( $rules ), 'towerhound' ), RuleSet::active()['version'], Format::number( count( $rules ) ) ) );
		echo '</p><ul>';
		foreach ( $rules as $id => $state ) {
			echo '<li>' . esc_html( Labels::firewall_rule( $id ) ) . ' <span class="th-mono">' . esc_html( $id ) . '</span>: ' . esc_html( Labels::weakened_rule( $state ) ) . '</li>';
		}
		echo '</ul></div></div>';
	}

	/**
	 * Prints how many rules do not block, with a link to the list.
	 */
	public static function weakened_rules_note() {
		$count = count( RuleSet::weakened() );
		if ( $count > 0 ) {
			echo '<p class="th-muted"><b>' . esc_html( Format::number( $count ) ) . '</b> ' . esc_html( _n( 'firewall rule does not block', 'firewall rules do not block', $count, 'towerhound' ) ) . '. <a class="th-link" href="' . esc_url( AdminPage::url( 'firewall' ) . '#th-weakened-rules' ) . '">' . esc_html__( 'Show', 'towerhound' ) . '</a></p>';
		}
	}

	/**
	 * Which rules the firewall uses.
	 *
	 * @return string
	 */
	private static function rules_in_use() {
		$active = RuleSet::active();
		$count  = count( $active['rules'] );
		if ( 0 === $active['version'] ) {
			/* translators: %s: number of rules. */
			return sprintf( _n( 'It uses the %s rule that comes with the plugin.', 'It uses the %s rules that come with the plugin.', $count, 'towerhound' ), Format::number( $count ) );
		}
		/* translators: 1: version of the rule set, 2: number of rules. */
		return sprintf( _n( 'It uses rule set %1$s from TowerHound with %2$s rule.', 'It uses rule set %1$s from TowerHound with %2$s rules.', $count, 'towerhound' ), $active['version'], Format::number( $count ) );
	}

	/**
	 * Prints the hourly chart and the attack types.
	 */
	private static function numbers() {
		$since = Format::hour_start( 23 );
		$bars  = Log::hourly( $since, 24 );
		$total = array_sum( $bars );
		$types = Log::by_category( $since );

		echo '<div class="th-grid"><div class="th-col-7"><section class="th-card th-stack th-stack-20"><p class="th-big"><b>' . esc_html( Format::number( $total ) ) . '</b> ' . esc_html( _n( 'request blocked in the last 24 hours', 'requests blocked in the last 24 hours', $total, 'towerhound' ) ) . '</p>';
		Ui::hourly_chart( $bars, $since, 96 );
		self::log_only_note( $since );
		echo '</section></div><div class="th-col-5"><section class="th-card th-stack th-stack-16"><h2 class="th-h3">' . esc_html__( 'What was blocked', 'towerhound' ) . '</h2>';
		if ( empty( $types ) ) {
			echo '<p class="th-muted">' . esc_html__( 'Nothing in the last 24 hours. Attack types are listed here when something is blocked.', 'towerhound' ) . '</p>';
		} else {
			echo '<ul class="th-types">';
			foreach ( $types as $type => $count ) {
				echo '<li><span>' . esc_html( Labels::firewall_category( $type ) ) . '</span><span class="th-type-bar" aria-hidden="true"><span style="width:' . (int) max( 2, round( 100 * $count / max( $types ) ) ) . '%"></span></span><b>' . esc_html( Format::number( $count ) ) . '</b></li>';
			}
			echo '</ul>';
		}
		echo '</section></div></div>';
	}

	/**
	 * Prints how many requests were let through in log only mode. They are not part of the chart.
	 *
	 * @param int $since Unix time.
	 */
	public static function log_only_note( $since ) {
		$count = Log::count_log_only( $since );
		if ( $count > 0 || Settings::firewall_log_only() ) {
			echo '<p class="th-muted"><b>' . esc_html( Format::number( $count ) ) . '</b> ' . esc_html( _n( 'request would have been blocked (log only mode)', 'requests would have been blocked (log only mode)', $count, 'towerhound' ) ) . '</p>';
		}
	}

	/**
	 * Prints the filter of the log. It is only there when the log has requests that were let through.
	 *
	 * @param string   $current Selected kind, see Log::KINDS.
	 * @param string   $search  Search.
	 * @param string[] $through Kinds of such requests that the log has.
	 */
	private static function filter( $current, $search, array $through ) {
		$kinds = array(
			''         => __( 'All', 'towerhound' ),
			'blocked'  => __( 'Blocked', 'towerhound' ),
			'log_only' => __( 'Would have been blocked', 'towerhound' ),
			'recorded' => __( 'Recorded only', 'towerhound' ),
		);
		echo '<nav class="th-chips th-log-filter" aria-label="' . esc_attr__( 'Filter the log', 'towerhound' ) . '">';
		foreach ( $kinds as $kind => $label ) {
			if ( in_array( $kind, self::LET_THROUGH, true ) && $kind !== $current && ! in_array( $kind, $through, true ) ) {
				continue;
			}
			$args = array(
				's'   => $search,
				'log' => $kind,
			);
			Ui::chip( AdminPage::url( 'firewall', $args ), $label, Log::count_requests( $search, $kind ), $kind === $current );
		}
		echo '</nav>';
	}

	/**
	 * Prints the firewall log. Everything in these rows was sent by the client.
	 */
	private static function requests() {
		$search = AdminPage::arg( 's' );
		$show   = AdminPage::int_arg( 'show', self::ROWS );
		$filter = AdminPage::arg( 'log' );
		$filter = isset( Log::KINDS[ $filter ] ) ? $filter : '';
		$total  = Log::count_requests( $search, $filter );
		$rows   = Log::requests( $show, $search, $filter );
		$any    = $total > 0 || '' !== $search;

		echo '<section class="th-card th-card-list" id="th-requests"><div class="th-list-head"><h2 class="th-h3">' . esc_html__( 'Firewall log', 'towerhound' ) . '</h2>';
		if ( $any ) {
			$args = array(
				'tab' => 'firewall',
				'log' => $filter,
			);
			Ui::search( 'th-search', __( 'Search by IP or address', 'towerhound' ), $search, $args );
		}
		echo '</div>';
		$through = array_filter(
			self::LET_THROUGH,
			function ( $kind ) {
				return Log::count_requests( '', $kind ) > 0;
			}
		);
		if ( '' !== $filter || $through ) {
			self::filter( $filter, $search, $through );
		}

		if ( empty( $rows ) ) {
			if ( '' !== $search ) {
				Ui::nothing( __( 'No requests match', 'towerhound' ), __( 'Try part of an IP address or of a page address.', 'towerhound' ) );
			} elseif ( '' !== $filter ) {
				Ui::nothing( __( 'No requests of this kind', 'towerhound' ) );
			} elseif ( Settings::firewall_log_only() ) {
				Ui::nothing( __( 'Nothing recorded yet', 'towerhound' ), __( 'Requests that the firewall would stop are listed here with the time, the address and the reason.', 'towerhound' ) );
			} elseif ( Settings::firewall_active() ) {
				Ui::nothing( __( 'No blocked requests yet', 'towerhound' ), __( 'The firewall is on. Requests it stops are listed here with the time, the address and the reason.', 'towerhound' ) );
			} else {
				Ui::nothing( __( 'The request firewall is off', 'towerhound' ), __( 'Switch it on under Firewall settings to block injection attempts.', 'towerhound' ) );
			}
			echo '</section>';
			return;
		}

		$allowed    = (array) Settings::get( 'allowlist_ips' );
		$exceptions = Exceptions::all();
		echo '<table class="th-table th-table-requests"><thead><tr><th scope="col">' . esc_html__( 'Time', 'towerhound' ) . '</th><th scope="col">' . esc_html__( 'IP address', 'towerhound' ) . '</th><th scope="col">' . esc_html__( 'Reason', 'towerhound' ) . '</th><th scope="col">' . esc_html__( 'Request', 'towerhound' ) . '</th><th scope="col"><span class="screen-reader-text">' . esc_html__( 'Action', 'towerhound' ) . '</span></th></tr></thead><tbody>';
		foreach ( $rows as $row ) {
			$time = (int) $row['created_at'];
			echo '<tr><td class="th-date"><time title="' . esc_attr( Format::full( $time ) ) . '">' . esc_html( 0 === Format::day_offset( $time ) ? Format::time( $time ) : Format::when( $time ) ) . '</time></td>';
			echo '<td><span class="th-mono">' . esc_html( $row['ip'] ) . '</span></td><td>';
			self::reason( $row );
			echo '</td><td><span class="th-mono th-mono-muted">' . esc_html( trim( $row['method'] . ' ' . $row['uri'] ) ) . '</span></td><td class="th-end"><div class="th-row-actions">';
			ExceptionsScreen::button( $row, $exceptions );
			BlocksScreen::button( $row['ip'], '' );
			if ( ! Ip::is_inside( $row['ip'], $allowed ) && '' === Blocks::find( $row['ip'] ) ) {
				Ui::form( 'allow_ip', 'towerhound_allow_' . $row['ip'], array( 'ip' => $row['ip'] ) );
				/* translators: %s: IP address. */
				echo '<button type="submit" class="th-btn th-btn-small" data-th-confirm="' . esc_attr( sprintf( __( 'Allow %s?', 'towerhound' ), $row['ip'] ) ) . '" data-th-confirm-text="' . esc_attr__( 'TowerHound will never block or lock out this address again, whatever it sends. Only allow addresses you know. You can remove it under Firewall settings.', 'towerhound' ) . '" data-th-confirm-ok="' . esc_attr__( 'Allow this IP', 'towerhound' ) . '">' . esc_html__( 'Allow this IP', 'towerhound' ) . '</button></form>';
			}
			echo '</div></td></tr>';
		}
		echo '</tbody></table>';

		$days = (int) Settings::get( 'log_retention_days' );
		/* translators: 1: number of rows shown, 2: number of all rows. */
		$text = sprintf( __( 'Showing %1$s of %2$s.', 'towerhound' ), Format::number( count( $rows ) ), Format::number( $total ) );
		/* translators: %s: number of days. */
		$text .= ' ' . sprintf( _n( 'Entries are kept for %s day.', 'Entries are kept for %s days.', $days, 'towerhound' ), Format::number( $days ) );
		$text .= ' ' . __( 'A blocked or limited address gets at most one entry per minute, a known bad address or one from a blocked country one per hour. Blocked countries get at most 20 entries per hour.', 'towerhound' );
		echo '<div class="th-list-foot"><p>' . esc_html( $text ) . '</p><div class="th-actions">';
		Ui::form( 'clear_log', 'towerhound_clear_log' );
		echo '<button type="submit" class="th-btn th-btn-small th-btn-plain" data-th-confirm="' . esc_attr__( 'Clear the firewall log?', 'towerhound' ) . '" data-th-confirm-text="' . esc_attr__( 'This empties the log and the chart. Exceptions stay. It cannot be undone.', 'towerhound' ) . '" data-th-confirm-ok="' . esc_attr__( 'Clear log', 'towerhound' ) . '">' . esc_html__( 'Clear log', 'towerhound' ) . '</button></form>';
		if ( $total > $show ) {
			$url = AdminPage::url(
				'firewall',
				array(
					's'    => $search,
					'log'  => $filter,
					'show' => $show + self::MORE,
				)
			);
			echo '<a class="th-btn th-btn-small" data-th-nav href="' . esc_url( $url ) . '">' . esc_html__( 'Show more', 'towerhound' ) . '</a>';
		}
		echo '</div></div></section>';
	}

	/**
	 * Prints why a request was blocked or recorded. The details open on click.
	 *
	 * @param array $row Log entry.
	 */
	private static function reason( array $row ) {
		$details = array_filter(
			array(
				__( 'Rule', 'towerhound' )     => Labels::firewall_rule_with_id( (string) $row['rule_id'] ),
				__( 'Found in', 'towerhound' ) => (string) $row['location'],
				__( 'Target', 'towerhound' )   => Labels::target( (string) $row['target'] ),
				__( 'Match', 'towerhound' )    => (string) $row['excerpt'],
				__( 'Browser', 'towerhound' )  => (string) $row['user_agent'],
			),
			'strlen'
		);
		echo '<details class="th-reason" id="' . esc_attr( 'th-request-' . $row['id'] ) . '"><summary>' . esc_html( Labels::firewall_category( $row['category'] ) );
		Ui::icon( 'down', 14 );
		echo '</summary><dl>';
		foreach ( $details as $name => $value ) {
			echo '<dt>' . esc_html( $name ) . '</dt><dd>' . esc_html( $value ) . '</dd>';
		}
		echo '</dl></details>';
		if ( Log::RECORDED === (int) $row['log_only'] ) {
			Ui::pill( 'info', __( 'Recorded only', 'towerhound' ) );
		} elseif ( $row['log_only'] ) {
			Ui::pill( 'info', __( 'Would have been blocked', 'towerhound' ) );
		}
	}

	/**
	 * Prints the addresses that are locked out.
	 */
	private static function lockouts() {
		$rows  = LoginGuard::active_lockouts();
		$s     = Settings::all();
		$limit = AdminPage::url( 'firewall', array( 'view' => 'settings' ) ) . '#th-login_max_attempts';

		if ( empty( $rows ) ) {
			if ( Settings::login_guard_active() ) {
				$title = __( 'No one is locked out', 'towerhound' );
				/* translators: 1: number of failed logins, 2: minutes in which they happen, 3: minutes of the lockout. */
				$text = sprintf( __( 'After %1$s failed logins in %2$s minutes an address is locked out for %3$s minutes and listed here.', 'towerhound' ), Format::number( $s['login_max_attempts'] ), Format::number( $s['login_window_minutes'] ), Format::number( $s['login_lockout_minutes'] ) );
			} else {
				$title = __( 'Login protection is off', 'towerhound' );
				$text  = __( 'Failed logins are not limited. Switch it on under Firewall settings.', 'towerhound' );
			}
			echo '<section class="th-card th-line th-line-20" id="th-lockouts">';
			Ui::icon( 'login', 22 );
			echo '<div><h2 class="th-h4">' . esc_html( $title ) . '</h2><p class="th-muted">' . esc_html( $text ) . '</p></div><a class="th-link" href="' . esc_url( $limit ) . '">' . esc_html__( 'Change limits', 'towerhound' ) . '</a></section>';
			return;
		}

		echo '<section class="th-card th-card-list" id="th-lockouts"><div class="th-list-head"><h2 class="th-h3">' . esc_html__( 'Locked out addresses', 'towerhound' ) . '</h2><a class="th-link" href="' . esc_url( $limit ) . '">' . esc_html__( 'Change limits', 'towerhound' ) . '</a></div>';
		echo '<table class="th-table th-table-lockouts"><thead><tr><th scope="col">' . esc_html__( 'IP address', 'towerhound' ) . '</th><th scope="col">' . esc_html__( 'Failed logins', 'towerhound' ) . '</th><th scope="col">' . esc_html__( 'Locked until', 'towerhound' ) . '</th><th scope="col"><span class="screen-reader-text">' . esc_html__( 'Action', 'towerhound' ) . '</span></th></tr></thead><tbody>';
		foreach ( $rows as $row ) {
			echo '<tr><td><span class="th-mono">' . esc_html( $row['ip'] ) . '</span></td><td>' . esc_html( Format::number( (int) $row['attempts'] ) ) . '</td><td>' . esc_html( Format::when( (int) $row['locked_until'] ) ) . '</td><td class="th-end">';
			Ui::form( 'unlock', 'towerhound_unlock_' . $row['id'], array( 'id' => $row['id'] ) );
			echo '<button type="submit" class="th-btn th-btn-small">' . esc_html__( 'Unlock', 'towerhound' ) . '<span class="screen-reader-text"> ' . esc_html( $row['ip'] ) . '</span></button></form></td></tr>';
		}
		echo '</tbody></table></section>';
	}

	/**
	 * Prints the firewall settings.
	 */
	private static function settings() {
		$s    = Settings::all();
		$asks = self::confirm_rate_limit();
		Ui::form( 'save_settings', 'towerhound_settings', array( 'section' => 'firewall' ), 'th-form' );
		// The Enter key uses the first button of a form. Without this one it would be "Add my address".
		echo '<button type="submit" hidden' . $asks . '></button>'; // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- escaped in confirm_rate_limit().

		echo '<section class="th-card th-settings"><h2 class="th-h2">' . esc_html__( 'Requests', 'towerhound' ) . '</h2>';
		$help = Network::is_on()
			? __( 'Stops requests that contain SQL injection, cross-site scripting, path traversal or code injection. Logged-in network administrators are never blocked. Here and below, administrators and editors of a single site count as visitors.', 'towerhound' )
			: __( 'Stops requests that contain SQL injection, cross-site scripting, path traversal or code injection. Logged-in administrators and editors are never blocked.', 'towerhound' );
		Ui::row( 'firewall_enabled', __( 'Request firewall', 'towerhound' ), $help . ' ' . self::rules_in_use(), false );
		Ui::toggle( 'firewall_enabled', $s['firewall_enabled'] );
		Ui::row_end();
		Ui::row( 'firewall_log_only', __( 'Log only', 'towerhound' ), __( 'Lets requests that look like an attack, are over the request limit or come from a known bad address or a blocked country through and lists them under Activity as “Would have been blocked”. Use it to try out the firewall, then switch it off again. Addresses you blocked and login lockouts stay in force.', 'towerhound' ), false );
		Ui::toggle( 'firewall_log_only', $s['firewall_log_only'] );
		Ui::row_end();
		self::ip_list( $s['ip_list_enabled'] );
		CountryScreen::render();
		$help = __( 'Makes an address wait when it sends too many requests. Logged-in administrators, always allowed addresses and the site itself are not limited. Only requests that reach WordPress are counted, not pages that come from a page cache or a CDN and not files that the web server sends by itself.', 'towerhound' );
		if ( ! wp_using_ext_object_cache() ) {
			$help .= ' ' . __( 'Your site has no persistent object cache, so each counted request writes to the database once.', 'towerhound' );
		}
		Ui::row( 'rate_limit_enabled', __( 'Request limit', 'towerhound' ), $help, false );
		Ui::toggle( 'rate_limit_enabled', $s['rate_limit_enabled'] );
		self::rate_limit_problem();
		Ui::row_end();
		Ui::row( 'rate_limit_requests', __( 'Requests allowed per minute', 'towerhound' ), __( 'From one address. Opening one page can cause several requests, and visitors in the same office share an address.', 'towerhound' ) );
		echo '<div class="th-inline">';
		Ui::number( 'rate_limit_requests', $s['rate_limit_requests'], 30, 100000, __( 'Requests allowed per minute', 'towerhound' ) );
		echo '<span>' . esc_html__( 'requests', 'towerhound' ) . '</span></div>';
		Ui::row_end();
		Ui::row( 'rate_limit_minutes', __( 'Waiting time', 'towerhound' ), __( 'How long an address over the limit is refused.', 'towerhound' ) );
		echo '<div class="th-inline">';
		Ui::number( 'rate_limit_minutes', $s['rate_limit_minutes'], 1, 1440, __( 'Waiting time in minutes', 'towerhound' ) );
		echo '<span>' . esc_html__( 'minutes', 'towerhound' ) . '</span></div>';
		Ui::row_end();
		echo '</section>';

		echo '<section class="th-card th-settings"><h2 class="th-h2">' . esc_html__( 'Logins', 'towerhound' ) . '</h2>';
		Ui::row( 'login_guard_enabled', __( 'Login protection', 'towerhound' ), __( 'Covers the login form, XML-RPC and application passwords.', 'towerhound' ), false );
		Ui::toggle( 'login_guard_enabled', $s['login_guard_enabled'] );
		Ui::row_end();
		Ui::row( 'login_max_attempts', __( 'Failed attempts allowed', 'towerhound' ), __( 'Count of wrong passwords from one address before it is locked out.', 'towerhound' ) );
		echo '<div class="th-inline">';
		Ui::number( 'login_max_attempts', $s['login_max_attempts'], 2, 100, __( 'Failed attempts allowed', 'towerhound' ) );
		echo '<span>' . esc_html_x( 'in', 'attempts in minutes', 'towerhound' ) . '</span>';
		Ui::number( 'login_window_minutes', $s['login_window_minutes'], 1, 1440, __( 'Minutes in which the attempts are counted', 'towerhound' ) );
		echo '<span>' . esc_html__( 'minutes', 'towerhound' ) . '</span></div>';
		Ui::row_end();
		Ui::row( 'login_lockout_minutes', __( 'Lockout duration', 'towerhound' ), __( 'How long the address has to wait.', 'towerhound' ) );
		echo '<div class="th-inline">';
		Ui::number( 'login_lockout_minutes', $s['login_lockout_minutes'], 1, 10080, __( 'Lockout duration in minutes', 'towerhound' ) );
		echo '<span>' . esc_html__( 'minutes', 'towerhound' ) . '</span></div>';
		Ui::row_end();
		echo '</section>';

		echo '<section class="th-card th-settings"><h2 class="th-h2">' . esc_html__( 'Visitor addresses', 'towerhound' ) . '</h2>';
		self::ip_source( $s['ip_source'] );
		Ui::row( 'allowlist_ips', __( 'Always allowed addresses', 'towerhound' ), __( 'One IP address or CIDR range per line. These are never blocked or locked out.', 'towerhound' ) );
		echo '<textarea class="th-input th-textarea" id="th-allowlist_ips" name="allowlist_ips" rows="4" spellcheck="false" aria-describedby="th-allowlist_ips-help">' . esc_textarea( implode( "\n", (array) $s['allowlist_ips'] ) ) . '</textarea><div><button type="submit" class="th-btn th-btn-small" name="add_my_address" value="1" data-th-add-ip>';
		Ui::icon( 'added', 16 );
		echo esc_html__( 'Add my address', 'towerhound' ) . '</button></div>';
		Ui::row_end();
		Ui::row( 'log_retention_days', __( 'Keep log entries for', 'towerhound' ), __( 'For the firewall log and the activity log. Older entries are deleted automatically.', 'towerhound' ) );
		echo '<div class="th-inline">';
		Ui::number( 'log_retention_days', $s['log_retention_days'], 1, 365, __( 'Keep log entries for this many days', 'towerhound' ) );
		echo '<span>' . esc_html__( 'days', 'towerhound' ) . '</span></div>';
		Ui::row_end();
		echo '</section>';

		Ui::save_bar( $asks );
		echo '</form>';
		EarlyScreen::render();
	}

	/**
	 * Prints the switch for the list of known bad addresses, with the state of the list and where it comes from.
	 *
	 * @param bool $is_on Whether it is switched on.
	 */
	private static function ip_list( $is_on ) {
		Ui::row( 'ip_list_enabled', __( 'Known bad addresses', 'towerhound' ), __( 'Refuses requests from addresses that attacked other websites. TowerHound puts the list together from public sources and its own entries, and renews it every day. Search engines such as Google and Bing and the addresses of Cloudflare are never on it. Logged-in administrators, always allowed addresses and the site itself get through. The list is part of the paid plans.', 'towerhound' ), false );
		Ui::toggle( 'ip_list_enabled', $is_on );
		Ui::row_end();
		if ( ! $is_on ) {
			return;
		}
		$head = IpList::head();
		echo '<div class="th-ip-list" id="th-ip-list">';
		self::ip_list_problem( $head );
		if ( $head ) {
			$facts = array(
				__( 'List from', 'towerhound' ) => Format::full( $head['issued_at'] ),
				__( 'Entries', 'towerhound' )   => Format::number( $head['ipv4'] + $head['ipv6'] ),
				/* translators: %s: number of days. */
				sprintf( __( 'Requests blocked in %s days', 'towerhound' ), Format::number( IpList::DAYS ) ) => Format::number( IpList::counted() ),
			);
			echo '<dl class="th-facts">';
			foreach ( $facts as $name => $value ) {
				echo '<div><dt>' . esc_html( $name ) . '</dt><dd>' . esc_html( $value ) . '</dd></div>';
			}
			echo '</dl>';
			self::list_sources( $head );
		}
		echo '</div>';
	}

	/**
	 * Names the sources of a list, as their licences want.
	 *
	 * @param array $head See SignedList::head().
	 */
	public static function list_sources( array $head ) {
			echo '<p class="th-muted">' . esc_html__( 'Sources:', 'towerhound' ) . '</p><ul class="th-muted">';
		foreach ( $head['sources'] as $source ) {
			echo '<li><a class="th-link" target="_blank" rel="noopener noreferrer" href="' . esc_url( $source['url'] ) . '">' . esc_html( $source['name'] ) . '<span class="screen-reader-text"> ' . esc_html__( '(opens in a new tab)', 'towerhound' ) . '</span></a>' . ( '' === $source['notice'] ? '' : ' ' . esc_html( $source['notice'] ) ) . '</li>';
		}
			echo '</ul>';
	}

	/**
	 * Says why the list has no effect or needs attention, if that is so.
	 *
	 * @param array|null $head See IpList::head().
	 */
	private static function ip_list_problem( $head ) {
		$ip = Ip::client( (string) Settings::get( 'ip_source' ) );
		if ( IpList::has( IpList::file(), $ip ) && ! Ip::in_ranges( $ip, (array) Settings::get( 'allowlist_ips' ) ) ) {
			/* translators: %s: IP address. */
			Ui::note( 'medium', sprintf( __( 'Your own address %s is on the list. You get through because you are logged in. Add it to the always allowed addresses below if it is yours for good.', 'towerhound' ), $ip ) );
		}
		self::list_state( IpUpdates::state(), $head );
	}

	/**
	 * Says why a list is missing or not up to date, if that is so.
	 *
	 * @param array      $state See SignedListUpdates::state().
	 * @param array|null $head  See SignedList::head().
	 */
	public static function list_state( array $state, $head ) {
		if ( $head && ! IpList::is_recent( $head ) ) {
			/* translators: %s: number of days. */
			Ui::note( 'medium', sprintf( __( 'The list is older than %s days and is not used any more, because addresses change hands.', 'towerhound' ), Format::number( IpList::DAYS ) ) );
		}
		if ( ! Connection::is_active() ) {
			echo '<p>' . esc_html__( 'The list comes from TowerHound, so the site has to be connected.', 'towerhound' ) . ' <a class="th-link" href="' . esc_url( AdminPage::url() ) . '">' . esc_html__( 'Connect this site', 'towerhound' ) . '</a></p>';
		} elseif ( ! $state['included'] ) {
			echo '<p>' . esc_html__( 'The plan of this site does not include new lists.', 'towerhound' ) . ' ';
			ConnectScreen::link( 'th-link', Trust::PLANS, __( 'See what a paid plan adds', 'towerhound' ) );
			echo '</p>';
		} elseif ( '' !== $state['problem'] ) {
			echo '<p>' . esc_html( 'unreachable' === $state['problem'] ? __( 'TowerHound could not be reached for a new list. The site tries again by itself.', 'towerhound' ) : __( 'The last list could not be used. The site tries again by itself.', 'towerhound' ) ) . '</p>';
		} elseif ( ! $head ) {
			echo '<p>' . esc_html__( 'There is no list yet. It arrives by itself.', 'towerhound' ) . '</p>';
		}
	}

	/**
	 * Attributes for the buttons of the form that make them ask before the request limit is switched on, if visitors
	 * probably share the address of a proxy. One of them could then use up the limit for all.
	 *
	 * @return string Escaped, empty when there is nothing to ask.
	 */
	private static function confirm_rate_limit() {
		if ( ! in_array( Ip::source_problem( (string) Settings::get( 'ip_source' ), $_SERVER ), array( 'shared', 'unknown' ), true ) ) { // phpcs:ignore WordPress.Security.ValidatedSanitizedInput -- only valid IP addresses are used.
			return '';
		}
		return ' data-th-confirm-on="th-rate_limit_enabled" data-th-confirm="' . esc_attr__( 'Switch on the request limit?', 'towerhound' ) . '" data-th-confirm-text="' . esc_attr__( 'Your site seems to be behind a proxy, and TowerHound reads the address of the proxy instead of the visitor’s. Many visitors then share one address, and a single one of them can use up the limit for all: your site would refuse everyone behind that address. Change “Where to read the visitor’s IP” first.', 'towerhound' ) . '" data-th-confirm-ok="' . esc_attr__( 'Switch on anyway', 'towerhound' ) . '"';
	}

	/**
	 * Says why the request limit has no effect on this site, if that is so.
	 */
	private static function rate_limit_problem() {
		$ip = Ip::client( (string) Settings::get( 'ip_source' ) );
		if ( ! RateLimit::works() ) {
			$text = __( 'The request limit does not work on this site: it needs MySQL, MariaDB or a persistent object cache.', 'towerhound' );
		} elseif ( Ip::in_ranges( $ip, Ip::INTERNAL ) ) {
			/* translators: %s: IP address. */
			$text = sprintf( __( 'You reach this site from the internal address %s. Internal addresses are not limited. If you are not in the same network as the server, your site is behind a proxy that does not name the visitor, and nobody is limited.', 'towerhound' ), $ip );
		} else {
			return;
		}
		echo '<p class="th-muted" id="th-rate-limit-problem">' . esc_html( $text ) . '</p>';
	}

	/**
	 * Prints the field for the source of visitor addresses together with the address it finds for this request.
	 *
	 * @param string $current Selected source.
	 */
	private static function ip_source( $current ) {
		$sources = array(
			'remote_addr'      => __( 'Direct connection, Cloudflare detected automatically (recommended)', 'towerhound' ),
			'cf_connecting_ip' => __( 'Cloudflare (CF-Connecting-IP header)', 'towerhound' ),
			'x_forwarded_for'  => __( 'Proxy (X-Forwarded-For header)', 'towerhound' ),
			'x_real_ip'        => __( 'Proxy (X-Real-IP header)', 'towerhound' ),
		);
		$ips     = array();
		foreach ( array_keys( $sources ) as $source ) {
			$ips[ $source ] = Ip::client( $source );
		}

		Ui::row( 'ip_source', __( 'Where to read the visitor’s IP', 'towerhound' ), __( 'Pick a proxy header only if your site is behind that proxy. The header counts only if the request comes from a private network, from Cloudflare or from a proxy that you name in wp-config.php. Otherwise visitors could fake their address.', 'towerhound' ) );
		echo '<span class="th-select"><select id="th-ip_source" name="ip_source" aria-describedby="th-ip_source-help" data-th-ips="' . esc_attr( (string) wp_json_encode( $ips ) ) . '">';
		foreach ( $sources as $key => $label ) {
			echo '<option value="' . esc_attr( $key ) . '"' . selected( $key, $current, false ) . '>' . esc_html( $label ) . '</option>';
		}
		echo '</select>';
		Ui::icon( 'down', 16 );
		echo '</span><div class="th-your-ip" role="status">';
		Ui::icon( 'ok', 18 );
		echo '<span>' . esc_html__( 'Your address right now:', 'towerhound' ) . ' <span class="th-mono" data-th-my-ip>' . esc_html( $ips[ $current ] ) . '</span></span></div>';
		self::unknown_proxy();
		if ( 'cf_connecting_ip' === $current || Cloudflare::is_in_front() ) {
			echo '<p class="th-muted">' . esc_html__( 'Your site is behind Cloudflare. Let nobody reach your server directly: use a Cloudflare Tunnel, or authenticated origin pulls with a certificate of your own. Otherwise visitors can go around Cloudflare and fake their address. Allowing only Cloudflare’s addresses is not enough, because anyone with an account can send requests from them.', 'towerhound' ) . '</p>';
		}
		Ui::row_end();
	}

	/**
	 * Tells how to name a proxy with a public address, if this request could have come through one.
	 */
	private static function unknown_proxy() {
		$ip = Ip::unknown_proxy( $_SERVER ); // phpcs:ignore WordPress.Security.ValidatedSanitizedInput -- only valid IP addresses are used.
		if ( '' === $ip ) {
			return;
		}
		/* translators: %s: IP address. */
		echo '<p class="th-muted" id="th-unknown-proxy">' . esc_html( sprintf( __( 'This request reached your server from %s and carries a proxy header that is not used. If this is the address of your proxy and not your own, select the header that the proxy sets and add this line to wp-config.php:', 'towerhound' ), $ip ) ) . ' <code>' . esc_html( "define( 'TOWERHOUND_PROXIES', '" . $ip . "' );" ) . '</code> ' . esc_html__( 'Separate several addresses or CIDR ranges with commas.', 'towerhound' ) . '</p>';
	}
}
