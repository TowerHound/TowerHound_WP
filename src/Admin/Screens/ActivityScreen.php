<?php
/**
 * Activity log tab.
 *
 * @package TowerHound
 */

namespace TowerHound\Admin\Screens;

use TowerHound\Activity\Journal;
use TowerHound\Activity\Sessions;
use TowerHound\Admin\AdminPage;
use TowerHound\Admin\Events;
use TowerHound\Admin\Format;
use TowerHound\Admin\Ui;
use TowerHound\Support\Network;
use TowerHound\Support\Settings;

defined( 'ABSPATH' ) || exit;

/**
 * Shows who did what on the site, and who is logged in.
 *
 * There is no button that clears the log: who breaks in would use it first. Old entries are deleted on their own.
 */
final class ActivityScreen {

	const ROWS = 25;
	const MORE = 50;

	/** View with the open sessions. */
	const SESSIONS = 'sessions';

	/**
	 * Prints the tab.
	 */
	public static function render() {
		$views   = array(
			''             => __( 'Events', 'towerhound' ),
			self::SESSIONS => __( 'Logged in now', 'towerhound' ),
		);
		$current = self::SESSIONS === AdminPage::arg( 'view' ) ? self::SESSIONS : '';
		echo '<div class="th-page-head"><div><h1 class="th-h1-page">' . esc_html__( 'Activity log', 'towerhound' ) . '</h1><p class="th-muted">' . esc_html__( 'Logins and changes that matter for security. The log stays on your site and is not sent to TowerHound.', 'towerhound' ) . '</p></div></div>';
		echo '<nav class="th-subnav" aria-label="' . esc_attr__( 'Activity log', 'towerhound' ) . '">';
		foreach ( $views as $view => $label ) {
			echo '<a href="' . esc_url( AdminPage::url( 'activity', array( 'view' => $view ) ) ) . '"' . ( $view === $current ? ' aria-current="page"' : '' ) . '>' . esc_html( $label ) . '</a>';
		}
		echo '</nav>';
		if ( self::SESSIONS === $current ) {
			self::sessions();
		} else {
			self::events();
		}
	}

	/**
	 * Prints the log.
	 */
	private static function events() {
		$kinds  = array(
			''         => __( 'All', 'towerhound' ),
			'login'    => __( 'Logins', 'towerhound' ),
			'failed'   => __( 'Failed logins', 'towerhound' ),
			'user'     => __( 'Users', 'towerhound' ),
			'software' => __( 'Plugins, themes, WordPress', 'towerhound' ),
			'setting'  => __( 'Settings', 'towerhound' ),
		);
		$kind   = AdminPage::arg( 'kind' );
		$kind   = isset( $kinds[ $kind ] ) ? $kind : '';
		$search = AdminPage::arg( 's' );
		$show   = AdminPage::int_arg( 'show', self::ROWS );
		$counts = Journal::counts( $search );
		$rows   = Journal::entries( $show, $kind, $search );

		echo '<section class="th-card th-card-list" id="th-activity"><div class="th-list-head"><h2 class="th-h3">' . esc_html__( 'What happened', 'towerhound' ) . '</h2>';
		if ( $counts[''] > 0 || '' !== $search ) {
			$args = array(
				'tab'  => 'activity',
				'kind' => $kind,
			);
			Ui::search( 'th-search', __( 'Search by user, IP or name', 'towerhound' ), $search, $args );
		}
		echo '</div><nav class="th-chips th-log-filter" aria-label="' . esc_attr__( 'Filter the log', 'towerhound' ) . '">';
		foreach ( $kinds as $key => $label ) {
			$args = array(
				's'    => $search,
				'kind' => $key,
			);
			Ui::chip( AdminPage::url( 'activity', $args ), $label, $counts[ $key ], $key === $kind );
		}
		echo '</nav>';

		if ( ! $rows ) {
			if ( '' !== $search ) {
				Ui::nothing( __( 'Nothing matches', 'towerhound' ), __( 'Try part of a user name, of an IP address or of the name of a plugin.', 'towerhound' ) );
			} elseif ( '' !== $kind ) {
				Ui::nothing( __( 'Nothing of this kind yet', 'towerhound' ) );
			} else {
				Ui::nothing( __( 'Nothing happened yet', 'towerhound' ), __( 'Logins and changes are listed here from now on.', 'towerhound' ) );
			}
			echo '</section>';
			return;
		}

		echo '<table class="th-table th-table-activity"><thead><tr><th scope="col">' . esc_html__( 'Time', 'towerhound' ) . '</th><th scope="col">' . esc_html__( 'Event', 'towerhound' ) . '</th><th scope="col">' . esc_html__( 'Who', 'towerhound' ) . '</th><th scope="col">' . esc_html__( 'IP address', 'towerhound' ) . '</th></tr></thead><tbody>';
		foreach ( $rows as $row ) {
			echo '<tr><td class="th-date">';
			self::time( (int) $row['last_at'] );
			echo '</td><td>';
			self::event( $row );
			echo '</td><td class="th-who">' . esc_html( Events::actor( $row ) ) . '</td><td><span class="th-mono">' . esc_html( $row['ip'] ) . '</span></td></tr>';
		}
		echo '</tbody></table>';

		$days = (int) Settings::get( 'log_retention_days' );
		/* translators: 1: number of rows shown, 2: number of all rows. */
		$text = sprintf( __( 'Showing %1$s of %2$s.', 'towerhound' ), Format::number( count( $rows ) ), Format::number( $counts[ $kind ] ) );
		/* translators: %s: number of days. */
		$text .= ' ' . sprintf( _n( 'Entries are kept for %s day.', 'Entries are kept for %s days.', $days, 'towerhound' ), Format::number( $days ) );
		$text .= ' ' . __( 'If there are very many, the oldest ones go earlier. What was typed as the user name or password of a failed login is not stored in this log.', 'towerhound' );
		echo '<div class="th-list-foot"><p>' . esc_html( $text ) . ' <a class="th-link" href="' . esc_url( AdminPage::url( 'firewall', array( 'view' => 'settings' ) ) . '#th-log_retention_days' ) . '">' . esc_html__( 'Change the number of days', 'towerhound' ) . '</a></p>';
		if ( $counts[ $kind ] > $show ) {
			$args = array(
				's'    => $search,
				'kind' => $kind,
				'show' => $show + self::MORE,
			);
			echo '<div class="th-actions"><a class="th-btn th-btn-small" data-th-nav href="' . esc_url( AdminPage::url( 'activity', $args ) ) . '">' . esc_html__( 'Show more', 'towerhound' ) . '</a></div>';
		}
		echo '</div></section>';
	}

	/**
	 * Prints a time.
	 *
	 * @param int $time Unix time.
	 */
	private static function time( $time ) {
		echo '<time datetime="' . esc_attr( gmdate( 'Y-m-d\TH:i:s\Z', $time ) ) . '" title="' . esc_attr( Format::full( $time ) ) . '">' . esc_html( 0 === Format::day_offset( $time ) ? Format::time( $time ) : Format::when( $time ) ) . '</time>';
	}

	/**
	 * Prints what happened. The details open on click.
	 *
	 * @param array $row Entry.
	 */
	private static function event( array $row ) {
		$title   = Events::title( $row );
		$details = Events::details( $row );
		$warning = Events::warning( $row );
		if ( $row['hits'] > 1 ) {
			/* translators: 1: what happened, 2: how often. */
			$title = sprintf( _n( '%1$s (%2$s time)', '%1$s (%2$s times)', (int) $row['hits'], 'towerhound' ), $title, Format::number( (int) $row['hits'] ) );
		}
		if ( $details ) {
			echo '<details class="th-reason" id="' . esc_attr( 'th-event-' . $row['id'] ) . '"><summary>' . esc_html( $title );
			Ui::icon( 'down', 14 );
			echo '</summary><dl>';
			foreach ( $details as $name => $value ) {
				echo '<dt>' . esc_html( $name ) . '</dt><dd>' . esc_html( $value ) . '</dd>';
			}
			echo '</dl></details>';
		} else {
			echo '<div class="th-reason">' . esc_html( $title ) . '</div>';
		}
		if ( '' !== $warning ) {
			Ui::pill( 'medium', $warning );
		}
	}

	/**
	 * Prints who is logged in.
	 */
	private static function sessions() {
		if ( ! Sessions::can_list() ) {
			echo '<section class="th-card th-card-list">';
			Ui::nothing( __( 'Not available on this site', 'towerhound' ), __( 'Another plugin stores the sessions of your users in its own way, so TowerHound cannot list them. New logins are in the log.', 'towerhound' ) );
			echo '</section>';
			return;
		}
		$search = AdminPage::arg( 's' );
		$show   = AdminPage::int_arg( 'show', self::ROWS );
		$open   = Sessions::open( $search );
		$all    = $open['sessions'];
		$users  = array();
		foreach ( $all as $session ) {
			$users[ $session['user']->ID ] = true;
		}
		/* translators: %s: number of users. */
		$title = sprintf( _n( '%s user is logged in', '%s users are logged in', count( $users ), 'towerhound' ), Format::number( count( $users ) ) );
		echo '<section class="th-card th-card-list" id="th-sessions"><div class="th-list-head"><h2 class="th-h3">' . esc_html( $title ) . '</h2>';
		$args = array(
			'tab'  => 'activity',
			'view' => self::SESSIONS,
		);
		Ui::search( 'th-search', __( 'Search by user or IP', 'towerhound' ), $search, $args );
		echo '</div>';
		$cut = $open['is_cut'] ? __( 'There are so many that not all of them were looked at. Administrators come first, then others who can write.', 'towerhound' ) : '';
		if ( ! $all ) {
			Ui::nothing( __( 'Nobody matches', 'towerhound' ), __( 'Try part of a user name or of an IP address.', 'towerhound' ) );
			if ( '' !== $cut ) {
				echo '<div class="th-list-foot"><p>' . esc_html( $cut ) . '</p></div>';
			}
			echo '</section>';
			return;
		}
		echo '<table class="th-table th-table-sessions"><thead><tr><th scope="col">' . esc_html__( 'User', 'towerhound' ) . '</th><th scope="col">' . esc_html__( 'Logged in', 'towerhound' ) . '</th><th scope="col">' . esc_html__( 'IP address', 'towerhound' ) . '</th><th scope="col">' . esc_html__( 'Browser', 'towerhound' ) . '</th></tr></thead><tbody>';
		foreach ( array_slice( $all, 0, $show ) as $session ) {
			$user = $session['user'];
			$role = Network::is_on() && is_super_admin( $user->ID ) ? __( 'Network administrator', 'towerhound' ) : Events::roles( implode( ', ', $user->roles ) );
			echo '<tr><td><a class="th-link" href="' . esc_url( get_edit_user_link( $user->ID ) ) . '">' . esc_html( $user->user_login ) . '</a>' . ( get_current_user_id() === $user->ID ? ' <span class="th-muted">' . esc_html__( '(you)', 'towerhound' ) . '</span>' : '' ) . '<br><span class="th-muted">' . esc_html( $role ) . '</span></td><td class="th-date">';
			self::time( $session['login'] );
			echo '</td><td><span class="th-mono">' . esc_html( $session['ip'] ) . '</span></td><td><span class="th-mono th-mono-muted">' . esc_html( $session['user_agent'] ) . '</span></td></tr>';
		}
		echo '</tbody></table>';
		/* translators: 1: number of rows shown, 2: number of all rows. */
		$text  = sprintf( __( 'Showing %1$s of %2$s.', 'towerhound' ), Format::number( min( $show, count( $all ) ) ), Format::number( count( $all ) ) );
		$text .= ' ' . __( 'Everybody who logged in and did not log out since is listed, once for each browser. They may not be on your site right now. To end the sessions of a user, open their profile.', 'towerhound' );
		echo '<div class="th-list-foot"><p>' . esc_html( trim( $text . ' ' . $cut ) ) . ' <a class="th-link" data-th-nav href="' . esc_url( RecoveryScreen::url() ) . '">' . esc_html__( 'Log everybody out', 'towerhound' ) . '</a></p>';
		if ( count( $all ) > $show ) {
			$args = array(
				'view' => self::SESSIONS,
				's'    => $search,
				'show' => $show + self::MORE,
			);
			echo '<div class="th-actions"><a class="th-btn th-btn-small" data-th-nav href="' . esc_url( AdminPage::url( 'activity', $args ) ) . '">' . esc_html__( 'Show more', 'towerhound' ) . '</a></div>';
		}
		echo '</div></section>';
	}
}
