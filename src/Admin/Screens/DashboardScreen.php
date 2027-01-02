<?php
/**
 * Dashboard tab.
 *
 * @package TowerHound
 */

namespace TowerHound\Admin\Screens;

use TowerHound\Admin\AdminPage;
use TowerHound\Admin\Advice;
use TowerHound\Admin\Format;
use TowerHound\Admin\Labels;
use TowerHound\Admin\Ui;
use TowerHound\Admin\Verdict;
use TowerHound\Connect\Connection;
use TowerHound\Firewall\Log;
use TowerHound\Login\LoginGuard;
use TowerHound\Login\TwoFactor;
use TowerHound\Recovery\Keys;
use TowerHound\Scanner\Findings;
use TowerHound\Scanner\Scans;
use TowerHound\Support\Settings;
use TowerHound\Tweaks\Recommendations;
use TowerHound\Vulnerabilities\Warnings;

defined( 'ABSPATH' ) || exit;

/**
 * One sentence about the state of the site, then the numbers behind it.
 */
final class DashboardScreen {

	/**
	 * Prints the tab.
	 *
	 * @param array|null $running Running scan.
	 * @param array|null $last    Last completed scan.
	 */
	public static function render( $running, $last ) {
		$counts = Findings::by_severity();
		$latest = Scans::latest_finished();

		ConnectScreen::elsewhere();
		ConnectScreen::statistics();
		echo '<div class="th-grid"><div class="th-col-8">';
		$high    = $counts['critical'] + $counts['high'];
		$verdict = Verdict::decide( $high, array_sum( $counts ) - $high, null !== $last, $latest ? $latest['status'] : '', null !== $running, count( Warnings::all() ) );
		if ( Connection::can_scan() ) {
			self::hero( $verdict, $counts, $last, $latest, $running );
		} else {
			ConnectScreen::card( $last );
		}
		echo '</div><div class="th-col-4">';
		self::protection();
		echo '</div></div>';
		if ( Keys::is_open() ) {
			Ui::note( 'medium', __( 'Renewing the security keys did not get to its end. Open “After an attack” under Scan results to see what is left to do.', 'towerhound' ) );
		}
		if ( ! Connection::can_scan() ) {
			ConnectScreen::sent();
			if ( ! $last ) {
				return; // There are no numbers yet.
			}
		}

		if ( $last && '' !== (string) $last['notes'] ) {
			Ui::note( 'medium', $last['notes'] );
		}

		echo '<div class="th-grid"><div class="th-col-4">';
		self::findings( $counts, Verdict::CLEAR === $verdict );
		echo '</div><div class="th-col-4">';
		self::changes( $last );
		echo '</div><div class="th-col-4">';
		self::firewall();
		echo '</div></div>';

		self::later( $counts, $last, $verdict );
	}

	/**
	 * Prints the status box.
	 *
	 * @param string     $verdict One of the Verdict constants.
	 * @param int[]      $counts  Open findings by severity.
	 * @param array|null $last    Last completed scan.
	 * @param array|null $latest  Last scan that is not running any more.
	 * @param array|null $running Running scan.
	 */
	private static function hero( $verdict, array $counts, $last, $latest, $running ) {
		$open                 = array_sum( $counts );
		$tones                = array(
			Verdict::CLEAR     => 'clear',
			Verdict::NEVER     => 'plain',
			Verdict::FIRST_RUN => 'plain',
		);
		$tone                 = isset( $tones[ $verdict ] ) ? $tones[ $verdict ] : 'warn';
		$eyes                 = array(
			'clear' => '#3DDC97',
			'plain' => '#8A9BB4',
			'warn'  => '#F5B83D',
		);
		list( $title, $text ) = self::sentence( $verdict, $counts, $last, $latest );

		echo '<section class="th-card th-hero th-hero-' . esc_attr( $tone ) . '" data-th-verdict="' . esc_attr( $verdict ) . '"><span class="th-hero-mark" aria-hidden="true">';
		Ui::mark( 72, '#0B1220', $eyes[ $tone ] );
		echo '</span><div class="th-hero-body"><div><h1 class="th-h1">' . esc_html( $title ) . '</h1><p>' . esc_html( $text ) . '</p></div><div class="th-actions">';

		$list = AdminPage::url( 'findings', array( 'view' => 'list' ) );
		switch ( $verdict ) {
			case Verdict::HIGH:
				$files = Findings::open_files( array( 'critical', 'high' ) );
				echo '<a class="th-btn th-btn-primary" href="' . esc_url( $list ) . '">' . esc_html( _n( 'Review the file', 'Review the files', $files, 'towerhound' ) ) . '</a>';
				/* translators: %s: number of findings. */
				$all = sprintf( _n( 'See %s finding', 'See all %s findings', $open, 'towerhound' ), Format::number( $open ) );
				echo $open > 1 ? '<a class="th-btn" href="' . esc_url( $list ) . '">' . esc_html( $all ) . '</a>' : '';
				break;
			case Verdict::VULNERABLE:
				echo '<a class="th-btn th-btn-primary" href="' . esc_url( VulnerabilitiesScreen::url() ) . '">' . esc_html__( 'See what to do', 'towerhound' ) . '</a>';
				if ( $open > 0 ) {
					/* translators: %s: number of findings. */
					echo '<a class="th-btn" href="' . esc_url( $list ) . '">' . esc_html( sprintf( _n( 'See %s open finding', 'See %s open findings', $open, 'towerhound' ), Format::number( $open ) ) ) . '</a>';
				} elseif ( ! $last && ! $running ) {
					Ui::scan_button( __( 'Run the first scan', 'towerhound' ) );
				}
				break;
			case Verdict::CHECK:
				echo '<a class="th-btn th-btn-primary" href="' . esc_url( $list ) . '">' . esc_html__( 'Review', 'towerhound' ) . '</a>';
				break;
			case Verdict::CLEAR:
				echo '<a class="th-btn" href="' . esc_url( $list ) . '">' . esc_html__( 'See what was checked', 'towerhound' ) . '</a>';
				break;
			case Verdict::FIRST_RUN:
				echo '<a class="th-btn" href="' . esc_url( AdminPage::url( 'findings' ) ) . '">' . esc_html__( 'See the progress', 'towerhound' ) . '</a>';
				break;
			default:
				if ( $running ) {
					echo '<a class="th-btn" href="' . esc_url( AdminPage::url( 'findings' ) ) . '">' . esc_html__( 'See the progress', 'towerhound' ) . '</a>';
				} else {
					Ui::scan_button( Verdict::NEVER === $verdict ? __( 'Run the first scan', 'towerhound' ) : __( 'Run the scan again', 'towerhound' ) );
				}
				if ( $open > 0 ) {
					/* translators: %s: number of findings. */
					echo '<a class="th-btn" href="' . esc_url( $list ) . '">' . esc_html( sprintf( _n( 'See %s open finding', 'See %s open findings', $open, 'towerhound' ), Format::number( $open ) ) ) . '</a>';
				}
		}
		echo '</div></div></section>';
	}

	/**
	 * Title and text of the status box.
	 *
	 * @param string     $verdict Verdict constant.
	 * @param int[]      $counts  Open findings by severity.
	 * @param array|null $last    Last completed scan.
	 * @param array|null $latest  Last scan that is not running any more.
	 * @return string[]
	 */
	private static function sentence( $verdict, array $counts, $last, $latest ) {
		switch ( $verdict ) {
			case Verdict::HIGH:
				$files = Findings::open_files( array( 'critical', 'high' ) );
				$text  = self::high_text( $counts );
				if ( $latest && 'failed' === $latest['status'] ) {
					$text .= ' ' . __( 'The last scan did not finish, so there may be more.', 'towerhound' );
				}
				return array(
					1 === $files
						? __( 'One file needs your review', 'towerhound' )
						/* translators: %s: number of files. */
						: sprintf( _n( '%s file needs your review', '%s files need your review', $files, 'towerhound' ), Format::number( $files ) ),
					$text,
				);

			case Verdict::VULNERABLE:
				$items = Warnings::all();
				$first = reset( $items );
				$text  = 1 === count( $items )
					? __( 'Attackers look for sites with such versions. Open the warning to see what to do.', 'towerhound' )
					: __( 'Attackers look for sites with such versions. Open the list to see what to do about each one.', 'towerhound' );
				if ( $latest && 'failed' === $latest['status'] ) {
					$text .= ' ' . __( 'The last scan did not finish either.', 'towerhound' );
				}
				return array(
					1 === count( $items )
						/* translators: 1: name of a plugin or theme, or WordPress, 2: version number. */
						? sprintf( __( '%1$s %2$s has a known vulnerability', 'towerhound' ), $first['name'], $first['version'] )
						/* translators: %s: number of plugins and themes. */
						: sprintf( _n( '%s installed version has a known vulnerability', '%s installed versions have known vulnerabilities', count( $items ), 'towerhound' ), Format::number( count( $items ) ) ),
					$text,
				);

			case Verdict::CHECK:
				$files = Findings::open_files( array( 'medium', 'low', 'info' ) );
				return array(
					/* translators: %s: number of files. */
					sprintf( _n( '%s file to check when you have time', '%s files to check when you have time', $files, 'towerhound' ), Format::number( $files ) ),
					__( 'Nothing here is urgent. Look at each file once: ignore the ones you know and remove the ones you don’t.', 'towerhound' ),
				);

			case Verdict::CLEAR:
				$when = Format::day_offset( $last['finished_at'] );
				$file = Format::number( $last['files_indexed'] );
				if ( 0 === $when ) {
					/* translators: %s: number of files. */
					$text = sprintf( __( 'Today’s scan checked %s files and found no problems.', 'towerhound' ), $file );
				} elseif ( -1 === $when ) {
					/* translators: %s: number of files. */
					$text = sprintf( __( 'Yesterday’s scan checked %s files and found no problems.', 'towerhound' ), $file );
				} else {
					/* translators: 1: short date, 2: number of files. */
					$text = sprintf( __( 'The last scan on %1$s checked %2$s files and found no problems.', 'towerhound' ), Format::day( $last['finished_at'] ), $file );
				}
				$ignored = Findings::count( 'ignored' );
				if ( $ignored > 0 ) {
					/* translators: %s: number of files. */
					$text = sprintf( __( 'The last scan checked %s files and found nothing new.', 'towerhound' ), $file );
					/* translators: %s: number of findings. */
					$text .= ' ' . sprintf( _n( '%s finding is ignored.', '%s findings are ignored.', $ignored, 'towerhound' ), Format::number( $ignored ) );
				}
				$next = Format::next_scan( true );
				/* translators: %s: day and time, e.g. "tomorrow at about 2:43 pm". */
				$text .= ' ' . ( '' === $next ? __( 'Automatic scans are switched off.', 'towerhound' ) : sprintf( __( 'The next one runs %s.', 'towerhound' ), $next ) );
				return array( __( 'Nothing needs your attention', 'towerhound' ), $text );

			case Verdict::FAILED:
				return array(
					__( 'The last scan did not finish', 'towerhound' ),
					$last
						/* translators: %s: names a scan, e.g. "yesterday’s scan". */
						? sprintf( __( 'TowerHound cannot tell whether anything changed on your site since %s. Run the scan again to find out.', 'towerhound' ), Format::scan_name( $last['finished_at'] ) )
						: __( 'No scan has been completed yet, so TowerHound cannot tell whether your site is clean. Run the scan again to find out.', 'towerhound' ),
				);

			case Verdict::STOPPED:
				return array(
					__( 'The last scan was stopped', 'towerhound' ),
					/* translators: %s: names a scan, e.g. "yesterday’s scan". */
					sprintf( __( 'The numbers below come from %s. Run the scan again to bring them up to date.', 'towerhound' ), Format::scan_name( $last['finished_at'] ) ),
				);

			case Verdict::FIRST_RUN:
				return array(
					__( 'The first scan is running', 'towerhound' ),
					__( 'TowerHound is reading your files for the first time. This can take a few minutes on a large site. The results will show up here.', 'towerhound' ),
				);

			default:
				return array(
					__( 'Your site has not been scanned yet', 'towerhound' ),
					__( 'The first scan lists all files, compares WordPress with the official release and looks for malicious code. It only reads files and changes nothing.', 'towerhound' ),
				);
		}
	}

	/**
	 * Explains the open high findings.
	 *
	 * @param int[] $counts Open findings by severity.
	 * @return string
	 */
	private static function high_text( array $counts ) {
		$ids = Findings::ids( 'open', array( 'critical', 'high' ) );
		$row = Findings::get( $ids[0] );
		if ( 1 === $counts['critical'] + $counts['high'] && $row ) {
			if ( 'location.php_in_uploads' === $row['rule_id'] ) {
				return __( 'There is a PHP file in your uploads folder, where WordPress only keeps media. Attackers often hide scripts there, so check this one first.', 'towerhound' );
			}
			$advice = Advice::get( $row['rule_id'] );
			return $advice['why'];
		}
		/* translators: 1: title of a finding, 2: file name. */
		return $row ? sprintf( __( 'Start with “%1$s” in %2$s. It is at the top of the list, and every finding explains what to do.', 'towerhound' ), Labels::finding( $row['rule_id'] ), basename( $row['path'] ) ) : '';
	}

	/**
	 * Prints which protections are on.
	 */
	private static function protection() {
		$s     = Settings::all();
		$next  = Format::next_scan();
		$fw    = AdminPage::url( 'firewall', array( 'view' => 'settings' ) );
		$scans = '' === $next
			? ( Connection::can_scan() ? __( 'Scans run only when you start them', 'towerhound' ) : __( 'Starts once the site is connected', 'towerhound' ) )
			/* translators: %s: day and time, e.g. "tomorrow, 2:43 pm". */
			: sprintf( __( 'Next one %s', 'towerhound' ), $next );
		$items = array(
			array(
				'clock',
				__( 'Daily scan', 'towerhound' ),
				$scans,
				'' !== $next,
				Connection::can_scan() ? AdminPage::url( 'settings' ) : AdminPage::url() . '#th-connect',
			),
			array(
				'wall',
				__( 'Request firewall', 'towerhound' ),
				__( 'Blocks injection attempts', 'towerhound' ),
				Settings::firewall_active(),
				$fw,
			),
			array(
				'login',
				__( 'Login protection', 'towerhound' ),
				/* translators: 1: number of attempts, 2: number of minutes. */
				sprintf( __( '%1$s tries in %2$s minutes', 'towerhound' ), Format::number( $s['login_max_attempts'] ), Format::number( $s['login_window_minutes'] ) ),
				Settings::login_guard_active(),
				$fw,
			),
			array(
				'shield',
				__( 'Two-factor login', 'towerhound' ),
				__( 'A code after the password, for your account', 'towerhound' ),
				TwoFactor::is_active() && TwoFactor::since( get_current_user_id() ) > 0,
				AdminPage::url( 'firewall', array( 'view' => TwoFactorScreen::VIEW ) ),
			),
		);

		echo '<section class="th-card th-protection"><h2 class="th-h3">' . esc_html__( 'Protection', 'towerhound' ) . '</h2><ul>';
		foreach ( $items as $item ) {
			list( $icon, $title, $text, $on, $url ) = $item;
			echo '<li><a href="' . esc_url( $url ) . '">';
			Ui::icon( $icon, 20 );
			echo '<span class="th-protection-text"><b>' . esc_html( $title ) . '</b><span>' . esc_html( $text ) . '</span></span>';
			Ui::pill( $on ? 'ok' : 'off', $on ? __( 'On', 'towerhound' ) : __( 'Off', 'towerhound' ) );
			Ui::icon( 'right', 16 );
			echo '</a></li>';
		}
		echo '</ul></section>';
	}

	/**
	 * Prints the head of a number card.
	 *
	 * @param string $title Title.
	 * @param string $link  Link text.
	 * @param string $url   Link URL.
	 */
	private static function card_head( $title, $link, $url ) {
		echo '<div class="th-card-head"><h2 class="th-h3">' . esc_html( $title ) . '</h2><a class="th-link" href="' . esc_url( $url ) . '">' . esc_html( $link ) . '<span class="screen-reader-text">: ' . esc_html( $title ) . '</span></a></div>';
	}

	/**
	 * Prints the open findings by severity.
	 *
	 * @param int[] $counts Open findings by severity.
	 * @param bool  $clear  Whether an empty bar may be green: only when the last scan finished.
	 */
	private static function findings( array $counts, $clear ) {
		$groups = array(
			'high'   => $counts['critical'] + $counts['high'],
			'medium' => $counts['medium'],
			'low'    => $counts['low'],
			'info'   => $counts['info'],
		);
		$open   = array_sum( $groups );

		echo '<section class="th-card th-stack">';
		self::card_head( __( 'Findings', 'towerhound' ), __( 'Open list', 'towerhound' ), AdminPage::url( 'findings', array( 'view' => 'list' ) ) );
		echo '<p class="th-big"><b>' . esc_html( Format::number( $open ) ) . '</b> ' . esc_html__( 'open', 'towerhound' ) . '</p><div class="th-sevbar" aria-hidden="true">';
		foreach ( $groups as $severity => $count ) {
			if ( $count > 0 ) {
				echo '<span class="th-sevbar-' . esc_attr( $severity ) . '" style="flex-grow:' . (int) $count . '"></span>';
			}
		}
		if ( 0 === $open ) {
			echo '<span class="' . ( $clear ? 'th-sevbar-clear' : 'th-sevbar-none' ) . '"></span>';
		}
		echo '</div><ul class="th-counts th-counts-2">';
		foreach ( $groups as $severity => $count ) {
			echo '<li>';
			Ui::severity( $severity );
			echo '<b>' . esc_html( Format::number( $count ) ) . '</b></li>';
		}
		echo '</ul></section>';
	}

	/**
	 * Prints the file changes of the last scan.
	 *
	 * @param array|null $last Last completed scan.
	 */
	private static function changes( $last ) {
		$counts = array(
			'added'    => $last ? $last['files_added'] : 0,
			'modified' => $last ? $last['files_modified'] : 0,
			'deleted'  => $last ? $last['files_deleted'] : 0,
		);
		$recent = Scans::recent_completed( 2 );
		if ( isset( $recent[1] ) ) {
			/* translators: %s: names a scan, e.g. "yesterday’s scan". */
			$since = sprintf( __( 'since %s', 'towerhound' ), Format::scan_name( (int) $recent[1]['finished_at'] ) );
		} elseif ( $last ) {
			$since = __( 'shown from the second scan on', 'towerhound' );
		} else {
			$since = __( 'no scan yet', 'towerhound' );
		}

		echo '<section class="th-card th-stack">';
		self::card_head( __( 'File changes', 'towerhound' ), __( 'Open list', 'towerhound' ), AdminPage::url( 'changes' ) );
		echo '<p class="th-big"><b>' . esc_html( Format::number( array_sum( $counts ) ) ) . '</b> ' . esc_html( $since ) . '</p><ul class="th-counts">';
		foreach ( $counts as $type => $count ) {
			echo '<li>';
			Ui::pill( $type, Labels::change( $type ) );
			echo '<b>' . esc_html( Format::number( $count ) ) . '</b></li>';
		}
		echo '</ul></section>';
	}

	/**
	 * Prints blocked requests and lockouts of the last 24 hours.
	 */
	private static function firewall() {
		$since    = Format::hour_start( 23 );
		$bars     = Log::hourly( $since, 24 );
		$blocked  = array_sum( $bars );
		$lockouts = LoginGuard::count_lockouts( $since );

		echo '<section class="th-card th-stack th-stack-16">';
		self::card_head( __( 'Firewall', 'towerhound' ), __( 'Open log', 'towerhound' ), AdminPage::url( 'firewall' ) );
		echo '<p class="th-big"><b>' . esc_html( Format::number( $blocked ) ) . '</b> ' . esc_html( _n( 'request blocked in 24 hours', 'requests blocked in 24 hours', $blocked, 'towerhound' ) ) . '</p>';
		Ui::hourly_chart( $bars, $since, 52 );
		FirewallScreen::log_only_note( $since );
		FirewallScreen::weakened_rules_note();
		echo '<p class="th-muted"><b>' . esc_html( Format::number( $lockouts ) ) . '</b> ' . esc_html( _n( 'login lockout', 'login lockouts', $lockouts, 'towerhound' ) ) . '</p></section>';
	}

	/**
	 * Prints the tasks that can wait.
	 *
	 * @param int[]      $counts  Open findings by severity.
	 * @param array|null $last    Last completed scan.
	 * @param string     $verdict One of the Verdict constants.
	 */
	private static function later( array $counts, $last, $verdict ) {
		$tasks      = array();
		$vulnerable = Warnings::all();
		if ( $vulnerable && Verdict::VULNERABLE !== $verdict ) {
			$tasks[] = array(
				'medium',
				__( 'Vulnerable', 'towerhound' ),
				/* translators: %s: number of plugins and themes. */
				sprintf( _n( '%s installed version has a known vulnerability', '%s installed versions have known vulnerabilities', count( $vulnerable ), 'towerhound' ), Format::number( count( $vulnerable ) ) ),
				implode( ', ', array_slice( array_column( $vulnerable, 'name' ), 0, 3 ) ) . ( count( $vulnerable ) > 3 ? ', …' : '' ),
				__( 'See what to do', 'towerhound' ),
				VulnerabilitiesScreen::url(),
			);
		}
		if ( $counts['medium'] > 0 ) {
			$files = Findings::open_files( array( 'medium' ) );
			$parts = array();
			foreach ( array_slice( Findings::open_by_rule( 'medium' ), 0, 2, true ) as $rule => $count ) {
				/* translators: 1: title of a finding, 2: number of findings. */
				$parts[] = $count > 1 ? sprintf( __( '%1$s (%2$s)', 'towerhound' ), Labels::finding( $rule ), Format::number( $count ) ) : Labels::finding( $rule );
			}
			$tasks[] = array(
				'medium',
				Labels::severity( 'medium' ),
				/* translators: %s: number of files. */
				sprintf( _n( 'Check %s suspicious file', 'Check %s suspicious files', $files, 'towerhound' ), Format::number( $files ) ),
				implode( '. ', $parts ) . '.',
				__( 'Show files', 'towerhound' ),
				AdminPage::url(
					'findings',
					array(
						'view'     => 'list',
						'severity' => 'medium',
					)
				),
			);
		}
		if ( $last && ! $last['is_baseline'] && $last['files_modified'] > 0 ) {
			$tasks[] = array(
				'modified',
				Labels::change( 'modified' ),
				/* translators: %s: number of files. */
				sprintf( _n( 'Confirm %s modified file', 'Confirm %s modified files', $last['files_modified'], 'towerhound' ), Format::number( $last['files_modified'] ) ),
				ChangesScreen::modified_summary( $last ),
				__( 'Compare', 'towerhound' ),
				AdminPage::url( 'changes', array( 'type' => 'modified' ) ),
			);
		}
		$advice = Recommendations::open();
		if ( $advice ) {
			$level   = reset( $advice )['level'];
			$titles  = array_keys( $advice );
			$tasks[] = array(
				$level,
				Labels::severity( $level ),
				/* translators: %s: number of settings. */
				sprintf( _n( 'Correct %s risky setting', 'Correct %s risky settings', count( $advice ), 'towerhound' ), Format::number( count( $advice ) ) ),
				implode( ', ', array_slice( $titles, 0, 3 ) ) . ( count( $titles ) > 3 ? ', …' : '' ),
				__( 'See what to do', 'towerhound' ),
				RecommendationsScreen::url(),
			);
		}
		$info = Findings::open_by_rule( 'info' );
		if ( ! empty( $info['scan.too_large'] ) ) {
			$tasks[] = array(
				'info',
				Labels::severity( 'info' ),
				/* translators: %s: number of files. */
				sprintf( _n( '%s file was too large to check', '%s files were too large to check', $info['scan.too_large'], 'towerhound' ), Format::number( $info['scan.too_large'] ) ),
				/* translators: %s: number of megabytes. */
				sprintf( __( 'Files over the %s MB limit you set are listed but not read.', 'towerhound' ), Format::number( (int) Settings::get( 'scan_max_file_mb' ) ) ),
				__( 'Change limit', 'towerhound' ),
				AdminPage::url( 'settings' ) . '#th-scan_max_file_mb',
			);
		}
		if ( empty( $tasks ) ) {
			return;
		}

		echo '<section class="th-card th-later"><h2 class="th-h3">' . esc_html__( 'When you have time', 'towerhound' ) . '</h2><ul>';
		foreach ( $tasks as $task ) {
			list( $kind, $label, $title, $text, $button, $url ) = $task;
			echo '<li><span class="th-later-kind">';
			Ui::pill( $kind, $label );
			echo '</span><span class="th-later-text"><b>' . esc_html( $title ) . '</b><span>' . esc_html( $text ) . '</span></span><a class="th-btn" href="' . esc_url( $url ) . '">' . esc_html( $button ) . '</a></li>';
		}
		echo '</ul></section>';
	}
}
