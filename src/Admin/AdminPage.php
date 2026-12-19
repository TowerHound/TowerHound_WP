<?php
/**
 * Admin screen.
 *
 * @package TowerHound
 */

namespace TowerHound\Admin;

use TowerHound\Firewall\Log;
use TowerHound\Login\LoginGuard;
use TowerHound\Scanner\Findings;
use TowerHound\Scanner\ScanRunner;
use TowerHound\Scanner\Scans;
use TowerHound\Support\Settings;

defined( 'ABSPATH' ) || exit;

/**
 * The TowerHound admin page: dashboard, findings, file changes, firewall and settings tabs.
 *
 * Every state-changing action goes through admin-post.php or admin-ajax.php and checks both the capability and
 * a nonce. Everything a scan or a request touched (file paths, matched text, URIs, user agents) is attacker
 * controlled and is always escaped as text.
 */
final class AdminPage {

	const SLUG     = 'towerhound';
	const CAP      = 'manage_options';
	const PER_PAGE = 50;

	/**
	 * Page hook suffix.
	 *
	 * @var string
	 */
	private static $hook = '';

	/**
	 * Registers admin hooks.
	 */
	public static function register() {
		add_action( 'admin_menu', array( __CLASS__, 'menu' ) );
		add_action( 'admin_enqueue_scripts', array( __CLASS__, 'assets' ) );
		add_action( 'admin_head', array( __CLASS__, 'menu_icon_style' ) );
		add_filter( 'plugin_action_links_' . plugin_basename( TOWERHOUND_FILE ), array( __CLASS__, 'action_links' ) );

		foreach ( array( 'save_settings', 'finding_status', 'scan_start', 'scan_cancel', 'clear_log', 'unlock' ) as $action ) {
			add_action( 'admin_post_towerhound_' . $action, array( __CLASS__, 'handle_' . $action ) );
		}
		add_action( 'wp_ajax_towerhound_scan', array( __CLASS__, 'ajax_scan' ) );
	}

	/**
	 * Adds the menu entry.
	 */
	public static function menu() {
		self::$hook = (string) add_menu_page(
			__( 'TowerHound', 'towerhound' ),
			__( 'TowerHound', 'towerhound' ),
			self::CAP,
			self::SLUG,
			array( __CLASS__, 'render' ),
			self::menu_icon_url(),
			80
		);
	}

	/**
	 * URL of the brand mark used as the menu icon.
	 *
	 * The mark keeps its brand colors, so it is loaded as an image instead of a base64 data URI (WordPress
	 * repaints data URI icons in a single color). Light bars are used on dark admin menus, dark bars on the
	 * light color scheme.
	 *
	 * @return string
	 */
	private static function menu_icon_url() {
		$file = 'light' === get_user_option( 'admin_color' ) ? 'menu-icon-dark.svg' : 'menu-icon.svg';
		return plugins_url( 'assets/brand/' . $file, TOWERHOUND_FILE );
	}

	/**
	 * Sizes the menu icon on every admin screen (the menu is visible everywhere, admin.css is not).
	 */
	public static function menu_icon_style() {
		if ( ! current_user_can( self::CAP ) ) {
			return;
		}
		echo '<style id="towerhound-menu-icon">#toplevel_page_towerhound .wp-menu-image img{width:20px;height:20px;padding:7px 0 0;opacity:1;box-sizing:content-box}</style>' . "\n";
	}

	/**
	 * Adds a "Dashboard" link on the plugins screen.
	 *
	 * @param array $links Links.
	 * @return array
	 */
	public static function action_links( $links ) {
		array_unshift( $links, '<a href="' . esc_url( self::url() ) . '">' . esc_html__( 'Dashboard', 'towerhound' ) . '</a>' );
		return $links;
	}

	/**
	 * Loads CSS/JS on the TowerHound screen only.
	 *
	 * @param string $hook Current screen hook.
	 */
	public static function assets( $hook ) {
		if ( $hook !== self::$hook ) {
			return;
		}
		$base = plugins_url( 'assets/', TOWERHOUND_FILE );
		wp_enqueue_style( 'towerhound-admin', $base . 'admin.css', array(), TOWERHOUND_VERSION );
		wp_enqueue_script( 'towerhound-admin', $base . 'admin.js', array(), TOWERHOUND_VERSION, true );
		wp_localize_script(
			'towerhound-admin',
			'towerhoundAdmin',
			array(
				'ajaxUrl' => admin_url( 'admin-ajax.php' ),
				'nonce'   => wp_create_nonce( 'towerhound_scan' ),
				'i18n'    => array(
					'starting'     => __( 'Starting scan…', 'towerhound' ),
					'failed'       => __( 'The scan request failed. The scan continues in the background; reload the page to see its state.', 'towerhound' ),
					'done'         => __( 'Scan finished. Loading results…', 'towerhound' ),
					'confirmClear' => __( 'Delete all firewall log entries?', 'towerhound' ),
				),
			)
		);
	}

	/**
	 * URL of a tab.
	 *
	 * @param string $tab  Tab.
	 * @param array  $args Extra query args.
	 * @return string
	 */
	public static function url( $tab = 'dashboard', array $args = array() ) {
		return add_query_arg(
			array_merge(
				array(
					'page' => self::SLUG,
					'tab'  => $tab,
				),
				$args
			),
			admin_url( 'admin.php' )
		);
	}

	/**
	 * Renders the page.
	 */
	public static function render() {
		if ( ! current_user_can( self::CAP ) ) {
			wp_die( esc_html__( 'You do not have permission to access this page.', 'towerhound' ), 403 );
		}

		$tabs = array(
			'dashboard' => __( 'Dashboard', 'towerhound' ),
			'findings'  => __( 'Scan results', 'towerhound' ),
			'changes'   => __( 'File changes', 'towerhound' ),
			'firewall'  => __( 'Firewall', 'towerhound' ),
			'settings'  => __( 'Settings', 'towerhound' ),
		);
		$tab  = isset( $_GET['tab'] ) ? sanitize_key( wp_unslash( $_GET['tab'] ) ) : 'dashboard'; // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- navigation only.
		if ( ! isset( $tabs[ $tab ] ) ) {
			$tab = 'dashboard';
		}

		echo '<div class="wrap th-wrap">';
		printf(
			'<div class="th-header"><h1 class="th-title"><img src="%1$s" alt="%2$s" width="170" height="36"></h1></div><hr class="wp-header-end">',
			esc_url( plugins_url( 'assets/brand/towerhound-logo-reverse.svg', TOWERHOUND_FILE ) ),
			esc_attr__( 'TowerHound', 'towerhound' )
		);
		self::notice();

		echo '<nav class="nav-tab-wrapper" aria-label="' . esc_attr__( 'TowerHound sections', 'towerhound' ) . '">';
		foreach ( $tabs as $key => $label ) {
			printf(
				'<a href="%1$s" class="nav-tab%2$s"%3$s>%4$s</a>',
				esc_url( self::url( $key ) ),
				$key === $tab ? ' nav-tab-active' : '',
				$key === $tab ? ' aria-current="page"' : '',
				esc_html( $label )
			);
		}
		echo '</nav>';

		echo '<div class="th-tab">';
		call_user_func( array( __CLASS__, 'tab_' . $tab ) );
		echo '</div></div>';
	}

	/**
	 * Shows the result notice of the last action.
	 */
	private static function notice() {
		$code     = isset( $_GET['th_notice'] ) ? sanitize_key( wp_unslash( $_GET['th_notice'] ) ) : ''; // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- display only.
		$messages = array(
			'saved'        => __( 'Settings saved.', 'towerhound' ),
			'scan_started' => __( 'Scan started. It continues in the background if you leave this page.', 'towerhound' ),
			'scan_running' => __( 'A scan is already running.', 'towerhound' ),
			'scan_cancel'  => __( 'Scan cancelled.', 'towerhound' ),
			'finding'      => __( 'Finding updated.', 'towerhound' ),
			'log_cleared'  => __( 'Firewall log cleared.', 'towerhound' ),
			'unlocked'     => __( 'Lockout removed.', 'towerhound' ),
		);
		if ( isset( $messages[ $code ] ) ) {
			echo '<div class="notice notice-success is-dismissible"><p>' . esc_html( $messages[ $code ] ) . '</p></div>';
		}
	}

	/* ---------------------------------------------------------------------
	 * Tabs
	 * ------------------------------------------------------------------- */

	/**
	 * Dashboard tab.
	 */
	private static function tab_dashboard() {
		$last      = Scans::latest( 'completed' );
		$running   = Scans::running();
		$severity  = Findings::open_by_severity();
		$open      = array_sum( $severity );
		$day       = time() - DAY_IN_SECONDS;
		$settings  = Settings::all();
		$fw_active = $settings['firewall_enabled'] && ! ( defined( 'TOWERHOUND_DISABLE_FIREWALL' ) && TOWERHOUND_DISABLE_FIREWALL );
		$lg_active = $settings['login_guard_enabled'] && ! ( defined( 'TOWERHOUND_DISABLE_LOGIN_GUARD' ) && TOWERHOUND_DISABLE_LOGIN_GUARD );

		echo '<h2 class="screen-reader-text">' . esc_html__( 'Status summary', 'towerhound' ) . '</h2>';
		echo '<div class="th-cards">';

		// Scan card.
		echo '<section class="th-card" aria-labelledby="th-card-scan"><h3 id="th-card-scan">' . esc_html__( 'Last scan', 'towerhound' ) . '</h3>';
		if ( $last ) {
			echo '<p class="th-big">' . esc_html( self::datetime( $last['finished_at'] ) ) . '</p>';
			/* translators: 1: number of files, 2: human readable duration. */
			echo '<p>' . esc_html( sprintf( __( '%1$s files indexed in %2$s.', 'towerhound' ), number_format_i18n( $last['files_indexed'] ), human_time_diff( $last['started_at'], max( $last['started_at'] + 1, $last['finished_at'] ) ) ) ) . '</p>';
		} else {
			echo '<p class="th-big">' . esc_html__( 'Never', 'towerhound' ) . '</p><p>' . esc_html__( 'Run the first scan to create the baseline for change detection.', 'towerhound' ) . '</p>';
		}
		if ( $running ) {
			echo '<p><strong>' . esc_html__( 'A scan is running now.', 'towerhound' ) . '</strong></p>';
		}
		self::scan_button( (bool) $running );
		echo '</section>';

		// Findings card.
		echo '<section class="th-card" aria-labelledby="th-card-findings"><h3 id="th-card-findings">' . esc_html__( 'Open findings', 'towerhound' ) . '</h3>';
		echo '<p class="th-big">' . esc_html( number_format_i18n( $open ) ) . '</p><ul class="th-sev-list">';
		foreach ( $severity as $sev => $count ) {
			if ( $count > 0 ) {
				echo '<li>' . self::severity_badge( $sev ) . ' ' . esc_html( number_format_i18n( $count ) ) . '</li>'; // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- badge is escaped inside.
			}
		}
		echo '</ul><p><a href="' . esc_url( self::url( 'findings' ) ) . '">' . esc_html__( 'View scan results', 'towerhound' ) . '</a></p></section>';

		// Changes card.
		echo '<section class="th-card" aria-labelledby="th-card-changes"><h3 id="th-card-changes">' . esc_html__( 'File changes', 'towerhound' ) . '</h3>';
		if ( $last && ! $last['is_baseline'] ) {
			$total = $last['files_added'] + $last['files_modified'] + $last['files_deleted'];
			echo '<p class="th-big">' . esc_html( number_format_i18n( $total ) ) . '</p>';
			/* translators: 1: added files, 2: modified files, 3: deleted files. */
			echo '<p>' . esc_html( sprintf( __( '%1$s added, %2$s modified, %3$s deleted since the previous scan.', 'towerhound' ), number_format_i18n( $last['files_added'] ), number_format_i18n( $last['files_modified'] ), number_format_i18n( $last['files_deleted'] ) ) ) . '</p>';
		} elseif ( $last ) {
			echo '<p class="th-big">' . esc_html__( 'Baseline', 'towerhound' ) . '</p><p>' . esc_html__( 'The first scan recorded the current files. Changes are reported from the next scan on.', 'towerhound' ) . '</p>';
		} else {
			echo '<p class="th-big">&mdash;</p>';
		}
		echo '<p><a href="' . esc_url( self::url( 'changes' ) ) . '">' . esc_html__( 'View file changes', 'towerhound' ) . '</a></p></section>';

		// Firewall card.
		echo '<section class="th-card" aria-labelledby="th-card-firewall"><h3 id="th-card-firewall">' . esc_html__( 'Firewall', 'towerhound' ) . '</h3>';
		echo '<p class="th-big">' . ( $fw_active ? '<span class="th-on">' . esc_html__( 'On', 'towerhound' ) . '</span>' : '<span class="th-off">' . esc_html__( 'Off', 'towerhound' ) . '</span>' ) . '</p>';
		/* translators: %s: number of blocked requests. */
		echo '<p>' . esc_html( sprintf( __( '%s requests blocked in the last 24 hours.', 'towerhound' ), number_format_i18n( Log::count( $day ) - Log::count( $day, 'login' ) ) ) ) . '</p>';
		if ( $lg_active ) {
			/* translators: %s: number of lockouts. */
			$login_text = sprintf( __( 'Login protection on: %s lockouts in the last 24 hours.', 'towerhound' ), number_format_i18n( LoginGuard::count_lockouts( $day ) ) );
		} else {
			$login_text = __( 'Login protection off.', 'towerhound' );
		}
		echo '<p>' . esc_html( $login_text ) . '</p>';
		echo '<p><a href="' . esc_url( self::url( 'firewall' ) ) . '">' . esc_html__( 'View firewall log', 'towerhound' ) . '</a></p></section>';

		echo '</div>';
	}

	/**
	 * Findings tab.
	 */
	private static function tab_findings() {
		$running = Scans::running();
		$last    = Scans::latest();
		$status  = isset( $_GET['status'] ) && 'ignored' === $_GET['status'] ? 'ignored' : 'open'; // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- filter only.
		$paged   = self::paged();

		echo '<h2>' . esc_html__( 'Scan', 'towerhound' ) . '</h2>';
		self::scan_status_box( $running, $last );

		$total = Findings::count( $status );
		$rows  = Findings::query( $status, self::PER_PAGE, ( $paged - 1 ) * self::PER_PAGE );

		echo '<h2>' . esc_html__( 'Findings', 'towerhound' ) . '</h2>';
		echo '<ul class="subsubsub">';
		foreach ( array( 'open', 'ignored' ) as $s ) {
			printf(
				'<li><a href="%1$s"%2$s>%3$s <span class="count">(%4$s)</span></a>%5$s</li>',
				esc_url( self::url( 'findings', array( 'status' => $s ) ) ),
				$s === $status ? ' class="current" aria-current="page"' : '',
				esc_html( Labels::finding_status( $s ) ),
				esc_html( number_format_i18n( Findings::count( $s ) ) ),
				'open' === $s ? ' |' : ''
			);
		}
		echo '</ul><div class="clear"></div>';

		if ( empty( $rows ) ) {
			echo '<p class="th-empty">' . esc_html( 'open' === $status ? __( 'No open findings.', 'towerhound' ) : __( 'No ignored findings.', 'towerhound' ) ) . '</p>';
			return;
		}

		echo '<table class="widefat striped th-table"><thead><tr>';
		echo '<th scope="col">' . esc_html__( 'Severity', 'towerhound' ) . '</th>';
		echo '<th scope="col">' . esc_html__( 'Finding', 'towerhound' ) . '</th>';
		echo '<th scope="col">' . esc_html__( 'File', 'towerhound' ) . '</th>';
		echo '<th scope="col">' . esc_html__( 'First seen', 'towerhound' ) . '</th>';
		echo '<th scope="col">' . esc_html__( 'Action', 'towerhound' ) . '</th>';
		echo '</tr></thead><tbody>';
		foreach ( $rows as $row ) {
			$new_status = 'open' === $row['status'] ? 'ignored' : 'open';
			echo '<tr>';
			echo '<td>' . self::severity_badge( $row['severity'] ) . '</td>'; // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- badge is escaped inside.
			echo '<td>' . esc_html( Labels::finding( $row['rule_id'] ) );
			if ( '' !== (string) $row['excerpt'] ) {
				echo '<br><code class="th-excerpt">' . esc_html( $row['excerpt'] ) . '</code>';
			}
			echo '</td>';
			echo '<td><code class="th-path">' . esc_html( $row['path'] ) . '</code>';
			if ( (int) $row['line'] > 0 ) {
				/* translators: %d: line number. */
				echo '<br><span class="description">' . esc_html( sprintf( __( 'Line %d', 'towerhound' ), (int) $row['line'] ) ) . '</span>';
			}
			echo '</td>';
			echo '<td>' . esc_html( self::datetime( (int) $row['first_seen'] ) ) . '</td>';
			echo '<td><form method="post" action="' . esc_url( admin_url( 'admin-post.php' ) ) . '">';
			echo '<input type="hidden" name="action" value="towerhound_finding_status">';
			echo '<input type="hidden" name="id" value="' . esc_attr( $row['id'] ) . '">';
			echo '<input type="hidden" name="status" value="' . esc_attr( $new_status ) . '">';
			wp_nonce_field( 'towerhound_finding_' . $row['id'] );
			echo '<button type="submit" class="button button-small">' . esc_html( 'ignored' === $new_status ? __( 'Ignore', 'towerhound' ) : __( 'Restore', 'towerhound' ) ) . '</button>';
			echo '</form></td>';
			echo '</tr>';
		}
		echo '</tbody></table>';
		self::pagination( $total, $paged );
	}

	/**
	 * File changes tab.
	 */
	private static function tab_changes() {
		$scans = Scans::recent_completed( 30 );
		echo '<h2>' . esc_html__( 'File changes', 'towerhound' ) . '</h2>';
		echo '<p class="description">' . esc_html__( 'Every scan compares file size, modification time and SHA-256 hash with the previous scan and lists files that were added, modified or deleted in between.', 'towerhound' ) . '</p>';

		if ( empty( $scans ) ) {
			echo '<p class="th-empty">' . esc_html__( 'No completed scan yet.', 'towerhound' ) . '</p>';
			return;
		}

		// phpcs:disable WordPress.Security.NonceVerification.Recommended -- filters only.
		$scan_id = isset( $_GET['scan'] ) ? absint( $_GET['scan'] ) : (int) $scans[0]['id'];
		$type    = isset( $_GET['type'] ) ? sanitize_key( wp_unslash( $_GET['type'] ) ) : '';
		// phpcs:enable WordPress.Security.NonceVerification.Recommended
		if ( ! in_array( $type, array( '', 'added', 'modified', 'deleted' ), true ) ) {
			$type = '';
		}
		$current = null;
		foreach ( $scans as $scan ) {
			if ( (int) $scan['id'] === $scan_id ) {
				$current = $scan;
			}
		}
		if ( null === $current ) {
			$current = $scans[0];
			$scan_id = (int) $current['id'];
		}

		echo '<form method="get" class="th-filter"><input type="hidden" name="page" value="' . esc_attr( self::SLUG ) . '"><input type="hidden" name="tab" value="changes">';
		echo '<label for="th-scan">' . esc_html__( 'Scan', 'towerhound' ) . '</label> <select id="th-scan" name="scan">';
		foreach ( $scans as $scan ) {
			$label = self::datetime( (int) $scan['finished_at'] );
			if ( (int) $scan['is_baseline'] ) {
				$label .= ' — ' . __( 'baseline', 'towerhound' );
			} else {
				$label .= ' — ' . sprintf(
					/* translators: %s: number of changed files. */
					_n( '%s change', '%s changes', $scan['files_added'] + $scan['files_modified'] + $scan['files_deleted'], 'towerhound' ),
					number_format_i18n( $scan['files_added'] + $scan['files_modified'] + $scan['files_deleted'] )
				);
			}
			echo '<option value="' . esc_attr( $scan['id'] ) . '"' . selected( (int) $scan['id'], $scan_id, false ) . '>' . esc_html( $label ) . '</option>';
		}
		echo '</select> <label for="th-type">' . esc_html__( 'Type', 'towerhound' ) . '</label> <select id="th-type" name="type">';
		echo '<option value="">' . esc_html__( 'All', 'towerhound' ) . '</option>';
		foreach ( array( 'added', 'modified', 'deleted' ) as $t ) {
			echo '<option value="' . esc_attr( $t ) . '"' . selected( $t, $type, false ) . '>' . esc_html( Labels::change( $t ) ) . '</option>';
		}
		echo '</select> ';
		submit_button( __( 'Filter', 'towerhound' ), 'secondary', '', false );
		echo '</form>';

		if ( (int) $current['is_baseline'] ) {
			echo '<p class="th-empty">' . esc_html__( 'This was the baseline scan: it recorded the files, so it has no changes to show.', 'towerhound' ) . '</p>';
			return;
		}

		$paged = self::paged();
		$total = Scans::count_changes( $scan_id, $type );
		$rows  = Scans::changes( $scan_id, $type, self::PER_PAGE, ( $paged - 1 ) * self::PER_PAGE );
		if ( empty( $rows ) ) {
			echo '<p class="th-empty">' . esc_html__( 'No file changes in this scan.', 'towerhound' ) . '</p>';
			return;
		}

		echo '<table class="widefat striped th-table"><thead><tr>';
		echo '<th scope="col">' . esc_html__( 'Change', 'towerhound' ) . '</th>';
		echo '<th scope="col">' . esc_html__( 'File', 'towerhound' ) . '</th>';
		echo '<th scope="col">' . esc_html__( 'Size', 'towerhound' ) . '</th>';
		echo '<th scope="col">' . esc_html__( 'Modified at', 'towerhound' ) . '</th>';
		echo '<th scope="col">' . esc_html__( 'SHA-256', 'towerhound' ) . '</th>';
		echo '</tr></thead><tbody>';
		foreach ( $rows as $row ) {
			$size = 'deleted' === $row['change_type'] ? (int) $row['old_size'] : (int) $row['size'];
			$sha  = 'deleted' === $row['change_type'] ? $row['old_sha256'] : $row['sha256'];
			echo '<tr>';
			echo '<td><span class="th-change th-change-' . esc_attr( $row['change_type'] ) . '">' . esc_html( Labels::change( $row['change_type'] ) ) . '</span></td>';
			echo '<td><code class="th-path">' . esc_html( $row['path'] ) . '</code></td>';
			echo '<td>' . esc_html( size_format( $size ) ? size_format( $size ) : '0 B' );
			if ( 'modified' === $row['change_type'] && (int) $row['old_size'] !== (int) $row['size'] ) {
				/* translators: %s: previous file size. */
				echo '<br><span class="description">' . esc_html( sprintf( __( 'was %s', 'towerhound' ), size_format( (int) $row['old_size'] ) ? size_format( (int) $row['old_size'] ) : '0 B' ) ) . '</span>';
			}
			echo '</td>';
			echo '<td>' . esc_html( (int) $row['mtime'] > 0 ? self::datetime( (int) $row['mtime'] ) : '—' ) . '</td>';
			echo '<td><code title="' . esc_attr( $sha ) . '">' . esc_html( '' !== $sha ? substr( $sha, 0, 12 ) . '…' : '—' ) . '</code></td>';
			echo '</tr>';
		}
		echo '</tbody></table>';
		self::pagination( $total, $paged );
	}

	/**
	 * Firewall tab.
	 */
	private static function tab_firewall() {
		$s = Settings::all();

		echo '<h2>' . esc_html__( 'Firewall settings', 'towerhound' ) . '</h2>';
		if ( defined( 'TOWERHOUND_DISABLE_FIREWALL' ) && TOWERHOUND_DISABLE_FIREWALL ) {
			echo '<div class="notice notice-warning inline"><p>' . esc_html__( 'The firewall is disabled by the TOWERHOUND_DISABLE_FIREWALL constant in wp-config.php.', 'towerhound' ) . '</p></div>';
		}
		if ( defined( 'TOWERHOUND_DISABLE_LOGIN_GUARD' ) && TOWERHOUND_DISABLE_LOGIN_GUARD ) {
			echo '<div class="notice notice-warning inline"><p>' . esc_html__( 'Login protection is disabled by the TOWERHOUND_DISABLE_LOGIN_GUARD constant in wp-config.php.', 'towerhound' ) . '</p></div>';
		}

		self::form_open( 'firewall' );
		echo '<table class="form-table" role="presentation"><tbody>';

		echo '<tr><th scope="row">' . esc_html__( 'Request firewall', 'towerhound' ) . '</th><td>';
		self::checkbox( 'firewall_enabled', $s['firewall_enabled'], __( 'Block requests that contain SQL injection, cross-site scripting, path traversal or code injection patterns', 'towerhound' ) );
		echo '<p class="description">' . esc_html__( 'Logged-in administrators and editors are never blocked.', 'towerhound' ) . '</p></td></tr>';

		echo '<tr><th scope="row">' . esc_html__( 'Login protection', 'towerhound' ) . '</th><td>';
		self::checkbox( 'login_guard_enabled', $s['login_guard_enabled'], __( 'Limit failed login attempts (login form, XML-RPC, application passwords)', 'towerhound' ) );
		echo '</td></tr>';

		echo '<tr><th scope="row"><label for="th-login-max">' . esc_html__( 'Failed attempts allowed', 'towerhound' ) . '</label></th><td>';
		echo '<input type="number" min="2" max="100" class="small-text" id="th-login-max" name="login_max_attempts" value="' . esc_attr( $s['login_max_attempts'] ) . '"> ';
		echo '<label for="th-login-window">' . esc_html__( 'within', 'towerhound' ) . '</label> <input type="number" min="1" max="1440" class="small-text" id="th-login-window" name="login_window_minutes" value="' . esc_attr( $s['login_window_minutes'] ) . '"> ' . esc_html__( 'minutes', 'towerhound' );
		echo '</td></tr>';

		echo '<tr><th scope="row"><label for="th-lockout">' . esc_html__( 'Lockout duration', 'towerhound' ) . '</label></th><td>';
		echo '<input type="number" min="1" max="10080" class="small-text" id="th-lockout" name="login_lockout_minutes" value="' . esc_attr( $s['login_lockout_minutes'] ) . '"> ' . esc_html__( 'minutes', 'towerhound' );
		echo '</td></tr>';

		echo '<tr><th scope="row"><label for="th-ip-source">' . esc_html__( 'Client IP source', 'towerhound' ) . '</label></th><td>';
		echo '<select id="th-ip-source" name="ip_source">';
		$sources = array(
			'remote_addr'      => __( 'Direct connection (REMOTE_ADDR, Cloudflare detected automatically) — recommended', 'towerhound' ),
			'cf_connecting_ip' => __( 'Cloudflare (CF-Connecting-IP header)', 'towerhound' ),
			'x_forwarded_for'  => __( 'Proxy (X-Forwarded-For header)', 'towerhound' ),
			'x_real_ip'        => __( 'Proxy (X-Real-IP header)', 'towerhound' ),
		);
		foreach ( $sources as $key => $label ) {
			echo '<option value="' . esc_attr( $key ) . '"' . selected( $key, $s['ip_source'], false ) . '>' . esc_html( $label ) . '</option>';
		}
		echo '</select><p class="description">' . esc_html__( 'Choose a header only if the site is really behind that proxy; otherwise visitors can fake their IP address.', 'towerhound' ) . '</p>';
		/* translators: %s: detected client IP address. */
		echo '<p class="description">' . esc_html( sprintf( __( 'Your IP address with the current setting: %s', 'towerhound' ), \TowerHound\Support\Ip::client( $s['ip_source'] ) ) ) . '</p></td></tr>';

		echo '<tr><th scope="row"><label for="th-allowlist">' . esc_html__( 'Allowlisted IP addresses', 'towerhound' ) . '</label></th><td>';
		echo '<textarea id="th-allowlist" name="allowlist_ips" rows="4" cols="40" class="code">' . esc_textarea( implode( "\n", (array) $s['allowlist_ips'] ) ) . '</textarea>';
		echo '<p class="description">' . esc_html__( 'One IP address or CIDR range per line. These addresses are never blocked or locked out.', 'towerhound' ) . '</p></td></tr>';

		echo '<tr><th scope="row"><label for="th-retention">' . esc_html__( 'Keep log entries for', 'towerhound' ) . '</label></th><td>';
		echo '<input type="number" min="1" max="365" class="small-text" id="th-retention" name="log_retention_days" value="' . esc_attr( $s['log_retention_days'] ) . '"> ' . esc_html__( 'days', 'towerhound' ) . '</td></tr>';

		echo '</tbody></table>';
		submit_button( __( 'Save firewall settings', 'towerhound' ) );
		echo '</form>';

		self::lockouts_table();
		self::log_table();
	}

	/**
	 * Active lockouts.
	 */
	private static function lockouts_table() {
		$rows = LoginGuard::active_lockouts();
		echo '<h2>' . esc_html__( 'Locked out IP addresses', 'towerhound' ) . '</h2>';
		if ( empty( $rows ) ) {
			echo '<p class="th-empty">' . esc_html__( 'No IP address is locked out.', 'towerhound' ) . '</p>';
			return;
		}
		echo '<table class="widefat striped th-table"><thead><tr><th scope="col">' . esc_html__( 'IP address', 'towerhound' ) . '</th><th scope="col">' . esc_html__( 'Failed attempts', 'towerhound' ) . '</th><th scope="col">' . esc_html__( 'Locked until', 'towerhound' ) . '</th><th scope="col">' . esc_html__( 'Action', 'towerhound' ) . '</th></tr></thead><tbody>';
		foreach ( $rows as $row ) {
			echo '<tr><td><code>' . esc_html( $row['ip'] ) . '</code></td><td>' . esc_html( number_format_i18n( (int) $row['attempts'] ) ) . '</td><td>' . esc_html( self::datetime( (int) $row['locked_until'] ) ) . '</td><td>';
			echo '<form method="post" action="' . esc_url( admin_url( 'admin-post.php' ) ) . '"><input type="hidden" name="action" value="towerhound_unlock"><input type="hidden" name="id" value="' . esc_attr( $row['id'] ) . '">';
			wp_nonce_field( 'towerhound_unlock_' . $row['id'] );
			echo '<button type="submit" class="button button-small">' . esc_html__( 'Unlock', 'towerhound' ) . '</button></form></td></tr>';
		}
		echo '</tbody></table>';
	}

	/**
	 * Firewall log.
	 */
	private static function log_table() {
		$paged = self::paged();
		$total = Log::count();
		$rows  = Log::query( self::PER_PAGE, ( $paged - 1 ) * self::PER_PAGE );

		echo '<h2 id="th-log">' . esc_html__( 'Firewall log', 'towerhound' ) . '</h2>';
		if ( empty( $rows ) ) {
			echo '<p class="th-empty">' . esc_html__( 'No blocked requests yet.', 'towerhound' ) . '</p>';
			return;
		}
		echo '<form method="post" action="' . esc_url( admin_url( 'admin-post.php' ) ) . '" class="th-clear-log"><input type="hidden" name="action" value="towerhound_clear_log">';
		wp_nonce_field( 'towerhound_clear_log' );
		echo '<button type="submit" class="button" data-th-confirm="clear">' . esc_html__( 'Clear log', 'towerhound' ) . '</button></form>';

		echo '<table class="widefat striped th-table"><thead><tr>';
		echo '<th scope="col">' . esc_html__( 'Time', 'towerhound' ) . '</th>';
		echo '<th scope="col">' . esc_html__( 'IP address', 'towerhound' ) . '</th>';
		echo '<th scope="col">' . esc_html__( 'Reason', 'towerhound' ) . '</th>';
		echo '<th scope="col">' . esc_html__( 'Request', 'towerhound' ) . '</th>';
		echo '<th scope="col">' . esc_html__( 'Matched', 'towerhound' ) . '</th>';
		echo '</tr></thead><tbody>';
		foreach ( $rows as $row ) {
			echo '<tr>';
			echo '<td>' . esc_html( self::datetime( (int) $row['created_at'] ) ) . '</td>';
			echo '<td><code>' . esc_html( $row['ip'] ) . '</code></td>';
			echo '<td>' . esc_html( Labels::firewall_category( $row['category'] ) ) . '<br><span class="description">' . esc_html( $row['rule_id'] ) . '</span></td>';
			echo '<td><code class="th-path">' . esc_html( trim( $row['method'] . ' ' . $row['uri'] ) ) . '</code>';
			if ( '' !== (string) $row['user_agent'] ) {
				echo '<br><span class="description th-ua">' . esc_html( $row['user_agent'] ) . '</span>';
			}
			echo '</td>';
			echo '<td><span class="description">' . esc_html( $row['location'] ) . '</span>';
			if ( '' !== (string) $row['excerpt'] ) {
				echo '<br><code class="th-excerpt">' . esc_html( $row['excerpt'] ) . '</code>';
			}
			echo '</td></tr>';
		}
		echo '</tbody></table>';
		self::pagination( $total, $paged, '#th-log' );
	}

	/**
	 * Settings tab.
	 */
	private static function tab_settings() {
		$s = Settings::all();
		echo '<h2>' . esc_html__( 'Scan settings', 'towerhound' ) . '</h2>';
		self::form_open( 'scan' );
		echo '<table class="form-table" role="presentation"><tbody>';

		echo '<tr><th scope="row">' . esc_html__( 'Automatic scan', 'towerhound' ) . '</th><td>';
		self::checkbox( 'scan_daily', 'daily' === $s['scan_schedule'], __( 'Scan the site once a day (WP-Cron)', 'towerhound' ) );
		echo '</td></tr>';

		echo '<tr><th scope="row"><label for="th-exclude">' . esc_html__( 'Excluded paths', 'towerhound' ) . '</label></th><td>';
		echo '<textarea id="th-exclude" name="scan_exclude" rows="4" cols="50" class="code">' . esc_textarea( implode( "\n", (array) $s['scan_exclude'] ) ) . '</textarea>';
		echo '<p class="description">' . esc_html__( 'One path per line, relative to the WordPress root (for example wp-content/cache). Files below these paths are not indexed or scanned.', 'towerhound' ) . '</p></td></tr>';

		echo '<tr><th scope="row"><label for="th-max">' . esc_html__( 'Maximum file size to scan', 'towerhound' ) . '</label></th><td>';
		echo '<input type="number" min="1" max="32" class="small-text" id="th-max" name="scan_max_file_mb" value="' . esc_attr( $s['scan_max_file_mb'] ) . '"> MB';
		echo '<p class="description">' . esc_html__( 'Larger code files are reported as "not checked" instead of being read.', 'towerhound' ) . '</p></td></tr>';

		echo '<tr><th scope="row">' . esc_html__( 'Uninstall', 'towerhound' ) . '</th><td>';
		self::checkbox( 'keep_data_on_uninstall', $s['keep_data_on_uninstall'], __( 'Keep TowerHound data (scan history, logs, settings) when the plugin is deleted', 'towerhound' ) );
		echo '</td></tr>';

		echo '</tbody></table>';
		submit_button( __( 'Save settings', 'towerhound' ) );
		echo '</form>';

		echo '<h2>' . esc_html__( 'About this version', 'towerhound' ) . '</h2>';
		/* translators: 1: plugin version, 2: signature set version, 3: number of signatures. */
		echo '<p>' . esc_html( sprintf( __( 'TowerHound %1$s, signature set %2$s (%3$s signatures).', 'towerhound' ), TOWERHOUND_VERSION, ScanRunner::engine()->version(), number_format_i18n( ScanRunner::engine()->count() ) ) ) . '</p>';
		echo '<p class="description">' . esc_html__( 'This version works on its own and sends nothing to TowerHound. Core file checksums are downloaded from WordPress.org during a scan.', 'towerhound' ) . '</p>';
	}

	/* ---------------------------------------------------------------------
	 * Scan UI helpers
	 * ------------------------------------------------------------------- */

	/**
	 * Start (or cancel) button. Works without JavaScript through admin-post.php.
	 *
	 * @param bool $running Whether a scan is running.
	 */
	private static function scan_button( $running ) {
		$action = $running ? 'towerhound_scan_cancel' : 'towerhound_scan_start';
		echo '<form method="post" action="' . esc_url( admin_url( 'admin-post.php' ) ) . '" class="th-scan-form">';
		echo '<input type="hidden" name="action" value="' . esc_attr( $action ) . '">';
		wp_nonce_field( $action );
		if ( $running ) {
			echo '<button type="submit" class="button" data-th-scan="cancel">' . esc_html__( 'Cancel scan', 'towerhound' ) . '</button>';
		} else {
			echo '<button type="submit" class="button button-primary" data-th-scan="start">' . esc_html__( 'Run scan now', 'towerhound' ) . '</button>';
		}
		echo '</form>';
	}

	/**
	 * Status box with progress (updated by admin.js while a scan runs).
	 *
	 * @param array|null $running Running scan.
	 * @param array|null $last    Latest scan.
	 */
	private static function scan_status_box( $running, $last ) {
		echo '<div class="th-scan-box" data-th-running="' . ( $running ? '1' : '0' ) . '">';
		if ( $running ) {
			$p = self::progress( $running );
			echo '<p class="th-progress-text" role="status" aria-live="polite">' . esc_html( $p['text'] ) . '</p>';
			echo '<progress class="th-progress" max="100"' . ( null === $p['percent'] ? '' : ' value="' . esc_attr( $p['percent'] ) . '"' ) . '></progress>';
		} else {
			echo '<p class="th-progress-text" role="status" aria-live="polite">';
			if ( $last ) {
				/* translators: 1: scan status, 2: date and time, 3: trigger. */
				echo esc_html( sprintf( __( 'Last scan: %1$s on %2$s (%3$s).', 'towerhound' ), Labels::scan_status( $last['status'] ), self::datetime( $last['finished_at'] ? $last['finished_at'] : $last['started_at'] ), Labels::scan_trigger( $last['trigger_type'] ) ) );
				if ( 'completed' === $last['status'] ) {
					echo ' ' . esc_html(
						sprintf(
							/* translators: 1: files indexed, 2: files scanned, 3: new findings. */
							__( '%1$s files indexed, %2$s scanned, %3$s new findings.', 'towerhound' ),
							number_format_i18n( $last['files_indexed'] ),
							number_format_i18n( $last['files_scanned'] ),
							number_format_i18n( $last['findings_new'] )
						)
					);
				}
			} else {
				echo esc_html__( 'No scan has run yet.', 'towerhound' );
			}
			echo '</p><progress class="th-progress" max="100" hidden></progress>';
			if ( $last && '' !== (string) $last['notes'] ) {
				echo '<div class="notice notice-warning inline"><p>' . nl2br( esc_html( $last['notes'] ) ) . '</p></div>';
			}
		}
		self::scan_button( (bool) $running );
		echo '</div>';
	}

	/**
	 * Progress information of a scan.
	 *
	 * @param array $scan Scan.
	 * @return array {text, percent|null, status}
	 */
	private static function progress( array $scan ) {
		$percent = null;
		if ( 'running' !== $scan['status'] ) {
			$text = Labels::scan_status( $scan['status'] );
		} elseif ( 'signatures' === $scan['stage'] && ! empty( $scan['state']['sig_total'] ) ) {
			$total   = (int) $scan['state']['sig_total'];
			$percent = (int) min( 100, floor( 100 * $scan['files_scanned'] / max( 1, $total ) ) );
			/* translators: 1: stage name, 2: files done, 3: files total. */
			$text = sprintf( __( '%1$s: %2$s of %3$s files', 'towerhound' ), Labels::scan_stage( $scan['stage'] ), number_format_i18n( $scan['files_scanned'] ), number_format_i18n( $total ) );
		} else {
			/* translators: 1: stage name, 2: number of files indexed so far. */
			$text = sprintf( __( '%1$s: %2$s files indexed', 'towerhound' ), Labels::scan_stage( $scan['stage'] ), number_format_i18n( $scan['files_indexed'] ) );
		}
		return array(
			'status'  => $scan['status'],
			'text'    => $text,
			'percent' => $percent,
		);
	}

	/* ---------------------------------------------------------------------
	 * Action handlers
	 * ------------------------------------------------------------------- */

	/**
	 * AJAX: start, step or cancel a scan.
	 */
	public static function ajax_scan() {
		check_ajax_referer( 'towerhound_scan', 'nonce' );
		if ( ! current_user_can( self::CAP ) ) {
			wp_send_json_error( array( 'message' => __( 'You are not allowed to run scans.', 'towerhound' ) ), 403 );
		}
		$op = isset( $_POST['op'] ) ? sanitize_key( wp_unslash( $_POST['op'] ) ) : '';

		if ( 'cancel' === $op ) {
			ScanRunner::cancel();
			wp_send_json_success( array( 'status' => 'cancelled' ) );
		}
		if ( 'start' === $op ) {
			ScanRunner::start( 'manual' );
		} elseif ( 'step' !== $op ) {
			wp_send_json_error( array( 'message' => __( 'Unknown operation.', 'towerhound' ) ), 400 );
		}

		$scan = ScanRunner::tick( ScanRunner::budget( 8 ) );
		if ( null === $scan ) {
			$scan = Scans::latest();
		}
		wp_send_json_success( $scan ? self::progress( $scan ) : array( 'status' => 'none' ) );
	}

	/**
	 * Saves a settings section.
	 */
	public static function handle_save_settings() {
		self::guard( 'towerhound_settings' );
		// phpcs:disable WordPress.Security.NonceVerification.Missing -- verified in guard().
		$section = isset( $_POST['section'] ) ? sanitize_key( wp_unslash( $_POST['section'] ) ) : '';
		$post    = wp_unslash( $_POST );
		// phpcs:enable WordPress.Security.NonceVerification.Missing
		$values = array();

		if ( 'firewall' === $section ) {
			$values = array(
				'firewall_enabled'      => ! empty( $post['firewall_enabled'] ),
				'login_guard_enabled'   => ! empty( $post['login_guard_enabled'] ),
				'login_max_attempts'    => isset( $post['login_max_attempts'] ) ? $post['login_max_attempts'] : '',
				'login_window_minutes'  => isset( $post['login_window_minutes'] ) ? $post['login_window_minutes'] : '',
				'login_lockout_minutes' => isset( $post['login_lockout_minutes'] ) ? $post['login_lockout_minutes'] : '',
				'ip_source'             => isset( $post['ip_source'] ) ? $post['ip_source'] : '',
				'allowlist_ips'         => isset( $post['allowlist_ips'] ) ? (string) $post['allowlist_ips'] : '',
				'log_retention_days'    => isset( $post['log_retention_days'] ) ? $post['log_retention_days'] : '',
			);
		} elseif ( 'scan' === $section ) {
			$values = array(
				'scan_schedule'          => ! empty( $post['scan_daily'] ) ? 'daily' : 'off',
				'scan_exclude'           => isset( $post['scan_exclude'] ) ? (string) $post['scan_exclude'] : '',
				'scan_max_file_mb'       => isset( $post['scan_max_file_mb'] ) ? $post['scan_max_file_mb'] : '',
				'keep_data_on_uninstall' => ! empty( $post['keep_data_on_uninstall'] ),
			);
		}
		Settings::update( $values );
		self::redirect( 'firewall' === $section ? 'firewall' : 'settings', 'saved' );
	}

	/**
	 * Ignores or restores a finding.
	 */
	public static function handle_finding_status() {
		// phpcs:disable WordPress.Security.NonceVerification.Missing -- verified in guard().
		$id     = isset( $_POST['id'] ) ? absint( $_POST['id'] ) : 0;
		$status = isset( $_POST['status'] ) ? sanitize_key( wp_unslash( $_POST['status'] ) ) : '';
		// phpcs:enable WordPress.Security.NonceVerification.Missing
		self::guard( 'towerhound_finding_' . $id );
		Findings::set_status( $id, $status );
		self::redirect( 'findings', 'finding', 'open' === $status ? array( 'status' => 'ignored' ) : array() );
	}

	/**
	 * Starts a scan (no-JavaScript path).
	 */
	public static function handle_scan_start() {
		self::guard( 'towerhound_scan_start' );
		$was_running = null !== Scans::running();
		ScanRunner::start( 'manual' );
		self::redirect( 'findings', $was_running ? 'scan_running' : 'scan_started' );
	}

	/**
	 * Cancels the running scan.
	 */
	public static function handle_scan_cancel() {
		self::guard( 'towerhound_scan_cancel' );
		ScanRunner::cancel();
		self::redirect( 'findings', 'scan_cancel' );
	}

	/**
	 * Clears the firewall log.
	 */
	public static function handle_clear_log() {
		self::guard( 'towerhound_clear_log' );
		Log::clear();
		self::redirect( 'firewall', 'log_cleared' );
	}

	/**
	 * Ends a lockout.
	 */
	public static function handle_unlock() {
		$id = isset( $_POST['id'] ) ? absint( $_POST['id'] ) : 0; // phpcs:ignore WordPress.Security.NonceVerification.Missing -- verified in guard().
		self::guard( 'towerhound_unlock_' . $id );
		LoginGuard::unlock( $id );
		self::redirect( 'firewall', 'unlocked' );
	}

	/**
	 * Checks capability and nonce of an admin-post action; stops the request otherwise.
	 *
	 * @param string $action Nonce action.
	 */
	private static function guard( $action ) {
		if ( ! current_user_can( self::CAP ) ) {
			wp_die( esc_html__( 'You do not have permission to do this.', 'towerhound' ), 403 );
		}
		check_admin_referer( $action );
	}

	/**
	 * Redirects back to a tab with a notice and ends the request.
	 *
	 * @param string $tab    Tab.
	 * @param string $notice Notice code.
	 * @param array  $args   Extra query args.
	 */
	private static function redirect( $tab, $notice, array $args = array() ) {
		wp_safe_redirect( self::url( $tab, array_merge( $args, array( 'th_notice' => $notice ) ) ) );
		exit;
	}

	/* ---------------------------------------------------------------------
	 * Rendering helpers
	 * ------------------------------------------------------------------- */

	/**
	 * Opens a settings form.
	 *
	 * @param string $section Settings section.
	 */
	private static function form_open( $section ) {
		echo '<form method="post" action="' . esc_url( admin_url( 'admin-post.php' ) ) . '">';
		echo '<input type="hidden" name="action" value="towerhound_save_settings">';
		echo '<input type="hidden" name="section" value="' . esc_attr( $section ) . '">';
		wp_nonce_field( 'towerhound_settings' );
	}

	/**
	 * Checkbox with label.
	 *
	 * @param string $name    Field name.
	 * @param bool   $checked Checked.
	 * @param string $label   Label.
	 */
	private static function checkbox( $name, $checked, $label ) {
		printf(
			'<label for="th-%1$s"><input type="checkbox" id="th-%1$s" name="%1$s" value="1"%2$s> %3$s</label>',
			esc_attr( $name ),
			checked( (bool) $checked, true, false ),
			esc_html( $label )
		);
	}

	/**
	 * Severity badge HTML (escaped).
	 *
	 * @param string $severity Severity.
	 * @return string
	 */
	private static function severity_badge( $severity ) {
		return '<span class="th-sev th-sev-' . esc_attr( $severity ) . '">' . esc_html( Labels::severity( $severity ) ) . '</span>';
	}

	/**
	 * Current page number.
	 *
	 * @return int
	 */
	private static function paged() {
		return isset( $_GET['paged'] ) ? max( 1, absint( $_GET['paged'] ) ) : 1; // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- pagination only.
	}

	/**
	 * Pagination links.
	 *
	 * @param int    $total    Total rows.
	 * @param int    $paged    Current page.
	 * @param string $fragment URL fragment.
	 */
	private static function pagination( $total, $paged, $fragment = '' ) {
		$pages = (int) ceil( $total / self::PER_PAGE );
		if ( $pages < 2 ) {
			return;
		}
		$links = paginate_links(
			array(
				'base'      => add_query_arg( 'paged', '%#%' ) . $fragment,
				'format'    => '',
				'current'   => $paged,
				'total'     => $pages,
				'prev_text' => __( '&laquo; Previous', 'towerhound' ),
				'next_text' => __( 'Next &raquo;', 'towerhound' ),
			)
		);
		echo '<nav class="th-pagination" aria-label="' . esc_attr__( 'Pagination', 'towerhound' ) . '">' . wp_kses_post( $links ) . '</nav>';
	}

	/**
	 * Formats a Unix time in the site's timezone and formats.
	 *
	 * @param int $timestamp Unix time.
	 * @return string
	 */
	private static function datetime( $timestamp ) {
		if ( $timestamp <= 0 ) {
			return '—';
		}
		return get_date_from_gmt( gmdate( 'Y-m-d H:i:s', $timestamp ), get_option( 'date_format' ) . ' ' . get_option( 'time_format' ) );
	}
}
