<?php
/**
 * Admin page: menu, assets, page frame.
 *
 * @package TowerHound
 */

namespace TowerHound\Admin;

use TowerHound\Connect\Connection;
use TowerHound\Connect\Sync;
use TowerHound\Early\Setup;
use TowerHound\Firewall\Traffic;
use TowerHound\Scanner\Findings;
use TowerHound\Scanner\Progress;
use TowerHound\Scanner\ScanRunner;
use TowerHound\Scanner\Scans;
use TowerHound\Support\Network;
use TowerHound\Vulnerabilities\Warnings;

defined( 'ABSPATH' ) || exit;

/**
 * The TowerHound admin page. The tabs are rendered by the classes in Screens, actions are handled by Actions.
 *
 * Everything a scan or a request touched (file paths, file content, request addresses, user agents) is attacker
 * controlled and is always escaped as text.
 */
final class AdminPage {

	const SLUG = 'towerhound';

	/**
	 * Page hook suffix.
	 *
	 * @var string
	 */
	private static $hook = '';

	/**
	 * Registers admin hooks. In a network the page is in the network admin only.
	 */
	public static function register() {
		$start = Network::is_on() ? 'network_' : '';
		add_action( $start . 'admin_menu', array( __CLASS__, 'menu' ) );
		add_filter( 'submenu_file', array( __CLASS__, 'current_submenu' ) );
		add_filter( 'admin_body_class', array( __CLASS__, 'body_class' ) );
		add_filter( 'removable_query_args', array( __CLASS__, 'removable_args' ) );
		add_action( 'admin_enqueue_scripts', array( __CLASS__, 'assets' ) );
		add_filter( ( Network::is_on() ? 'network_admin_' : '' ) . 'plugin_action_links_' . plugin_basename( TOWERHOUND_FILE ), array( __CLASS__, 'action_links' ) );
		add_action( $start . 'admin_notices', array( Screens\ConnectScreen::class, 'notice' ) );
		if ( Network::is_on() && ! is_network_admin() ) {
			add_action( 'admin_menu', array( __CLASS__, 'to_network_admin' ) ); // Right after that WordPress refuses pages that it does not know.
		}
		Actions::register();
	}

	/**
	 * Sends network administrators to the page when they look for it in the admin of the main site. The command palette of
	 * WordPress leads there, and so do bookmarks from the time before the site became a network.
	 */
	public static function to_network_admin() {
		global $pagenow;
		// phpcs:disable WordPress.Security.NonceVerification.Recommended -- only opens a page.
		if ( 'admin.php' === $pagenow && isset( $_GET['page'] ) && self::SLUG === $_GET['page'] && current_user_can( Network::capability() ) ) {
			$tab = isset( $_GET['tab'] ) && is_string( $_GET['tab'] ) ? sanitize_key( $_GET['tab'] ) : 'dashboard';
			wp_safe_redirect( self::url( $tab ) );
			exit;
		}
		// phpcs:enable WordPress.Security.NonceVerification.Recommended
	}

	/**
	 * Tabs: key => {label, icon}.
	 *
	 * @return array[]
	 */
	private static function tabs() {
		return array(
			'dashboard' => array( __( 'Dashboard', 'towerhound' ), 'home' ),
			'findings'  => array( __( 'Scan results', 'towerhound' ), 'search' ),
			'changes'   => array( __( 'File changes', 'towerhound' ), 'file' ),
			'firewall'  => array( __( 'Firewall', 'towerhound' ), 'wall' ),
			'activity'  => array( __( 'Activity log', 'towerhound' ), 'clock' ),
			'tweaks'    => array( __( 'Security tweaks', 'towerhound' ), 'shield' ),
			'settings'  => array( __( 'Settings', 'towerhound' ), 'gear' ),
		);
	}

	/**
	 * Adds the menu entry with one submenu entry per tab. The number in the menu counts high findings and vulnerable versions.
	 */
	public static function menu() {
		$title = esc_html__( 'TowerHound', 'towerhound' );
		if ( current_user_can( Network::capability() ) ) {
			$counts = Findings::by_severity();
			Warnings::catch_up();
			$urgent = $counts['critical'] + $counts['high'] + count( Warnings::all() );
			if ( $urgent > 0 ) {
				/* translators: %s: number of findings. */
				$text   = sprintf( _n( '%s urgent finding', '%s urgent findings', $urgent, 'towerhound' ), Format::number( $urgent ) );
				$title .= ' <span class="awaiting-mod towerhound-count"><span aria-hidden="true">' . esc_html( Format::number( $urgent ) ) . '</span><span class="screen-reader-text">' . esc_html( $text ) . '</span></span>';
			}
		}

		self::$hook = (string) add_menu_page(
			__( 'TowerHound', 'towerhound' ),
			$title,
			Network::capability(),
			self::SLUG,
			array( __CLASS__, 'render' ),
			self::menu_icon_url(),
			80
		);
		add_action( 'load-' . self::$hook, array( Screens\TwoFactorScreen::class, 'handle' ) ); // Before anything is printed.
		add_action( 'load-' . self::$hook, array( Screens\RecoveryScreen::class, 'handle' ) );
		foreach ( self::tabs() as $key => $tab ) {
			if ( 'dashboard' === $key ) {
				add_submenu_page( self::SLUG, __( 'TowerHound', 'towerhound' ), $tab[0], Network::capability(), self::SLUG, array( __CLASS__, 'render' ) );
			} else {
				add_submenu_page( self::SLUG, $tab[0], $tab[0], Network::capability(), self::submenu_slug( $key ) );
			}
		}
	}

	/**
	 * Submenu entry of a tab. All tabs live on one page, so the entry is a link instead of a page of its own.
	 *
	 * @param string $tab Tab.
	 * @return string
	 */
	private static function submenu_slug( $tab ) {
		return 'admin.php?page=' . self::SLUG . '&amp;tab=' . $tab;
	}

	/**
	 * Highlights the submenu entry of the current tab.
	 *
	 * @param string|null $file Current submenu entry.
	 * @return string|null
	 */
	public static function current_submenu( $file ) {
		if ( ! self::is_current() ) {
			return $file;
		}
		$tab = self::current_tab();
		return 'dashboard' === $tab ? self::SLUG : self::submenu_slug( $tab );
	}

	/**
	 * Whether the current admin screen is the TowerHound page.
	 *
	 * @return bool
	 */
	private static function is_current() {
		$screen = function_exists( 'get_current_screen' ) ? get_current_screen() : null;
		// WordPress adds "-network" to the names of all screens of the network admin.
		return $screen && '' !== self::$hook && $screen->id === self::$hook . ( is_network_admin() ? '-network' : '' );
	}

	/**
	 * Current tab.
	 *
	 * @return string
	 */
	private static function current_tab() {
		$tab = self::arg( 'tab' );
		return isset( self::tabs()[ $tab ] ) ? $tab : 'dashboard';
	}

	/**
	 * Reads a query argument that only selects what is displayed.
	 *
	 * @param string $name Name.
	 * @return string
	 */
	public static function arg( $name ) {
		return isset( $_GET[ $name ] ) && is_string( $_GET[ $name ] ) ? trim( sanitize_text_field( wp_unslash( $_GET[ $name ] ) ) ) : ''; // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- navigation only, nothing is changed.
	}

	/**
	 * Reads a numeric query argument.
	 *
	 * @param string $name Name.
	 * @param int    $min  Minimum, also the default.
	 * @return int
	 */
	public static function int_arg( $name, $min = 0 ) {
		return max( $min, absint( self::arg( $name ) ) );
	}

	/**
	 * Marks the page for the style sheet, which only applies below this class.
	 *
	 * @param string $classes Classes.
	 * @return string
	 */
	public static function body_class( $classes ) {
		return self::is_current() ? $classes . ' towerhound-admin' : $classes;
	}

	/**
	 * Lets WordPress remove the notice code from the address bar.
	 *
	 * @param string[] $args Query arguments.
	 * @return string[]
	 */
	public static function removable_args( $args ) {
		$args[] = 'th_notice';
		return $args;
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
	 * Loads the menu style on every admin screen (the menu is visible everywhere) and the rest of the CSS/JS on the
	 * TowerHound screen only.
	 *
	 * @param string $hook Current screen hook.
	 */
	public static function assets( $hook ) {
		$base = plugins_url( 'assets/', TOWERHOUND_FILE );
		if ( current_user_can( Network::capability() ) ) {
			wp_enqueue_style( 'towerhound-menu', $base . 'menu.css', array(), TOWERHOUND_VERSION );
		}
		if ( $hook !== self::$hook ) {
			return;
		}
		wp_enqueue_style( 'towerhound-admin', $base . 'admin.css', array(), TOWERHOUND_VERSION );
		wp_enqueue_script( 'towerhound-admin', $base . 'admin.js', array(), TOWERHOUND_VERSION, true );
		wp_enqueue_style( 'towerhound-hound', $base . 'hound.css', array( 'towerhound-admin' ), TOWERHOUND_VERSION );
		wp_enqueue_script( 'towerhound-hound', $base . 'hound.js', array( 'towerhound-admin' ), TOWERHOUND_VERSION, true );
		wp_localize_script(
			'towerhound-admin',
			'towerhoundAdmin',
			array(
				'ajaxUrl' => Network::handler_url( 'admin-ajax.php' ),
				'nonce'   => wp_create_nonce( Actions::AJAX_NONCE ),
				'i18n'    => array(
					'copied'      => __( 'Copied', 'towerhound' ),
					'noResults'   => __( 'Nothing found. Try part of a file name, an IP address or the name of a setting.', 'towerhound' ),
					'searchError' => __( 'The search did not work. Reload the page and try again.', 'towerhound' ),
					/* translators: %s: percentage. */
					'scanning'    => __( 'Scanning, %s%', 'towerhound' ),
					'noAddress'   => __( 'not sent by your connection', 'towerhound' ),
					'recording'   => __( 'Recording', 'towerhound' ),
					'paused'      => __( 'Paused', 'towerhound' ),
					'interrupted' => __( 'Interrupted. Trying again.', 'towerhound' ),
					'pause'       => __( 'Pause', 'towerhound' ),
					'resume'      => __( 'Resume', 'towerhound' ),
					/* translators: %s: number of requests. */
					'showNew'     => __( 'Show new requests (%s)', 'towerhound' ),
					'enter'       => __( 'Enter', 'towerhound' ),
					'close'       => __( 'Close', 'towerhound' ),
					'offline'     => __( 'Your site could not be reached. Check your connection and try again.', 'towerhound' ),
					'loggedOut'   => __( 'WordPress did not accept this. You may be logged out. Reload the page and try again.', 'towerhound' ),
					/* translators: %s: HTTP status code, e.g. 500. */
					'failed'      => __( 'The server did not answer as expected (status %s), so this may not have been done. Reload the page to see the current state.', 'towerhound' ),
					'connected'   => __( 'This site is connected. Scans can run now.', 'towerhound' ),
					'outdated'    => __( 'This was done, but the page could not be updated. Reload it to see the current state.', 'towerhound' ),
				),
			)
		);
	}

	/**
	 * URL of a tab.
	 *
	 * @param string $tab  Tab.
	 * @param array  $args Extra query args; empty values are left out.
	 * @return string
	 */
	public static function url( $tab = 'dashboard', array $args = array() ) {
		$args = array_filter(
			$args,
			function ( $value ) {
				return '' !== (string) $value;
			}
		);
		return add_query_arg(
			array_map(
				'rawurlencode',
				array_merge(
					array(
						'page' => self::SLUG,
						'tab'  => $tab,
					),
					$args
				)
			),
			Network::admin_url( 'admin.php' )
		);
	}

	/**
	 * Renders the page.
	 */
	public static function render() {
		if ( ! current_user_can( Network::capability() ) ) {
			wp_die( esc_html__( 'You do not have permission to access this page.', 'towerhound' ), 403 );
		}
		Traffic::skip();
		ScanRunner::expire_stale();
		Sync::maintain();
		Setup::collect();
		Warnings::refresh();

		$tab     = self::current_tab();
		$running = Scans::running();
		$last    = Scans::latest( 'completed' );

		echo '<div class="th-app"' . ( $running ? ' data-th-running="1"' : '' ) . '>';
		self::header( $tab, $running, $last );
		// Notices of WordPress and other plugins are moved below this line instead of into the header.
		echo '<hr class="wp-header-end">';
		echo '<div class="th-live" role="status" data-th-live></div>'; // Results of actions, filled by admin.js.
		echo '<div class="th-main" id="th-main">';
		self::notice();
		if ( 'findings' === $tab || 'changes' === $tab ) {
			Screens\ConnectScreen::paused( $last );
		}
		switch ( $tab ) {
			case 'findings':
				if ( 'quarantine' === self::arg( 'view' ) ) {
					Screens\QuarantineScreen::render();
				} elseif ( Screens\VulnerabilitiesScreen::VIEW === self::arg( 'view' ) ) {
					Screens\VulnerabilitiesScreen::render();
				} elseif ( Screens\RecoveryScreen::VIEW === self::arg( 'view' ) ) {
					Screens\RecoveryScreen::render();
				} elseif ( $running && 'list' !== self::arg( 'view' ) ) {
					Screens\ScanScreen::render( $running );
				} else {
					Screens\FindingsScreen::render( $running, $last );
				}
				break;
			case 'changes':
				Screens\ChangesScreen::render();
				break;
			case 'firewall':
				Screens\FirewallScreen::render();
				break;
			case 'activity':
				Screens\ActivityScreen::render();
				break;
			case 'tweaks':
				if ( Screens\RecommendationsScreen::VIEW === self::arg( 'view' ) ) {
					Screens\RecommendationsScreen::render();
				} else {
					Screens\TweaksScreen::render();
				}
				break;
			case 'settings':
				Screens\SettingsScreen::render();
				break;
			default:
				Screens\DashboardScreen::render( $running, $last );
		}
		echo '</div>';
		self::finder();
		echo '</div>';
	}

	/**
	 * Header: logo, search, last scan and tabs.
	 *
	 * @param string     $current Current tab.
	 * @param array|null $running Running scan.
	 * @param array|null $last    Last completed scan.
	 */
	private static function header( $current, $running, $last ) {
		$counts = array(
			'findings' => Findings::count( 'open' ),
			'changes'  => $last && ! $last['is_baseline'] ? $last['files_added'] + $last['files_modified'] + $last['files_deleted'] : 0,
		);
		?>
		<div class="th-header">
			<div class="th-topbar">
				<a class="th-logo" href="<?php echo esc_url( self::url() ); ?>" aria-label="<?php esc_attr_e( 'TowerHound dashboard', 'towerhound' ); ?>">
					<?php Ui::mark( 38, '#FFFFFF', '#F5B83D', '#3DDC97' ); ?>
					<span class="th-logo-text" translate="no"><span>Tower</span><b>Hound</b></span>
				</a>
				<a class="th-find" role="button" aria-haspopup="dialog" data-th-find href="<?php echo esc_url( self::url( 'findings', array( 'view' => 'list' ) ) ); ?>">
					<?php Ui::icon( 'search', 18 ); ?>
					<span class="th-find-text"><?php esc_html_e( 'Find a file, finding, IP or setting', 'towerhound' ); ?></span>
					<kbd>/</kbd>
				</a>
				<div class="th-lastscan">
					<span class="th-lastscan-text"><?php esc_html_e( 'Last scan', 'towerhound' ); ?><br><b><?php echo esc_html( $last ? Format::when( $last['finished_at'] ) : __( 'Never', 'towerhound' ) ); ?></b></span>
					<?php if ( $running ) : ?>
						<a class="th-scanning" href="<?php echo esc_url( self::url( 'findings' ) ); ?>"><span class="th-spinner" aria-hidden="true"></span><span data-th-scan="label">
						<?php
						/* translators: %s: percentage. */
						echo esc_html( sprintf( __( 'Scanning, %s%%', 'towerhound' ), Progress::percent( $running ) ) );
						?>
						</span></a>
					<?php elseif ( ! Connection::can_scan() ) : ?>
						<a class="th-run" href="<?php echo esc_url( self::url() ); ?>"><?php esc_html_e( 'Connect this site', 'towerhound' ); ?></a>
						<?php
					else :
						Ui::form( 'scan_start', 'towerhound_scan_start' );
						?>
						<button type="submit" class="th-run"><?php Ui::icon( 'play', 16, '2' ); ?><?php esc_html_e( 'Run scan now', 'towerhound' ); ?></button></form>
					<?php endif; ?>
				</div>
			</div>
			<nav class="th-tabs" aria-label="<?php esc_attr_e( 'TowerHound', 'towerhound' ); ?>">
				<?php foreach ( self::tabs() as $key => $tab ) : ?>
					<a href="<?php echo esc_url( self::url( $key ) ); ?>"<?php echo $key === $current ? ' aria-current="page"' : ''; ?>>
						<?php
						Ui::icon( $tab[1], 18 );
						echo esc_html( $tab[0] );
						if ( isset( $counts[ $key ] ) ) {
							echo '<span class="th-tab-count">' . esc_html( Format::number( $counts[ $key ] ) ) . '</span>';
						}
						?>
					</a>
				<?php endforeach; ?>
			</nav>
		</div>
		<?php
	}

	/**
	 * Shows the result of the last action.
	 */
	private static function notice() {
		$messages = Actions::messages();
		$code     = self::arg( 'th_notice' );
		if ( isset( $messages[ $code ] ) ) {
			list( $tone, $text ) = $messages[ $code ];
			$tone                = 'ok' === $tone ? 'ok' : 'error';
			echo '<div class="th-flash th-flash-' . esc_attr( $tone ) . '" role="' . ( 'error' === $tone ? 'alert' : 'status' ) . '">';
			Ui::icon( 'error' === $tone ? 'medium' : 'ok', 18 );
			echo '<p>' . esc_html( $text ) . '</p></div>';
		}
	}

	/**
	 * Search dialog. Filled by admin.js.
	 */
	private static function finder() {
		?>
		<dialog class="th-dialog th-finder" id="th-finder" closedby="any" aria-label="<?php esc_attr_e( 'Find anything in TowerHound', 'towerhound' ); ?>">
			<div class="th-finder-head">
				<?php Ui::icon( 'search', 22 ); ?>
				<input type="search" id="th-finder-input" role="combobox" aria-expanded="false" aria-controls="th-finder-results" aria-autocomplete="list" autocomplete="off" spellcheck="false" aria-label="<?php esc_attr_e( 'Find a file, finding, IP or setting', 'towerhound' ); ?>">
				<button type="button" class="th-finder-close" data-th-close aria-label="<?php esc_attr_e( 'Close', 'towerhound' ); ?>"><?php Ui::icon( 'close', 20 ); ?></button>
			</div>
			<div class="th-finder-results" id="th-finder-results" role="listbox" aria-label="<?php esc_attr_e( 'Results', 'towerhound' ); ?>"></div>
			<p class="th-finder-status" role="status"></p>
			<p class="th-finder-foot"><?php esc_html_e( 'Press / on any TowerHound page to open this.', 'towerhound' ); ?></p>
			<template id="th-finder-icons">
				<?php
				foreach ( Finder::ICONS as $icon ) {
					Ui::icon( $icon, 20 );
				}
				?>
			</template>
		</dialog>
		<dialog class="th-dialog th-confirm" id="th-confirm" closedby="any" aria-labelledby="th-confirm-title" aria-describedby="th-confirm-text">
			<h2 class="th-h2" id="th-confirm-title"></h2>
			<p id="th-confirm-text"></p>
			<div class="th-actions">
				<button type="button" class="th-btn" data-th-close autofocus><?php esc_html_e( 'Cancel', 'towerhound' ); ?></button>
				<button type="button" class="th-btn th-btn-primary" data-th-ok></button>
			</div>
		</dialog>
		<?php
	}
}
