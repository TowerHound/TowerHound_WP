<?php
/**
 * Pages of the second step.
 *
 * @package TowerHound
 */

namespace TowerHound\Login;

use TowerHound\Admin\Screens\TwoFactorScreen;
use TowerHound\Admin\Ui;
use TowerHound\Support\Network;

defined( 'ABSPATH' ) || exit;

/**
 * Asks for the code after the password, and lets those set up and change their second factor who do not see the TowerHound page.
 *
 * All of it is an action of wp-login.php. There it works for every role, before the login is complete, in the small window that WordPress
 * opens when a session ended, and with plugins that move the login page. Nothing here needs JavaScript.
 *
 * The pages have a frame of their own. Styles and scripts that other plugins add to the login form are made for that form, and have
 * no business on a page that shows a secret.
 */
final class TwoFactorPages {

	const ACTION = 'towerhound_two_factor';

	/**
	 * What the login page was asked to do afterwards. It goes along from page to page.
	 */
	const KEPT = array( 'redirect_to', 'interim-login', 'customize-login' );

	/**
	 * Address of the page.
	 *
	 * @param array $args More query arguments.
	 * @return string
	 */
	public static function url( array $args = array() ) {
		return add_query_arg( array_map( 'rawurlencode', array( 'action' => self::ACTION ) + $args ), wp_login_url() );
	}

	/**
	 * Sends the browser to the page and ends the request.
	 *
	 * @param array $args See requested().
	 */
	public static function open( array $args ) {
		nocache_headers();
		wp_safe_redirect( self::url( $args ) );
		exit;
	}

	/**
	 * What this request wants to happen after the login, see KEPT.
	 *
	 * @return array
	 */
	public static function requested() {
		$kept = array();
		foreach ( self::KEPT as $name ) {
			if ( isset( $_REQUEST[ $name ] ) && is_string( $_REQUEST[ $name ] ) && '' !== $_REQUEST[ $name ] ) { // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- changes nothing.
				$kept[ $name ] = 'redirect_to' === $name ? esc_url_raw( wp_unslash( $_REQUEST[ $name ] ) ) : '1'; // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- changes nothing.
			}
		}
		return $kept;
	}

	/**
	 * Answers the request.
	 */
	public static function handle() {
		global $interim_login;
		$interim_login = isset( self::requested()['interim-login'] ); // phpcs:ignore WordPress.WP.GlobalVariablesOverride.Prohibited -- wp-login.php does the same right after this hook.
		nocache_headers();

		$waiting = TwoFactorGate::waiting();
		$user    = $waiting ? $waiting['user'] : wp_get_current_user();
		if ( ! $user->ID ) {
			self::to_login();
		}
		if ( $waiting ) {
			list( $task, $error ) = TwoFactorAccount::task();
			if ( 'cancel' === $task ) {
				TwoFactorGate::cancel();
				self::to_login();
			}
			if ( TwoFactor::since( $user->ID ) > 0 ) {
				self::ask_for_code( $user, $task, $error );
			}
		} elseif ( $interim_login && isset( $_GET['done'] ) ) { // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- only closes the window.
			self::go_on( $user );
		} elseif ( ! $interim_login && user_can( $user, Network::capability() ) ) {
			wp_safe_redirect( TwoFactorScreen::own_url() );
			exit;
		}
		self::own( $user, (bool) $waiting );
	}

	/**
	 * Goes to the login form and ends the request.
	 */
	private static function to_login() {
		wp_safe_redirect( add_query_arg( array_map( 'rawurlencode', self::requested() ), wp_login_url() ) );
		exit;
	}

	/**
	 * Asks for a code, completes the login and ends the request.
	 *
	 * @param \WP_User       $user  User.
	 * @param string         $task  What to do, empty to show the page.
	 * @param \WP_Error|null $error Error to show.
	 */
	private static function ask_for_code( $user, $task, $error ) {
		if ( 'log_in' === $task ) {
			$error = TwoFactorAccount::check_code( $user );
			if ( ! $error ) {
				TwoFactorGate::complete( $user );
				self::go_on( $user );
			}
		}
		$with_backup = 'backup' === TwoFactorAccount::posted( 'with' ) || ( isset( $_GET['with'] ) && 'backup' === $_GET['with'] ); // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- navigation only.
		self::header( __( 'Two-factor login', 'towerhound' ) );
		TwoFactorView::code( $user, $with_backup, $error, self::frame() );
		echo '<div class="th2-links"><a class="th2-link" href="' . esc_url( self::url( self::requested() + ( $with_backup ? array() : array( 'with' => 'backup' ) ) ) ) . '">' . esc_html( $with_backup ? __( 'Use the app instead', 'towerhound' ) : __( 'Use a backup code', 'towerhound' ) ) . '</a>';
		self::cancel_button();
		echo '</div>';
		self::footer();
	}

	/**
	 * Lets users set up or change their second factor, and ends the request.
	 *
	 * @param \WP_User $user       User.
	 * @param bool     $is_waiting Whether a login waits for this.
	 */
	private static function own( $user, $is_waiting ) {
		$state = TwoFactorAccount::handle( $user, $is_waiting );
		if ( in_array( $state['page'], array( 'moving', 'kept' ), true ) ) {
			self::open( self::requested() );
		}
		$target = wp_validate_redirect( self::target( $user ), admin_url() );
		if ( 'off' === $state['page'] ) {
			wp_safe_redirect( $target );
			exit;
		}
		$is_interim = isset( self::requested()['interim-login'] );
		self::header( __( 'Two-factor login', 'towerhound' ), 'unknown' !== $state['page'] );
		TwoFactorView::own(
			$user,
			$state,
			array(
				'next' => $is_interim ? self::url( self::requested() + array( 'done' => '1' ) ) : $target,
				'back' => $is_waiting || $is_interim ? '' : $target,
			) + self::frame(),
			$is_waiting
		);
		if ( $is_waiting && 'codes' !== $state['page'] ) {
			echo '<div class="th2-links">';
			self::cancel_button();
			echo '</div>';
		}
		self::footer();
	}

	/**
	 * Goes where WordPress would have gone after the password, and ends the request.
	 *
	 * @param \WP_User $user User.
	 */
	private static function go_on( $user ) {
		global $interim_login;
		$requested = self::requested();
		if ( $interim_login ) {
			$interim_login = 'success'; // phpcs:ignore WordPress.WP.GlobalVariablesOverride.Prohibited -- closes the window over the admin page, as in wp-login.php.
			self::header( __( 'Two-factor login', 'towerhound' ) );
			echo '<section class="th-card"><p>' . esc_html__( 'You have logged in successfully.', 'towerhound' ) . '</p></section>';
			if ( isset( $requested['customize-login'] ) ) {
				wp_enqueue_script( 'customize-base' );
				wp_add_inline_script( 'customize-base', 'setTimeout( function(){ new wp.customize.Messenger({ url: ' . wp_json_encode( wp_customize_url() ) . ', channel: "login" }).send("login") }, 1000 );' );
			}
			self::footer();
		}
		wp_safe_redirect( self::target( $user ) );
		exit;
	}

	/**
	 * Address of the page after the login.
	 *
	 * @param \WP_User $user User.
	 * @return string
	 */
	private static function target( $user ) {
		$requested = self::requested();
		$wanted    = isset( $requested['redirect_to'] ) ? $requested['redirect_to'] : '';
		/** This filter is documented in wp-login.php */
		$target = (string) apply_filters( 'login_redirect', '' === $wanted ? admin_url() : $wanted, $wanted, $user ); // phpcs:ignore WordPress.NamingConventions.PrefixAllGlobals.NonPrefixedHooknameFound -- hook of WordPress.
		if ( '' !== $target && 'wp-admin/' !== $target && admin_url() !== $target ) {
			return $target;
		}
		if ( is_multisite() && ! is_super_admin( $user->ID ) && ( ! get_active_blog_for_user( $user->ID ) || ! $user->has_cap( 'read' ) ) ) {
			return get_dashboard_url( $user->ID );
		}
		if ( $user->has_cap( 'edit_posts' ) ) {
			return admin_url();
		}
		return $user->has_cap( 'read' ) ? admin_url( 'profile.php' ) : home_url();
	}

	/* ---- Frame ---- */

	/**
	 * How the cards fit into these pages, see TwoFactorView.
	 *
	 * @return array
	 */
	private static function frame() {
		return array(
			'url'    => self::url(),
			'fields' => self::requested(),
			'level'  => 1,
			'next'   => '',
			'back'   => '',
		);
	}

	/**
	 * Prints everything above the card.
	 *
	 * @param string $title   Title.
	 * @param bool   $is_wide Whether the card has two columns.
	 */
	private static function header( $title, $is_wide = false ) {
		global $interim_login;
		$base = plugins_url( 'assets/', TOWERHOUND_FILE );
		wp_enqueue_style( 'towerhound-admin', $base . 'admin.css', array(), TOWERHOUND_VERSION );
		wp_enqueue_style( 'towerhound-two-factor', $base . 'two-factor.css', array( 'towerhound-admin' ), TOWERHOUND_VERSION );
		$classes = array( 'towerhound-admin', 'th2-page', $is_wide ? 'th2-wide' : '', is_rtl() ? 'rtl' : '' );
		if ( $interim_login ) { // The script of WordPress around the small window looks for these two.
			$classes[] = 'interim-login';
			$classes[] = 'success' === $interim_login ? 'interim-login-success' : '';
		}
		?>
<!DOCTYPE html>
<html <?php language_attributes(); ?>>
<head>
<meta charset="<?php bloginfo( 'charset' ); ?>">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="robots" content="noindex, noarchive">
<meta name="referrer" content="strict-origin-when-cross-origin">
<title><?php echo esc_html( $title . ' ‹ ' . get_bloginfo( 'name', 'display' ) ); ?></title>
		<?php
		wp_site_icon();
		wp_print_styles( array( 'towerhound-two-factor' ) );
		?>
</head>
<body class="<?php echo esc_attr( implode( ' ', array_filter( $classes ) ) ); ?>">
<div class="th-app">
<header class="th2-brand">
<div class="th-logo"><?php Ui::mark( 38, '#FFFFFF', '#F5B83D', '#3DDC97' ); ?><span class="th-logo-text" translate="no"><span>Tower</span><b>Hound</b></span></div>
<p class="th2-site"><?php echo esc_html( get_bloginfo( 'name', 'display' ) ); ?></p>
</header>
<main class="th2-main">
		<?php
	}

	/**
	 * Prints everything below the card and ends the request.
	 */
	private static function footer() {
		echo '</main></div>';
		wp_print_scripts( array_values( array_filter( array( 'towerhound-two-factor', 'customize-base' ), 'wp_script_is' ) ) );
		echo '</body></html>';
		exit;
	}

	/**
	 * Prints the button that gives up the login.
	 */
	private static function cancel_button() {
		TwoFactorView::form( self::frame(), 'cancel', 'th2-cancel' );
		echo '<button type="submit" class="th2-link">' . esc_html__( 'Log in with another account', 'towerhound' ) . '</button></form>';
	}
}
