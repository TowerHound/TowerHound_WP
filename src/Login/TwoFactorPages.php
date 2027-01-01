<?php
/**
 * Pages of the second step.
 *
 * @package TowerHound
 */

namespace TowerHound\Login;

use TowerHound\Admin\Confirm;
use TowerHound\Support\Network;
use TowerHound\Support\Settings;
use TowerHound\Support\Store;

defined( 'ABSPATH' ) || exit;

/**
 * Asks for the code after the password, and lets users set up and change their second factor.
 *
 * All of it is an action of wp-login.php. There it works for every role, before the login is complete, in the small window that WordPress
 * opens when a session ended, and with plugins that move the login page. Nothing here needs JavaScript.
 */
final class TwoFactorPages {

	const ACTION = 'towerhound_two_factor';
	const NONCE  = 'towerhound_two_factor';

	/** Seconds in which a secret that is shown has to be confirmed with a code. */
	const SECRET_LIFETIME = 3600;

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
		add_action( 'login_enqueue_scripts', array( __CLASS__, 'assets' ) );

		$waiting = TwoFactorGate::waiting();
		$user    = $waiting ? $waiting['user'] : wp_get_current_user();
		if ( ! $user->ID ) {
			wp_safe_redirect( add_query_arg( array_map( 'rawurlencode', self::requested() ), wp_login_url() ) );
			exit;
		}
		$error = null;
		$task  = self::posted( 'task' );
		if ( '' !== $task && ! wp_verify_nonce( self::posted( '_wpnonce' ), self::NONCE ) ) {
			$error = new \WP_Error( 'towerhound_expired', __( '<strong>Error:</strong> This page has been open for too long. Please try again.', 'towerhound' ) );
			$task  = '';
		}
		if ( $waiting && 'cancel' === $task ) {
			TwoFactorGate::cancel();
			wp_safe_redirect( add_query_arg( array_map( 'rawurlencode', self::requested() ), wp_login_url() ) );
			exit;
		}
		if ( $waiting && TwoFactor::since( $user->ID ) > 0 ) {
			self::ask_for_code( $user, $task, $error );
		} elseif ( TwoFactor::since( $user->ID ) > 0 && ! self::is_moving( $user ) ) {
			self::manage( $user, $task, $error );
		} else {
			self::set_up( $user, (bool) $waiting, $task, $error );
		}
		exit;
	}

	/**
	 * Loads the style and the script of the pages.
	 */
	public static function assets() {
		$base = plugins_url( 'assets/', TOWERHOUND_FILE );
		wp_enqueue_style( 'towerhound-two-factor', $base . 'two-factor.css', array( 'login' ), TOWERHOUND_VERSION );
		wp_enqueue_script( 'towerhound-two-factor', $base . 'two-factor.js', array(), TOWERHOUND_VERSION, true );
	}

	/* ---- The code after the password ---- */

	/**
	 * Asks for a code and completes the login.
	 *
	 * @param \WP_User       $user  User.
	 * @param string         $task  What to do, empty to show the page.
	 * @param \WP_Error|null $error Error to show.
	 */
	private static function ask_for_code( $user, $task, $error ) {
		if ( 'log_in' === $task ) {
			$error = self::check_code( $user );
			if ( ! $error ) {
				TwoFactorGate::complete( $user );
				self::go_on( $user );
			}
		}
		$with_backup = 'backup' === self::posted( 'with' ) || ( isset( $_GET['with'] ) && 'backup' === $_GET['with'] ); // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- navigation only.
		login_header( __( 'Two-factor login', 'towerhound' ), '', $error );
		self::form( 'log_in', $with_backup ? array( 'with' => 'backup' ) : array() );
		if ( $with_backup ) {
			self::field( __( 'Backup code', 'towerhound' ), __( 'One of the codes you saved when you set up two-factor login, such as ABCD-EFGH-2345. Each one works once.', 'towerhound' ), $error, 'autocomplete="off" autocapitalize="characters" spellcheck="false"' );
		} else {
			self::code_field( __( 'Code', 'towerhound' ), __( 'The six digits that your authenticator app shows for this site.', 'towerhound' ), $error );
		}
		self::button( __( 'Log in', 'towerhound' ) );
		echo '</form>';
		if ( $with_backup ) {
			$help = user_can( $user, Network::capability() )
				? __( 'No phone and no backup code? Another administrator can reset your account under TowerHound, Firewall, Two-factor login. If there is none, add this line to wp-config.php, log in, reset your account there, and remove the line again:', 'towerhound' )
				: __( 'No phone and no backup code? Ask an administrator of this site to reset two-factor login for your account.', 'towerhound' );
			echo '<div class="th2-help"><p>' . esc_html( $help ) . '</p>' . ( user_can( $user, Network::capability() ) ? "<p><code>define( 'TOWERHOUND_DISABLE_TWO_FACTOR', true );</code></p>" : '' ) . '</div>';
		}
		echo '<p id="nav"><a href="' . esc_url( self::url( self::requested() + ( $with_backup ? array() : array( 'with' => 'backup' ) ) ) ) . '">' . esc_html( $with_backup ? __( 'Use the app instead', 'towerhound' ) : __( 'Use a backup code', 'towerhound' ) ) . '</a></p>';
		self::cancel_button();
		login_footer( 'th-code' );
	}

	/**
	 * Checks the code that was sent. A wrong one counts as a failed login, so that the login protection locks out the address.
	 *
	 * @param \WP_User $user User.
	 * @return \WP_Error|null Null when it is right.
	 */
	private static function check_code( $user ) {
		if ( Settings::login_guard_active() ) {
			$locked = LoginGuard::authenticate( $user );
			if ( is_wp_error( $locked ) ) {
				return $locked;
			}
		}
		$result = TwoFactor::check( $user->ID, self::posted( 'code' ) );
		if ( TwoFactor::RIGHT === $result ) {
			return null;
		}
		if ( TwoFactor::WAIT === $result ) {
			return new \WP_Error( 'towerhound_wait', __( '<strong>Error:</strong> There were too many wrong codes, so codes of the app are not accepted for a day. Use a backup code. If that was not you, somebody knows your password: change it after you logged in.', 'towerhound' ) );
		}
		$error = new \WP_Error( 'towerhound_code', __( '<strong>Error:</strong> This code is not correct or was used already. Wait for the next one in the app, and check that the clock of your phone is right.', 'towerhound' ) );
		/** This action is documented in wp-includes/pluggable.php */
		do_action( 'wp_login_failed', $user->user_login, $error ); // phpcs:ignore WordPress.NamingConventions.PrefixAllGlobals.NonPrefixedHooknameFound -- hook of WordPress.
		return $error;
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
			login_header( '', '<p class="message">' . esc_html__( 'You have logged in successfully.', 'towerhound' ) . '</p>' );
			echo '</div>';
			/** This action is documented in wp-login.php */
			do_action( 'login_footer' ); // phpcs:ignore WordPress.NamingConventions.PrefixAllGlobals.NonPrefixedHooknameFound -- hook of WordPress.
			if ( isset( $requested['customize-login'] ) ) {
				echo '<script>setTimeout( function(){ new wp.customize.Messenger({ url: ' . wp_json_encode( wp_customize_url() ) . ', channel: "login" }).send("login") }, 1000 );</script>';
			}
			echo '</body></html>';
			exit;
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

	/* ---- Setting it up ---- */

	/**
	 * Shows a new secret and switches the second factor on when a code proves that the app has it.
	 *
	 * Who has just entered the password, or a code to move to another phone, is not asked for more. Anybody else has to enter the
	 * password: a browser that somebody left open must not be enough to lock them out.
	 *
	 * @param \WP_User       $user       User.
	 * @param bool           $is_waiting Whether the login waits for this.
	 * @param string         $task       What to do, empty to show the page.
	 * @param \WP_Error|null $error      Error to show.
	 */
	private static function set_up( $user, $is_waiting, $task, $error ) {
		$key      = self::key( $user );
		$stored   = Store::get( $key );
		$is_known = $is_waiting || self::is_moving( $user );
		$secret   = (string) substr( $stored, 2 );
		if ( '' === $secret ) {
			$secret = Totp::new_secret();
			if ( '' === self::token() || ! \WP_Session_Tokens::get_instance( $user->ID )->get( self::token() ) || ! Store::set( $key, '0|' . $secret, time() + self::SECRET_LIFETIME ) ) {
				login_header( __( 'Set up two-factor login', 'towerhound' ), '', new \WP_Error( 'towerhound_session', __( '<strong>Error:</strong> Two-factor login cannot be set up, because this site keeps its logins in a way that TowerHound does not know.', 'towerhound' ) ) );
				login_footer();
				return;
			}
		}
		if ( 'set_up' === $task ) {
			$step  = Totp::find( $secret, (string) preg_replace( '/[\s-]+/', '', self::posted( 'code' ) ), time() );
			$error = $is_known ? null : self::check_password();
			if ( ! $error && 0 === $step ) {
				/* translators: %s: time, e.g. 14:05:30. */
				$error = new \WP_Error( 'towerhound_code', sprintf( __( '<strong>Error:</strong> This code is not correct. Wait for the next one in the app and try again. If that does not help, compare the clocks: this site thinks it is %s UTC.', 'towerhound' ), gmdate( 'H:i:s' ) ) );
			}
			if ( ! $error ) {
				Store::delete( $key );
				$codes = TwoFactor::enable( $user->ID, $secret, $step );
				TwoFactorGate::complete( $user, true );
				self::show_codes( $user, $codes, __( 'Two-factor login is on. If you were logged in on other devices, you are logged out there.', 'towerhound' ) );
				return;
			}
		}

		$intro = $is_waiting ? __( 'Your account needs two-factor login on this site. Set it up now to go on.', 'towerhound' ) : __( 'After your password, WordPress will ask for a code from your phone. Somebody who steals only the password does not get in.', 'towerhound' );
		login_header( __( 'Set up two-factor login', 'towerhound' ), '<p class="message">' . esc_html( $intro ) . '</p>', $error );
		self::form( 'set_up' );
		$site = self::short( get_bloginfo( 'name', 'raw' ), (string) wp_parse_url( home_url(), PHP_URL_HOST ) );
		$uri  = Totp::uri( $secret, $site, self::short( $user->user_login, 'user ' . $user->ID ) );
		echo '<ol class="th2-steps"><li><p>' . esc_html__( 'Open an authenticator app on your phone. Any app that makes six-digit codes works, and so do most password managers.', 'towerhound' ) . '</p></li>';
		echo '<li><p>' . esc_html__( 'Scan this code with the app.', 'towerhound' ) . '</p><div class="th2-qr">';
		echo QrCode::svg( $uri, __( 'QR code for the authenticator app. The key below does the same.', 'towerhound' ) ); // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- numbers, constant markup and an escaped label.
		echo '</div><p>' . esc_html__( 'Or type this key into the app:', 'towerhound' ) . '</p><p><code class="th2-key">' . esc_html( implode( ' ', str_split( $secret, 4 ) ) ) . '</code></p>';
		echo '<p class="th2-phone"><a href="' . esc_url( $uri, array( 'otpauth' ) ) . '">' . esc_html__( 'Open the app on this device', 'towerhound' ) . '</a></p></li><li>';
		self::code_field( __( 'Code from the app', 'towerhound' ), __( 'The six digits that the app shows now.', 'towerhound' ), $error );
		echo '</li></ol>';
		if ( ! $is_known && Confirm::is_needed() ) {
			echo '<p><label for="th-password">' . esc_html__( 'Your WordPress password', 'towerhound' ) . '</label><input type="password" id="th-password" name="password" class="input" required autocomplete="current-password"></p>';
		}
		self::button( __( 'Switch on', 'towerhound' ) );
		echo '</form>';
		if ( $is_waiting ) {
			self::cancel_button();
		} else {
			self::back_link( $user );
		}
		login_footer();
	}

	/**
	 * Checks the password of a user who was logged in before.
	 *
	 * @return \WP_Error|null Null when it is right.
	 */
	private static function check_password() {
		$problem = Confirm::check();
		if ( '' === $problem ) {
			return null;
		}
		return new \WP_Error( 'towerhound_password', 'password_wait' === $problem ? __( '<strong>Error:</strong> There were too many wrong passwords. Try again in 15 minutes.', 'towerhound' ) : __( '<strong>Error:</strong> The password is not correct.', 'towerhound' ) );
	}

	/**
	 * Shows new backup codes. This is the only time.
	 *
	 * @param \WP_User $user  User.
	 * @param string[] $codes Backup codes.
	 * @param string   $done  What was done.
	 */
	private static function show_codes( $user, array $codes, $done ) {
		login_header( __( 'Your backup codes', 'towerhound' ), '<p class="message">' . esc_html( $done ) . '</p>' );
		echo '<form class="th2-form"><h2>' . esc_html__( 'Save your backup codes', 'towerhound' ) . '</h2><p>' . esc_html__( 'If you lose your phone, each of these codes lets you in once. They are shown only now. Keep them where you can get at them without your phone, for example in a password manager or on paper.', 'towerhound' ) . '</p><ul class="th2-codes" id="th-codes">';
		foreach ( $codes as $code ) {
			echo '<li><code>' . esc_html( $code ) . '</code></li>';
		}
		$file = sanitize_file_name( (string) wp_parse_url( home_url(), PHP_URL_HOST ) . '-backup-codes.txt' );
		echo '</ul><p class="th2-tools" hidden><button type="button" class="button" data-th2-copy="' . esc_attr__( 'Copied', 'towerhound' ) . '">' . esc_html__( 'Copy', 'towerhound' ) . '</button> <button type="button" class="button" data-th2-file="' . esc_attr( $file ) . '">' . esc_html__( 'Download', 'towerhound' ) . '</button> <button type="button" class="button" data-th2-print>' . esc_html__( 'Print', 'towerhound' ) . '</button><span class="screen-reader-text" role="status"></span></p>';
		$others = class_exists( 'WP_Application_Passwords' ) ? count( \WP_Application_Passwords::get_user_application_passwords( $user->ID ) ) : 0;
		if ( $others > 0 ) {
			/* translators: %s: number of application passwords. */
			$text = sprintf( _n( 'Your account has %s application password. Programs log in with it without a code. Delete it in your profile if you do not know what uses it.', 'Your account has %s application passwords. Programs log in with them without a code. Delete those in your profile that you do not know.', $others, 'towerhound' ), number_format_i18n( $others ) );
			echo '<p>' . esc_html( $text ) . '</p>';
		}
		$next = isset( self::requested()['interim-login'] ) ? self::url( self::requested() + array( 'done' => '1' ) ) : self::target( $user );
		echo '<p class="submit"><a class="button button-primary button-large" href="' . esc_url( wp_validate_redirect( $next, admin_url() ) ) . '">' . esc_html__( 'I have saved the codes', 'towerhound' ) . '</a></p></form>';
		login_footer();
	}

	/* ---- Changing it ---- */

	/**
	 * Lets a user make new backup codes, move to another phone or switch the second factor off. Each needs a code.
	 *
	 * @param \WP_User       $user  User.
	 * @param string         $task  What to do, empty to show the page.
	 * @param \WP_Error|null $error Error to show.
	 */
	private static function manage( $user, $task, $error ) {
		if ( isset( $_GET['done'], self::requested()['interim-login'] ) ) { // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- only closes the window.
			self::go_on( $user );
		}
		$is_required = TwoFactor::is_required( $user );
		if ( in_array( $task, $is_required ? array( 'codes', 'move' ) : array( 'codes', 'move', 'off' ), true ) ) {
			$error = self::check_code( $user );
			if ( ! $error && 'codes' === $task ) {
				self::show_codes( $user, TwoFactor::new_backup_codes( $user->ID ), __( 'These are your new backup codes. The old ones do not work any more.', 'towerhound' ) );
				return;
			}
			if ( ! $error && 'move' === $task ) {
				Store::set( self::key( $user ), '1|' . Totp::new_secret(), time() + self::SECRET_LIFETIME );
				self::open( self::requested() );
			}
			if ( ! $error ) {
				TwoFactor::reset( $user->ID );
				wp_safe_redirect( self::target( $user ) );
				exit;
			}
		}
		$left = TwoFactor::backup_codes_left( $user->ID );
		/* translators: %s: number of backup codes. */
		$text = __( 'Two-factor login is on for your account.', 'towerhound' ) . ' ' . sprintf( _n( 'You have %s backup code left.', 'You have %s backup codes left.', $left, 'towerhound' ), number_format_i18n( $left ) );
		login_header( __( 'Change two-factor login', 'towerhound' ), '<p class="message">' . esc_html( $text ) . '</p>', $error );
		self::form( '' );
		self::field( __( 'Code', 'towerhound' ), __( 'A code from your app or a backup code. Then choose what to change.', 'towerhound' ), $error, 'autocomplete="one-time-code" spellcheck="false"' );
		echo '<div class="th2-choices">';
		self::choice( 'codes', __( 'Make new backup codes', 'towerhound' ) );
		self::choice( 'move', __( 'Use another phone', 'towerhound' ) );
		if ( $is_required ) {
			echo '<p>' . esc_html__( 'You cannot switch it off, because this site requires it for your role.', 'towerhound' ) . '</p>';
		} else {
			self::choice( 'off', __( 'Switch off', 'towerhound' ) );
		}
		echo '</div></form>';
		self::back_link( $user );
		login_footer( 'th-code' );
	}

	/**
	 * Whether a user proved with a code that they may set up another phone.
	 *
	 * @param \WP_User $user User.
	 * @return bool
	 */
	private static function is_moving( $user ) {
		return 0 === strpos( Store::get( self::key( $user ) ), '1|' );
	}

	/* ---- Parts ---- */

	/**
	 * Name under which the secret that is being set up is stored. It belongs to one session.
	 *
	 * @param \WP_User $user User.
	 * @return string
	 */
	private static function key( $user ) {
		return 'two_factor_' . md5( $user->ID . '|' . self::token() );
	}

	/**
	 * Token of the session of this request.
	 *
	 * @return string
	 */
	private static function token() {
		$waiting = TwoFactorGate::waiting();
		return $waiting ? $waiting['token'] : (string) wp_get_session_token();
	}

	/**
	 * A name for the authenticator app, or another one when it is too long for a QR code that is easy to scan.
	 *
	 * @param string $name     Name.
	 * @param string $instead  Shorter name.
	 * @return string
	 */
	private static function short( $name, $instead ) {
		$name = trim( wp_specialchars_decode( $name, ENT_QUOTES ) );
		return '' === $name || strlen( rawurlencode( $name ) ) > 90 ? $instead : $name;
	}

	/**
	 * Reads a field of the form.
	 *
	 * @param string $name Name.
	 * @return string
	 */
	private static function posted( $name ) {
		return isset( $_POST[ $name ] ) && is_string( $_POST[ $name ] ) ? sanitize_text_field( wp_unslash( $_POST[ $name ] ) ) : ''; // phpcs:ignore WordPress.Security.NonceVerification.Missing -- verified in handle() before anything is done.
	}

	/**
	 * Opens a form.
	 *
	 * @param string $task   What it does. Empty when its buttons say that.
	 * @param array  $fields More hidden fields.
	 * @param string $css    CSS class.
	 */
	private static function form( $task, array $fields = array(), $css = 'th2-form' ) {
		echo '<form method="post" class="' . esc_attr( $css ) . '" action="' . esc_url( self::url() ) . '">';
		foreach ( array_filter( array( 'task' => $task ) ) + $fields + self::requested() as $name => $value ) {
			echo '<input type="hidden" name="' . esc_attr( $name ) . '" value="' . esc_attr( $value ) . '">';
		}
		wp_nonce_field( self::NONCE, '_wpnonce', false );
	}

	/**
	 * Prints the field for a code of the app.
	 *
	 * @param string         $label Label.
	 * @param string         $help  Explanation.
	 * @param \WP_Error|null $error Error that is shown.
	 */
	private static function code_field( $label, $help, $error ) {
		self::field( $label, $help, $error, 'inputmode="numeric" pattern="[0-9 ]*" autocomplete="one-time-code"' );
	}

	/**
	 * Prints the field for a code. The explanation is above it, where no keyboard covers it.
	 *
	 * @param string         $label      Label.
	 * @param string         $help       Explanation.
	 * @param \WP_Error|null $error      Error that is shown.
	 * @param string         $attributes More attributes, constant.
	 */
	private static function field( $label, $help, $error, $attributes ) {
		$is_wrong = $error && in_array( $error->get_error_code(), array( 'towerhound_code', 'towerhound_wait' ), true );
		echo '<div class="th2-field"><label for="th-code">' . esc_html( $label ) . '</label><p id="th-code-help">' . esc_html( $help ) . '</p><input type="text" id="th-code" name="code" class="input" required aria-describedby="' . ( $is_wrong ? 'login_error ' : '' ) . 'th-code-help"' . ( $is_wrong ? ' aria-invalid="true"' : '' ) . ' ' . $attributes . '></div>'; // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- constant attributes.
	}

	/**
	 * Prints the button that sends a form.
	 *
	 * @param string $text Text.
	 */
	private static function button( $text ) {
		echo '<p class="submit"><button type="submit" class="button button-primary button-large">' . esc_html( $text ) . '</button></p>';
	}

	/**
	 * Prints a button that says what the form does.
	 *
	 * @param string $task What it does.
	 * @param string $text Text.
	 */
	private static function choice( $task, $text ) {
		echo '<button type="submit" class="button button-large" name="task" value="' . esc_attr( $task ) . '">' . esc_html( $text ) . '</button>';
	}

	/**
	 * Prints the button that gives up the login.
	 */
	private static function cancel_button() {
		self::form( 'cancel', array(), 'th2-cancel' );
		echo '<button type="submit" class="button-link">' . esc_html__( 'Log in with another account', 'towerhound' ) . '</button></form>';
	}

	/**
	 * Prints the link that leaves the page without a change.
	 *
	 * @param \WP_User $user User.
	 */
	private static function back_link( $user ) {
		echo '<p id="backtoblog"><a href="' . esc_url( wp_validate_redirect( self::target( $user ), admin_url() ) ) . '">' . esc_html__( 'Go back', 'towerhound' ) . '</a></p>';
	}
}
