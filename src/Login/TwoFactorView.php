<?php
/**
 * What the pages of two-factor login show.
 *
 * @package TowerHound
 */

namespace TowerHound\Login;

use TowerHound\Admin\Confirm;
use TowerHound\Admin\Ui;
use TowerHound\Support\Network;

defined( 'ABSPATH' ) || exit;

/**
 * Cards for the code, the set-up, the backup codes and the changes. They look the same on the TowerHound page and on the login page.
 *
 * The frame around a card says how it fits in: {url (where its forms go), fields (hidden fields of the forms), level (of its heading),
 * next (address after it is done), back (address to leave without a change, empty for none)}.
 */
final class TwoFactorView {

	/** ID of the field for a code. */
	const FIELD = 'th-two-factor-code';

	/**
	 * Prints the page that TwoFactorAccount::handle() asks for.
	 *
	 * @param \WP_User $user       User.
	 * @param array    $state      See TwoFactorAccount::handle().
	 * @param array    $frame      See above.
	 * @param bool     $is_waiting Whether a login waits for this.
	 */
	public static function own( $user, array $state, array $frame, $is_waiting = false ) {
		switch ( $state['page'] ) {
			case 'set_up':
				self::set_up( $user, $state, $frame, $is_waiting );
				break;
			case 'codes':
				self::codes( $user, $state, $frame );
				break;
			case 'change':
				self::change( $user, $state['error'], $frame );
				break;
			default:
				self::open( __( 'Set up two-factor login', 'towerhound' ), '', $frame );
				self::error( $state['error'] );
				self::back( $frame );
				echo '</section>';
		}
	}

	/**
	 * Asks for the code after the password.
	 *
	 * @param \WP_User       $user        User.
	 * @param bool           $with_backup Whether to ask for a backup code.
	 * @param \WP_Error|null $error       Error to show.
	 * @param array          $frame       See above.
	 */
	public static function code( $user, $with_backup, $error, array $frame ) {
		self::open( $with_backup ? __( 'Enter a backup code', 'towerhound' ) : __( 'Enter your code', 'towerhound' ), '', $frame );
		self::form( $frame, 'log_in', 'th-stack', $with_backup ? array( 'with' => 'backup' ) : array() );
		self::error( $error );
		if ( $with_backup ) {
			self::field( __( 'Backup code', 'towerhound' ), __( 'One of the codes you saved when you set up two-factor login, such as ABCD-EFGH-2345. Each one works once.', 'towerhound' ), $error, 'autocomplete="off" autocapitalize="characters" spellcheck="false" autofocus' );
		} else {
			self::app_field( __( 'Code', 'towerhound' ), __( 'The six digits that your authenticator app shows for this site.', 'towerhound' ), $error, true );
		}
		echo '<button type="submit" class="th-btn th-btn-primary">' . esc_html__( 'Log in', 'towerhound' ) . '</button></form>';
		if ( $with_backup ) {
			$can_manage = user_can( $user, Network::capability() );
			$help       = $can_manage
				? __( 'No phone and no backup code? Another administrator can reset your account under TowerHound, Firewall, Two-factor login. If there is none, add this line to wp-config.php, log in, reset your account there, and remove the line again:', 'towerhound' )
				: __( 'No phone and no backup code? Ask an administrator of this site to reset two-factor login for your account.', 'towerhound' );
			echo '<div class="th-own-help"><p class="th-muted">' . esc_html( $help ) . '</p>' . ( $can_manage ? "<code class=\"th-own-key\">define( 'TOWERHOUND_DISABLE_TWO_FACTOR', true );</code>" : '' ) . '</div>';
		}
		echo '</section>';
	}

	/**
	 * Shows a secret and asks for a code that proves that the app has it.
	 *
	 * @param \WP_User $user       User.
	 * @param array    $state      See TwoFactorAccount::handle().
	 * @param array    $frame      See above.
	 * @param bool     $is_waiting Whether a login waits for this.
	 */
	private static function set_up( $user, array $state, array $frame, $is_waiting ) {
		$intro = __( 'After your password, WordPress will ask for a code from your phone. Somebody who steals only the password does not get in.', 'towerhound' );
		if ( $state['is_moving'] ) {
			$intro = __( 'Your old phone works until you enter a code from the new one. Then only the new one does, and you get new backup codes.', 'towerhound' );
		} elseif ( $is_waiting ) {
			$intro = __( 'Your account needs two-factor login on this site. Set it up now to go on.', 'towerhound' );
		}
		self::open( $state['is_moving'] ? __( 'Use another phone', 'towerhound' ) : __( 'Set up two-factor login', 'towerhound' ), $intro, $frame );

		$site = self::short( get_bloginfo( 'name', 'raw' ), (string) wp_parse_url( home_url(), PHP_URL_HOST ) );
		$uri  = Totp::uri( $state['secret'], $site, self::short( $user->user_login, 'user ' . $user->ID ) );
		echo '<div class="th-own-columns"><div class="th-stack th-stack-16">';
		self::heading( __( '1. Scan this code', 'towerhound' ), $frame['level'] + 1 );
		echo '<p class="th-muted">' . esc_html__( 'Open an authenticator app on your phone. Any app that makes six-digit codes works, and so do most password managers.', 'towerhound' ) . '</p><div class="th-own-qr">';
		echo QrCode::svg( $uri, __( 'QR code for the authenticator app. The key below does the same.', 'towerhound' ) ); // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- numbers, constant markup and an escaped label.
		echo '</div><div class="th-own-help"><p class="th-muted">' . esc_html__( 'Or type this key into the app:', 'towerhound' ) . '</p><code class="th-own-key" id="th-own-key">' . esc_html( implode( ' ', str_split( $state['secret'], 4 ) ) ) . '</code><p><a class="th-link" href="' . esc_url( $uri, array( 'otpauth' ) ) . '">' . esc_html__( 'Open the app on this device', 'towerhound' ) . '</a></p></div></div>';

		self::form( $frame, 'set_up' );
		self::heading( __( '2. Enter the code from the app', 'towerhound' ), $frame['level'] + 1 );
		self::error( $state['error'] );
		self::app_field( __( 'Code from the app', 'towerhound' ), __( 'The six digits that the app shows now.', 'towerhound' ), $state['error'], false );
		if ( $state['asks_password'] ) {
			Confirm::field( 'th-two-factor-password' );
		}
		echo '<p class="th-muted">' . esc_html__( 'Next you get ten backup codes. They let you in when you do not have your phone.', 'towerhound' ) . '</p><div class="th-actions"><button type="submit" class="th-btn th-btn-primary">' . esc_html__( 'Switch on', 'towerhound' ) . '</button>';
		if ( $state['is_moving'] ) {
			// Not the first button of the form: that is the one that the Enter key presses.
			echo '<button type="submit" class="th-btn" name="task" value="keep" formnovalidate>' . esc_html__( 'Keep the old phone', 'towerhound' ) . '</button>';
		} else {
			self::back( $frame );
		}
		echo '</div></form></div></section>';
	}

	/**
	 * Shows new backup codes. This is the only time.
	 *
	 * @param \WP_User $user  User.
	 * @param array    $state See TwoFactorAccount::handle().
	 * @param array    $frame See above.
	 */
	private static function codes( $user, array $state, array $frame ) {
		self::open( __( 'Save your backup codes', 'towerhound' ), __( 'If you lose your phone, each of these codes lets you in once. They are shown only now. Keep them where you can get at them without your phone, for example in a password manager or on paper.', 'towerhound' ), $frame );
		echo '<div class="th-flash" role="status">';
		Ui::icon( 'ok' );
		echo '<p>' . esc_html( $state['done'] ) . '</p></div><ul class="th-own-codes" id="th-own-codes">';
		foreach ( $state['codes'] as $code ) {
			echo '<li><code>' . esc_html( $code ) . '</code></li>';
		}
		$file = sanitize_file_name( (string) wp_parse_url( home_url(), PHP_URL_HOST ) . '-backup-codes.txt' );
		echo '</ul><div class="th-actions th-own-tools" hidden><button type="button" class="th-btn" data-th2-copy="' . esc_attr__( 'Copied', 'towerhound' ) . '">' . esc_html__( 'Copy', 'towerhound' ) . '</button><button type="button" class="th-btn" data-th2-file="' . esc_attr( $file ) . '">' . esc_html__( 'Download', 'towerhound' ) . '</button><button type="button" class="th-btn" data-th2-print>' . esc_html__( 'Print', 'towerhound' ) . '</button><span class="screen-reader-text" role="status"></span></div>';
		$others = class_exists( 'WP_Application_Passwords' ) ? count( \WP_Application_Passwords::get_user_application_passwords( $user->ID ) ) : 0;
		if ( $others > 0 ) {
			/* translators: %s: number of application passwords. */
			$text = sprintf( _n( 'Your account has %s application password. Programs log in with it without a code. Delete it in your profile if you do not know what uses it.', 'Your account has %s application passwords. Programs log in with them without a code. Delete those in your profile that you do not know.', $others, 'towerhound' ), number_format_i18n( $others ) );
			echo '<p class="th-muted">' . esc_html( $text ) . '</p>';
		}
		echo '<div class="th-actions"><a class="th-btn th-btn-primary" href="' . esc_url( $frame['next'] ) . '">' . esc_html__( 'I have saved the codes', 'towerhound' ) . '</a></div></section>';
	}

	/**
	 * Lets a user change their second factor.
	 *
	 * @param \WP_User       $user  User.
	 * @param \WP_Error|null $error Error to show.
	 * @param array          $frame See above.
	 */
	private static function change( $user, $error, array $frame ) {
		self::open( __( 'Change two-factor login', 'towerhound' ), __( 'Two-factor login is on for your account. Enter a code, then choose what to change.', 'towerhound' ), $frame );
		self::form( $frame, '', 'th-own-columns' );
		echo '<div class="th-stack th-stack-16">';
		self::error( $error );
		self::field( __( 'Code', 'towerhound' ), __( 'A code from your app or a backup code.', 'towerhound' ), $error, 'autocomplete="one-time-code" spellcheck="false" autofocus' );
		echo '</div><ul class="th-own-choices">';
		$left = TwoFactor::backup_codes_left( $user->ID );
		/* translators: %s: number of backup codes. */
		self::choice( 'codes', __( 'Make new backup codes', 'towerhound' ), sprintf( _n( 'You have %s backup code left. New ones take the place of the old ones.', 'You have %s backup codes left. New ones take the place of the old ones.', $left, 'towerhound' ), number_format_i18n( $left ) ) );
		self::choice( 'move', __( 'Use another phone', 'towerhound' ), __( 'You scan a new code. The phone you have now works until then.', 'towerhound' ) );
		if ( TwoFactor::is_required( $user ) ) {
			echo '<li><p class="th-muted">' . esc_html__( 'You cannot switch it off, because this site requires it for your role.', 'towerhound' ) . '</p></li>';
		} else {
			self::choice( 'off', __( 'Switch off', 'towerhound' ), __( 'After that your password alone is enough to log in.', 'towerhound' ) );
		}
		echo '</ul></form>';
		self::back( $frame );
		echo '</section>';
	}

	/* ---- Parts ---- */

	/**
	 * Opens a card.
	 *
	 * @param string $title Title.
	 * @param string $intro Text below it, may be empty.
	 * @param array  $frame See above.
	 */
	private static function open( $title, $intro, array $frame ) {
		wp_enqueue_script( 'towerhound-two-factor', plugins_url( 'assets/two-factor.js', TOWERHOUND_FILE ), array(), TOWERHOUND_VERSION, true );
		echo '<section class="th-card th-own" aria-labelledby="th-own-title"><div class="th-own-head">';
		self::heading( $title, $frame['level'], 'th-h2-detail', 'th-own-title' );
		echo ( '' === $intro ? '' : '<p>' . esc_html( $intro ) . '</p>' ) . '</div>';
	}

	/**
	 * Prints a heading.
	 *
	 * @param string $text  Text.
	 * @param int    $level Level.
	 * @param string $css   CSS class.
	 * @param string $id    ID, may be empty.
	 */
	private static function heading( $text, $level, $css = 'th-h3', $id = '' ) {
		printf( '<h%1$d class="%2$s"%3$s>%4$s</h%1$d>', (int) $level, esc_attr( $css ), '' === $id ? '' : ' id="' . esc_attr( $id ) . '"', esc_html( $text ) );
	}

	/**
	 * Opens a form.
	 *
	 * @param array  $frame  See above.
	 * @param string $task   What it does. Empty when its buttons say that.
	 * @param string $css    CSS class.
	 * @param array  $fields More hidden fields.
	 */
	public static function form( array $frame, $task, $css = 'th-stack th-stack-16', array $fields = array() ) {
		echo '<form method="post" class="' . esc_attr( $css ) . '" action="' . esc_url( $frame['url'] ) . '">';
		foreach ( array_filter( array( 'task' => $task ) ) + $fields + $frame['fields'] as $name => $value ) {
			echo '<input type="hidden" name="' . esc_attr( $name ) . '" value="' . esc_attr( $value ) . '">';
		}
		wp_nonce_field( TwoFactorAccount::NONCE, '_wpnonce', false );
	}

	/**
	 * Prints what went wrong. Nothing if nothing did.
	 *
	 * @param \WP_Error|null $error Error.
	 */
	private static function error( $error ) {
		if ( ! $error ) {
			return;
		}
		echo '<div class="th-flash th-flash-error" role="alert" id="th-own-error">';
		Ui::icon( 'medium' );
		echo '<p>' . esc_html( wp_strip_all_tags( $error->get_error_message() ) ) . '</p></div>';
	}

	/**
	 * Prints the field for a code of the app.
	 *
	 * @param string         $label     Label.
	 * @param string         $help      Explanation.
	 * @param \WP_Error|null $error     Error that is shown.
	 * @param bool           $has_focus Whether typing can begin at once.
	 */
	private static function app_field( $label, $help, $error, $has_focus ) {
		self::field( $label, $help, $error, 'inputmode="numeric" pattern="[0-9 ]*" autocomplete="one-time-code"' . ( $has_focus || self::is_code_wrong( $error ) ? ' autofocus' : '' ) );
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
		$is_wrong = self::is_code_wrong( $error );
		echo '<div class="th-field"><label for="' . esc_attr( self::FIELD ) . '">' . esc_html( $label ) . '</label><p class="th-muted" id="th-own-help">' . esc_html( $help ) . '</p><input type="text" class="th-input th-input-text th-own-code" id="' . esc_attr( self::FIELD ) . '" name="code" required aria-describedby="' . ( $is_wrong ? 'th-own-error ' : '' ) . 'th-own-help"' . ( $is_wrong ? ' aria-invalid="true"' : '' ) . ' ' . $attributes . '></div>'; // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- constant attributes.
	}

	/**
	 * Whether an error is about the code.
	 *
	 * @param \WP_Error|null $error Error.
	 * @return bool
	 */
	private static function is_code_wrong( $error ) {
		return $error && in_array( $error->get_error_code(), array( 'towerhound_code', 'towerhound_wait' ), true );
	}

	/**
	 * Prints a button that says what the form does, with an explanation.
	 *
	 * @param string $task What it does.
	 * @param string $text Text of the button.
	 * @param string $help Explanation.
	 */
	private static function choice( $task, $text, $help ) {
		echo '<li><p class="th-muted" id="th-own-about-' . esc_attr( $task ) . '">' . esc_html( $help ) . '</p><button type="submit" class="th-btn" name="task" value="' . esc_attr( $task ) . '" aria-describedby="th-own-about-' . esc_attr( $task ) . '">' . esc_html( $text ) . '</button></li>';
	}

	/**
	 * Prints the link that leaves the page without a change.
	 *
	 * @param array $frame See above.
	 */
	private static function back( array $frame ) {
		if ( '' !== $frame['back'] ) {
			echo '<div><a class="th-btn th-btn-plain" href="' . esc_url( $frame['back'] ) . '">' . esc_html__( 'Go back', 'towerhound' ) . '</a></div>';
		}
	}

	/**
	 * A name for the authenticator app, or another one when it is too long for a QR code that is easy to scan.
	 *
	 * @param string $name    Name.
	 * @param string $instead Shorter name.
	 * @return string
	 */
	private static function short( $name, $instead ) {
		$name = trim( wp_specialchars_decode( $name, ENT_QUOTES ) );
		return '' === $name || strlen( rawurlencode( $name ) ) > 90 ? $instead : $name;
	}
}
