<?php
/**
 * Setting up and changing the own second factor.
 *
 * @package TowerHound
 */

namespace TowerHound\Login;

use TowerHound\Admin\Confirm;
use TowerHound\Support\Settings;
use TowerHound\Support\Store;

defined( 'ABSPATH' ) || exit;

/**
 * What users can do with the second factor of their own account. Nothing is printed here. The TowerHound page shows it to those who
 * manage TowerHound, see TwoFactorScreen, and the login page to everybody else, see TwoFactorPages.
 */
final class TwoFactorAccount {

	const NONCE = 'towerhound_own_two_factor';

	/** Seconds in which a secret that is shown has to be confirmed with a code. */
	const SECRET_LIFETIME = 3600;

	/**
	 * Does what the form of this request asks for, and says what to show.
	 *
	 * Pages: "set_up" with a new secret, "change", "codes" with new backup codes, and "unknown" if it cannot be set up here. After
	 * "moving" and "kept" the page has to be opened again, and after "off" there is nothing left to show.
	 *
	 * @param \WP_User $user       User of this request.
	 * @param bool     $is_waiting Whether a login waits for this.
	 * @return array {page, error (\WP_Error|null), secret, codes, done (what was done), is_moving, asks_password}
	 */
	public static function handle( $user, $is_waiting ) {
		list( $task, $error ) = self::task();
		if ( TwoFactor::since( $user->ID ) > 0 && ! self::is_moving( $user ) ) {
			return self::change( $user, $task, $error );
		}
		return self::set_up( $user, $is_waiting, $task, $error );
	}

	/**
	 * What the form of this request asks for.
	 *
	 * @return array {task, error}. The task is empty when there is none, or when the nonce is not right.
	 */
	public static function task() {
		$task = self::posted( 'task' );
		if ( '' !== $task && ! wp_verify_nonce( self::posted( '_wpnonce' ), self::NONCE ) ) {
			return array( '', new \WP_Error( 'towerhound_expired', __( 'This page has been open for too long. Please try again.', 'towerhound' ) ) );
		}
		return array( $task, null );
	}

	/**
	 * Reads a field of the form.
	 *
	 * @param string $name Name.
	 * @return string
	 */
	public static function posted( $name ) {
		return isset( $_POST[ $name ] ) && is_string( $_POST[ $name ] ) ? sanitize_text_field( wp_unslash( $_POST[ $name ] ) ) : ''; // phpcs:ignore WordPress.Security.NonceVerification.Missing -- verified in task() before anything is done.
	}

	/**
	 * Checks the code that was sent. A wrong one counts as a failed login, so that the login protection locks out the address.
	 *
	 * @param \WP_User $user User.
	 * @return \WP_Error|null Null when it is right.
	 */
	public static function check_code( $user ) {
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
			return new \WP_Error( 'towerhound_wait', __( 'There were too many wrong codes, so codes of the app are not accepted for a day. Use a backup code. If that was not you, somebody knows your password: change it after you logged in.', 'towerhound' ) );
		}
		$error = new \WP_Error( 'towerhound_code', __( 'This code is not correct or was used already. Wait for the next one in the app, and check that the clock of your phone is right.', 'towerhound' ) );
		/** This action is documented in wp-includes/pluggable.php */
		do_action( 'wp_login_failed', $user->user_login, $error ); // phpcs:ignore WordPress.NamingConventions.PrefixAllGlobals.NonPrefixedHooknameFound -- hook of WordPress.
		return $error;
	}

	/**
	 * Makes a new secret, and switches the second factor on when a code proves that the app has it.
	 *
	 * Who has just entered the password, or a code to move to another phone, is not asked for more. Anybody else has to enter the
	 * password: a browser that somebody left open must not be enough to lock them out.
	 *
	 * @param \WP_User       $user       User.
	 * @param bool           $is_waiting Whether a login waits for this.
	 * @param string         $task       What to do, empty to show the page.
	 * @param \WP_Error|null $error      Error to show.
	 * @return array See handle().
	 */
	private static function set_up( $user, $is_waiting, $task, $error ) {
		$key       = self::key( $user );
		$is_moving = self::is_moving( $user );
		if ( $is_moving && 'keep' === $task ) {
			Store::delete( $key );
			return self::page( 'kept' );
		}
		$secret = (string) substr( Store::get( $key ), 2 );
		if ( '' === $secret ) {
			$secret = Totp::new_secret();
			if ( '' === self::token() || ! \WP_Session_Tokens::get_instance( $user->ID )->get( self::token() ) || ! Store::set( $key, '0|' . $secret, time() + self::SECRET_LIFETIME ) ) {
				return self::page( 'unknown', array( 'error' => new \WP_Error( 'towerhound_session', __( 'Two-factor login cannot be set up, because this site keeps its logins in a way that TowerHound does not know.', 'towerhound' ) ) ) );
			}
		}
		$is_known = $is_waiting || $is_moving;
		if ( 'set_up' === $task ) {
			$step  = Totp::find( $secret, (string) preg_replace( '/[\s-]+/', '', self::posted( 'code' ) ), time() );
			$error = $is_known ? null : self::check_password();
			if ( ! $error && 0 === $step ) {
				/* translators: %s: time, e.g. 14:05:30. */
				$error = new \WP_Error( 'towerhound_code', sprintf( __( 'This code is not correct. Wait for the next one in the app and try again. If that does not help, compare the clocks: this site thinks it is %s UTC.', 'towerhound' ), gmdate( 'H:i:s' ) ) );
			}
			if ( ! $error ) {
				Store::delete( $key );
				$codes = TwoFactor::enable( $user->ID, $secret, $step );
				TwoFactorGate::complete( $user, true );
				return self::page(
					'codes',
					array(
						'codes' => $codes,
						'done'  => __( 'Two-factor login is on. If you were logged in on other devices, you are logged out there.', 'towerhound' ),
					)
				);
			}
		}
		return self::page(
			'set_up',
			array(
				'error'         => $error,
				'secret'        => $secret,
				'is_moving'     => $is_moving,
				'asks_password' => ! $is_known,
			)
		);
	}

	/**
	 * Lets a user make new backup codes, move to another phone or switch the second factor off. Each needs a code.
	 *
	 * @param \WP_User       $user  User.
	 * @param string         $task  What to do, empty to show the page.
	 * @param \WP_Error|null $error Error to show.
	 * @return array See handle().
	 */
	private static function change( $user, $task, $error ) {
		if ( in_array( $task, TwoFactor::is_required( $user ) ? array( 'codes', 'move' ) : array( 'codes', 'move', 'off' ), true ) ) {
			$error = self::check_code( $user );
			if ( ! $error && 'codes' === $task ) {
				return self::page(
					'codes',
					array(
						'codes' => TwoFactor::new_backup_codes( $user->ID ),
						'done'  => __( 'These are your new backup codes. The old ones do not work any more.', 'towerhound' ),
					)
				);
			}
			if ( ! $error && 'move' === $task ) {
				Store::set( self::key( $user ), '1|' . Totp::new_secret(), time() + self::SECRET_LIFETIME );
				return self::page( 'moving' );
			}
			if ( ! $error ) {
				TwoFactor::reset( $user->ID );
				return self::page( 'off' );
			}
		}
		return self::page( 'change', array( 'error' => $error ) );
	}

	/**
	 * Completes the answer of handle().
	 *
	 * @param string $page   What to show.
	 * @param array  $values What is different from the default.
	 * @return array
	 */
	private static function page( $page, array $values = array() ) {
		return $values + array(
			'page'          => $page,
			'error'         => null,
			'secret'        => '',
			'codes'         => array(),
			'done'          => '',
			'is_moving'     => false,
			'asks_password' => false,
		);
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
		return new \WP_Error( 'towerhound_password', 'password_wait' === $problem ? __( 'There were too many wrong passwords. Try again in 15 minutes.', 'towerhound' ) : __( 'The password is not correct.', 'towerhound' ) );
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
}
