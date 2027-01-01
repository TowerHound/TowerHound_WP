<?php
/**
 * Second factor of an account.
 *
 * @package TowerHound
 */

namespace TowerHound\Login;

use TowerHound\Activity\Recorder;
use TowerHound\Support\Network;
use TowerHound\Support\Settings;
use TowerHound\Support\Store;

defined( 'ABSPATH' ) || exit;

/**
 * Who has a second factor, who needs one, and whether a code is right.
 *
 * Everything belongs to the user and is kept in the user meta, which the sites of a network share and WordPress deletes together
 * with the user. The secret is stored as it is: a key for it could only come from wp-config.php, and when the keys there are
 * renewed, as one does after an attack, nobody could log in any more. Of the backup codes only checksums are stored.
 *
 * The names of the meta begin with "_", because other plugins show and change what does not, WooCommerce for example over its API.
 *
 * Each code works once. That is up to the database, so it also holds for requests at the same moment.
 *
 * Recovery: a backup code; another administrator, or WP-CLI, who resets the account; or
 * define( 'TOWERHOUND_DISABLE_TWO_FACTOR', true ); in wp-config.php, which suspends the second step for everybody.
 */
final class TwoFactor {

	/** User meta: when it was set up and the secret, with "|" between them. */
	const META = '_towerhound_two_factor';

	/** User meta: step of the last code that was used, see Totp. */
	const META_STEP = '_towerhound_two_factor_step';

	/** User meta, one row per code: checksum of a backup code. */
	const META_BACKUP = '_towerhound_two_factor_backup';

	/** Role that stands for the administrators of a network. */
	const NETWORK_ADMIN = 'super_admin';

	const BACKUP_CODES = 10;

	/**
	 * Wrong codes of the app in a row, from any address, after which it is not asked any more for a day. Whoever gets that far knows
	 * the password. Backup codes still work, because they are too long to be guessed.
	 */
	const MAX_TRIES = 20;

	/** Results of check(). */
	const RIGHT = 'right';
	const WRONG = 'wrong';
	const WAIT  = 'wait';

	/**
	 * Whether second factors are asked for.
	 *
	 * @return bool
	 */
	public static function is_active() {
		return ! ( defined( 'TOWERHOUND_DISABLE_TWO_FACTOR' ) && TOWERHOUND_DISABLE_TWO_FACTOR );
	}

	/**
	 * When a user set up the second factor they have now.
	 *
	 * @param int $id User.
	 * @return int Unix time, 0 for none.
	 */
	public static function since( $id ) {
		return (int) self::stored( $id )[0];
	}

	/**
	 * Whether a role of a user needs a second factor. On a network these are the roles on the current site.
	 *
	 * @param \WP_User   $user  User.
	 * @param array|null $roles Roles that need one, those of the settings by default.
	 * @return bool
	 */
	public static function is_required( $user, $roles = null ) {
		$roles = null === $roles ? (array) Settings::boot()['two_factor'] : $roles;
		if ( ! $roles ) {
			return false;
		}
		if ( array_intersect( $roles, (array) $user->roles ) ) {
			return true;
		}
		// Not is_super_admin(): in old versions such as WordPress 4.7 it asks who the current user is, and this is called to find out.
		return in_array( self::NETWORK_ADMIN, $roles, true ) && Network::is_on() && in_array( $user->user_login, get_super_admins(), true );
	}

	/**
	 * Whether the password of a user is not enough to log in.
	 *
	 * @param \WP_User $user User.
	 * @return bool
	 */
	public static function concerns( $user ) {
		return self::is_active() && ( self::since( $user->ID ) > 0 || self::is_required( $user ) );
	}

	/**
	 * Gives a user a second factor in place of the one they may have.
	 *
	 * @param int    $id     User.
	 * @param string $secret Secret, see Totp.
	 * @param int    $step   Step of the code that proved that the user has it. This code is used up.
	 * @return string[] Backup codes. Nobody can read them later.
	 */
	public static function enable( $id, $secret, $step ) {
		self::forget( $id );
		update_user_meta( $id, self::META_STEP, (string) $step );
		$codes = self::new_backup_codes( $id );
		update_user_meta( $id, self::META, time() . '|' . $secret );
		Recorder::about_user( 'two_factor_on', $id, array(), array(), true );
		return $codes;
	}

	/**
	 * Takes the second factor and the backup codes from a user.
	 *
	 * @param int $id User.
	 */
	public static function reset( $id ) {
		$had_one = self::since( $id ) > 0;
		self::forget( $id );
		if ( $had_one ) {
			Recorder::about_user( 'two_factor_off', $id );
		}
	}

	/**
	 * Deletes what is stored about a user.
	 *
	 * @param int $id User.
	 */
	private static function forget( $id ) {
		foreach ( array( self::META, self::META_STEP, self::META_BACKUP ) as $key ) {
			delete_user_meta( $id, $key );
		}
		Store::delete( self::counter( $id ) );
	}

	/**
	 * Takes it from all users (uninstall only).
	 */
	public static function destroy() {
		foreach ( array( self::META, self::META_STEP, self::META_BACKUP ) as $key ) {
			delete_metadata( 'user', 0, $key, '', true );
		}
	}

	/**
	 * Makes new backup codes. The old ones stop working.
	 *
	 * @param int $id User.
	 * @return string[]
	 */
	public static function new_backup_codes( $id ) {
		delete_user_meta( $id, self::META_BACKUP );
		$codes = array();
		for ( $i = 0; $i < self::BACKUP_CODES; $i++ ) {
			$code    = substr( Totp::new_secret(), 0, 12 ); // 60 bits.
			$codes[] = implode( '-', str_split( $code, 4 ) );
			add_user_meta( $id, self::META_BACKUP, self::checksum( $code ) );
		}
		return $codes;
	}

	/**
	 * Number of backup codes that were not used yet.
	 *
	 * @param int $id User.
	 * @return int
	 */
	public static function backup_codes_left( $id ) {
		return count( (array) get_user_meta( $id, self::META_BACKUP, false ) );
	}

	/**
	 * Checks a code of the app or a backup code and uses it up.
	 *
	 * @param int    $id   User.
	 * @param string $code Code as it was typed.
	 * @return string RIGHT, WRONG, or WAIT when codes of the app are not accepted for now.
	 */
	public static function check( $id, $code ) {
		wp_cache_delete( $id, 'user_meta' ); // Another request may have used a code a moment ago.
		$code   = strtoupper( (string) preg_replace( '/[\s-]+/', '', $code ) );
		$secret = self::stored( $id )[1];
		if ( '' === $secret || '' === $code ) {
			return self::WRONG;
		}
		if ( ! preg_match( '/^[0-9]{' . Totp::DIGITS . '}$/D', $code ) ) {
			$is_right = delete_user_meta( $id, self::META_BACKUP, self::checksum( $code ) );
		} elseif ( ! Store::count( self::counter( $id ), self::MAX_TRIES, time() + DAY_IN_SECONDS ) ) { // Before the code is checked.
			return self::WAIT;
		} else {
			$is_right = self::use_step( $id, Totp::find( $secret, $code, time() ) );
		}
		if ( ! $is_right ) {
			return self::WRONG;
		}
		Store::delete( self::counter( $id ) );
		return self::RIGHT;
	}

	/**
	 * Marks the code of a step and all before it as used.
	 *
	 * @param int $id   User.
	 * @param int $step Step, 0 for none.
	 * @return bool False when it was used already.
	 */
	private static function use_step( $id, $step ) {
		$last = (int) get_user_meta( $id, self::META_STEP, true );
		// A last step in the future means that the clock of the server was wrong then. It must not lock the user out now.
		$is_new = $step > $last || $last > Totp::step( time() ) + Totp::WINDOW;
		// Only if the stored step is still the one that was read: of two requests with the same code, one gets through.
		return $step > 0 && $is_new && (bool) update_user_meta( $id, self::META_STEP, (string) $step, (string) $last );
	}

	/**
	 * What is stored about a user.
	 *
	 * @param int $id User.
	 * @return array {Unix time, secret}, "0" and empty for none.
	 */
	private static function stored( $id ) {
		$value = get_user_meta( $id, self::META, true );
		return is_string( $value ) && preg_match( '/^([1-9][0-9]*)\|([A-Z2-7]{32})$/D', $value, $parts ) ? array( $parts[1], $parts[2] ) : array( '0', '' );
	}

	/**
	 * What is stored of a backup code.
	 *
	 * @param string $code Code without hyphens.
	 * @return string
	 */
	private static function checksum( $code ) {
		return hash( 'sha256', 'towerhound-backup|' . $code );
	}

	/**
	 * Name of the counter of wrong codes.
	 *
	 * @param int $id User.
	 * @return string
	 */
	private static function counter( $id ) {
		return 'two_factor_tries_' . (int) $id;
	}
}
