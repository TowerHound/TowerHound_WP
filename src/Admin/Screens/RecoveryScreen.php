<?php
/**
 * View of the scan results tab for the time after an attack.
 *
 * @package TowerHound
 */

namespace TowerHound\Admin\Screens;

use TowerHound\Admin\AdminPage;
use TowerHound\Admin\Confirm;
use TowerHound\Admin\Events;
use TowerHound\Admin\Format;
use TowerHound\Admin\Ui;
use TowerHound\Login\TwoFactor;
use TowerHound\Recovery\Keys;
use TowerHound\Recovery\Recovery;
use TowerHound\Repair\Repairs;
use TowerHound\Scanner\Findings;
use TowerHound\Support\Network;

defined( 'ABSPATH' ) || exit;

/**
 * Malicious files are gone, but whoever put them there may still be logged in or know passwords. One form does all that helps
 * against it. Nothing in it happens without the password of the administrator, even if that was confirmed a moment ago. A second,
 * small form deletes the copy of wp-config.php that an interrupted change left behind.
 */
final class RecoveryScreen {

	const VIEW  = 'recovery';
	const NONCE = 'towerhound_recovery';
	const COPY  = 'towerhound_recovery_copy';

	/** Characters that a new password of one's own has at least. */
	const MIN_LENGTH = 12;

	/**
	 * What the form asked for, to show it again after an error. See wish().
	 *
	 * @var array|null
	 */
	private static $wish = null;

	/**
	 * Why nothing was done.
	 *
	 * @var string
	 */
	private static $error = '';

	/**
	 * How it went, see Recovery::run().
	 *
	 * @var array|null
	 */
	private static $result = null;

	/**
	 * Address of the view.
	 *
	 * @return string
	 */
	public static function url() {
		return AdminPage::url( 'findings', array( 'view' => self::VIEW ) );
	}

	/**
	 * Does what the form asks for, before WordPress prints anything: the browser gets new cookies. It is not among the Actions, because
	 * the answer names users and is stored nowhere.
	 */
	public static function handle() {
		$is_copy = isset( $_POST[ self::COPY ] );
		if ( 'findings' !== AdminPage::arg( 'tab' ) || self::VIEW !== AdminPage::arg( 'view' ) || ! ( $is_copy || isset( $_POST['towerhound_recovery'] ) ) || ! self::is_allowed() ) {
			return;
		}
		$nonce = isset( $_POST['_wpnonce'] ) && is_string( $_POST['_wpnonce'] ) ? sanitize_text_field( wp_unslash( $_POST['_wpnonce'] ) ) : '';
		if ( ! wp_verify_nonce( $nonce, $is_copy ? self::COPY : self::NONCE ) ) {
			self::$error = __( 'Nothing was done, because this page has been open for too long. Please try again.', 'towerhound' );
			return;
		}
		if ( $is_copy ) {
			Keys::forget();
			return;
		}
		self::$wish  = self::wish();
		self::$error = self::mistake( self::$wish );
		if ( '' === self::$error ) {
			$problem     = Confirm::check( true );
			self::$error = '' === $problem ? '' : self::password_messages()[ $problem ];
		}
		if ( '' === self::$error ) {
			self::$result = Recovery::run( self::$wish );
		}
	}

	/**
	 * Whether the current user may do this. It concerns all accounts.
	 *
	 * @return bool
	 */
	private static function is_allowed() {
		return current_user_can( Network::capability() ) && current_user_can( 'edit_users' );
	}

	/**
	 * Reads the form.
	 *
	 * @return array See Recovery::run(), and also {names: what was typed, unknown: names nobody has, repeat: the new password once more,
	 *               keep: whether the own password is to stay}.
	 */
	private static function wish() {
		// phpcs:disable WordPress.Security.NonceVerification.Missing -- verified in handle().
		$ids   = isset( $_POST['users'] ) && is_array( $_POST['users'] ) ? array_map( 'absint', wp_unslash( $_POST['users'] ) ) : array();
		$names = isset( $_POST['names'] ) && is_string( $_POST['names'] ) ? sanitize_textarea_field( wp_unslash( $_POST['names'] ) ) : '';
		$wish  = array(
			'sessions'   => isset( $_POST['sessions'] ),
			'apps'       => isset( $_POST['apps'] ),
			'keys'       => isset( $_POST['keys'] ),
			'two_factor' => isset( $_POST['two_factor'] ),
			'users'      => array(),
			'names'      => $names,
			'unknown'    => array(),
			'own'        => self::password( 'own' ),
			'repeat'     => self::password( 'repeat' ),
			'keep'       => isset( $_POST['keep'] ),
		);
		// phpcs:enable WordPress.Security.NonceVerification.Missing
		foreach ( array_unique( $ids ) as $id ) {
			$user = get_userdata( $id );
			if ( $user ) {
				$wish['users'][ $user->ID ] = $user;
			}
		}
		foreach ( array_filter( array_map( 'trim', explode( "\n", $names ) ) ) as $name ) {
			$user = get_user_by( 'login', $name );
			$user = $user || ! is_email( $name ) ? $user : get_user_by( 'email', $name );
			if ( $user ) {
				$wish['users'][ $user->ID ] = $user;
			} else {
				$wish['unknown'][] = $name;
			}
		}
		return $wish;
	}

	/**
	 * Reads a password.
	 *
	 * @param string $name Field.
	 * @return string With slashes: WordPress stores the hash of a password as it arrives, and compares it in the same way at the login.
	 */
	private static function password( $name ) {
		return isset( $_POST[ $name ] ) && is_string( $_POST[ $name ] ) ? trim( $_POST[ $name ] ) : ''; // phpcs:ignore WordPress.Security.NonceVerification.Missing, WordPress.Security.ValidatedSanitizedInput -- called after the nonce was verified; a password must not be altered.
	}

	/**
	 * What is wrong with the new password of the current user.
	 *
	 * @param array $wish See wish().
	 * @return string Empty for nothing.
	 */
	private static function own_mistake( array $wish ) {
		if ( '' === $wish['own'] && '' === $wish['repeat'] ) {
			return $wish['keep'] ? '' : __( 'Nothing was done. Enter a new password for yourself, or confirm that you have changed it since the attack.', 'towerhound' );
		}
		if ( $wish['own'] !== $wish['repeat'] ) {
			return __( 'Nothing was done, because the two entries of your new password are not the same.', 'towerhound' );
		}
		if ( self::password( 'password' ) === $wish['own'] ) { // Only what was typed is compared: the answer must not tell a thief of the login what the password is.
			return __( 'Nothing was done, because your new password is the same as the one you have now.', 'towerhound' );
		}
		$plain = wp_unslash( $wish['own'] );
		if ( false !== strpos( $plain, '\\' ) ) {
			return __( 'Nothing was done, because WordPress does not allow the character “\\” in a password.', 'towerhound' );
		}
		if ( strlen( $plain ) < self::MIN_LENGTH ) {
			/* translators: %s: number of characters. */
			return sprintf( __( 'Nothing was done. Your new password needs at least %s characters.', 'towerhound' ), self::MIN_LENGTH );
		}
		return '';
	}

	/**
	 * What is wrong with the form. Nothing is done then, not even the parts that are right.
	 *
	 * @param array $wish See wish().
	 * @return string Empty for nothing.
	 */
	private static function mistake( array $wish ) {
		if ( $wish['unknown'] ) {
			/* translators: %s: names. */
			return sprintf( __( 'Nothing was done, because there is no user with this name or email address: %s', 'towerhound' ), implode( ', ', array_slice( $wish['unknown'], 0, 10 ) ) );
		}
		if ( ! $wish['users'] && ! $wish['sessions'] && ! $wish['apps'] && ! $wish['keys'] && '' === $wish['own'] ) {
			return $wish['two_factor'] ? __( 'Nothing was done. Select the users whose two-factor login you want to reset.', 'towerhound' ) : __( 'Nothing was done, because nothing was selected.', 'towerhound' );
		}
		if ( isset( $wish['users'][ get_current_user_id() ] ) ) {
			return __( 'Nothing was done. Your own new password belongs in the field at the top, not among the other users.', 'towerhound' );
		}
		if ( count( $wish['users'] ) > Recovery::MAX_USERS ) {
			/* translators: %s: number of users. */
			return sprintf( __( 'Nothing was done. Select at most %s users at a time.', 'towerhound' ), Format::number( Recovery::MAX_USERS ) );
		}
		foreach ( $wish['users'] as $user ) {
			if ( ! current_user_can( 'edit_user', $user->ID ) ) {
				/* translators: %s: user name. */
				return sprintf( __( 'Nothing was done, because you are not allowed to change the account %s.', 'towerhound' ), $user->user_login );
			}
		}
		return self::own_mistake( $wish );
	}

	/**
	 * Messages about the password.
	 *
	 * @return string[]
	 */
	private static function password_messages() {
		return array(
			'password_wrong' => __( 'Nothing was done, because this is not the password of your account.', 'towerhound' ),
			'password_wait'  => __( 'Nothing was done, because a wrong password was entered too often. Wait 15 minutes.', 'towerhound' ),
		);
	}

	/**
	 * Why the security keys were not or cannot be renewed.
	 *
	 * @param string $code See Keys::problem() and Keys::renew().
	 * @return string
	 */
	private static function keys_text( $code ) {
		$texts = array(
			'mods'        => __( 'DISALLOW_FILE_MODS in wp-config.php forbids WordPress to change files.', 'towerhound' ),
			'readonly'    => __( 'The web server is not allowed to replace wp-config.php, or the file is a link or belongs to another user.', 'towerhound' ),
			'server'      => __( 'A setting of PHP on this server prevents TowerHound from making sure that your site still works with a new wp-config.php.', 'towerhound' ),
			'elsewhere'   => __( 'At least one of the keys is not written in wp-config.php as usual. It may come from another file or from the settings of the server.', 'towerhound' ),
			'other'       => __( 'Another plugin provides the keys of this site, or they are from a very old version of WordPress.', 'towerhound' ),
			'unchecked'   => __( 'Your site cannot open its own pages, so TowerHound could not have noticed if it stopped working.', 'towerhound' ),
			'busy'        => __( 'TowerHound was changing another file at the same time. Try again in a minute.', 'towerhound' ),
			'failed'      => __( 'The new file could not be written completely, or somebody else changed wp-config.php at the same time.', 'towerhound' ),
			'kept'        => __( 'Decide first what happens with the old wp-config.php, see the top of this page.', 'towerhound' ),
			'undone'      => __( 'Your site stopped working with the new file, so TowerHound put the old one back at once.', 'towerhound' ),
			'undo_failed' => __( 'Your site does not work with the new file, and the old one could not be put back. It is next to wp-config.php and its name begins with “.towerhound-”. Rename it to wp-config.php over SFTP.', 'towerhound' ),
		);
		return $texts[ $code ];
	}

	/**
	 * Prints the view.
	 */
	public static function render() {
		echo '<div class="th-page-head"><div><h1 class="th-h1-page">' . esc_html__( 'After an attack', 'towerhound' ) . '</h1><p class="th-muted">' . esc_html__( 'The malicious files are gone, but whoever put them there may still be logged in or know passwords. Lock them out here.', 'towerhound' ) . '</p></div><a class="th-link" data-th-nav href="' . esc_url( AdminPage::url( 'findings', array( 'view' => 'list' ) ) ) . '">' . esc_html__( 'Back to the findings', 'towerhound' ) . '</a></div>';
		if ( ! self::is_allowed() ) {
			Ui::note( 'medium', __( 'This concerns the accounts of all users, and your role is not allowed to edit users. Ask another administrator.', 'towerhound' ) );
			return;
		}
		if ( null !== self::$result ) {
			self::result( self::$result );
			self::rest();
			return;
		}
		$kept = Keys::settle();
		if ( '' !== self::$error ) {
			echo '<div class="th-flash th-flash-error" role="alert">';
			Ui::icon( 'medium' );
			echo '<p>' . esc_html( self::$error ) . '</p></div>';
		}
		if ( '' !== $kept ) {
			self::kept( $kept );
		}
		$counts = Findings::by_severity();
		$urgent = $counts['critical'] + $counts['high'];
		if ( $urgent > 0 ) {
			/* translators: %s: number of findings. */
			Ui::note( 'medium', sprintf( _n( '%s urgent finding is still open. Look at it first: as long as malicious code runs on the site, it can read new passwords as well.', '%s urgent findings are still open. Look at them first: as long as malicious code runs on the site, it can read new passwords as well.', $urgent, 'towerhound' ), Format::number( $urgent ) ) );
		}
		self::form();
		self::rest();
	}

	/**
	 * Prints what to do after the security keys were renewed only half.
	 *
	 * @param string $kept See Keys::settle().
	 */
	private static function kept( $kept ) {
		if ( 'fix_busy' === $kept ) {
			/* translators: %s: number of minutes. */
			Ui::note( 'medium', sprintf( __( 'The security keys are being renewed right now, or the server stopped while it did that. Reload this page in %s minutes: then it says whether something is left to do. If your site does not work until then, look next to wp-config.php for a file whose name begins with “.towerhound-” and rename it to wp-config.php over SFTP. It is the old one.', 'towerhound' ), (int) ceil( Repairs::TIMEOUT / MINUTE_IN_SECONDS ) ) );
			return;
		}
		echo '<section class="th-card th-stack th-stack-16" role="status" aria-labelledby="th-recovery-copy"><h2 class="th-h3" id="th-recovery-copy">' . esc_html__( 'The old wp-config.php is still there', 'towerhound' ) . '</h2><p>' . esc_html__( 'Renewing the security keys did not get to its end, so TowerHound does not know whether your site works with the new file. Open the start page and a few others, also without being logged in.', 'towerhound' ) . '</p><ul class="th-rest"><li>';
		/* translators: %s: name of a file. */
		echo esc_html( sprintf( __( 'If something is broken, rename the file %s to wp-config.php over SFTP. This puts the old one back.', 'towerhound' ), $kept ) ) . '</li><li>' . esc_html__( 'If everything works, delete it. It has the password of your database.', 'towerhound' ) . '</li></ul>';
		echo '<form method="post" action="' . esc_url( self::url() ) . '"><input type="hidden" name="' . esc_attr( self::COPY ) . '" value="1"><input type="hidden" name="_wpnonce" value="' . esc_attr( wp_create_nonce( self::COPY ) ) . '">'; // Without an ID, because the other form has one with this name.
		echo '<button type="submit" class="th-btn">' . esc_html__( 'My site works, delete the old file', 'towerhound' ) . '</button></form></section>';
	}

	/**
	 * Prints the form.
	 */
	private static function form() {
		$apps = Recovery::count_apps();
		$wish = null !== self::$wish ? self::$wish : array(
			'sessions'   => true,
			'apps'       => $apps > 0,
			'keys'       => false,
			'two_factor' => false,
			'users'      => array(),
			'names'      => '',
			'keep'       => false,
		);
		echo '<form method="post" class="th-stack th-stack-20 th-recovery" action="' . esc_url( self::url() ) . '" data-th-once><input type="hidden" name="towerhound_recovery" value="1">';
		wp_nonce_field( self::NONCE, '_wpnonce', false );

		self::own( $wish['keep'] );

		echo '<section class="th-card th-settings">';
		Ui::row( 'sessions', __( 'Log everybody out', 'towerhound' ), __( 'Ends every session on every device. You stay logged in on this one. Everybody else has to log in again, customers as well. Links for a new password from earlier emails stop working.', 'towerhound' ), false );
		Ui::toggle( 'sessions', $wish['sessions'] );
		Ui::row_end();
		if ( $apps > 0 || class_exists( 'WP_Application_Passwords' ) ) {
			/* translators: %s: number of users. */
			$text = $apps > 0 ? sprintf( _n( '%s user has some. With one of these, a program gets in without the normal password, and a new normal password does not change that.', '%s users have some. With one of these, a program gets in without the normal password, and a new normal password does not change that.', $apps, 'towerhound' ), Format::number( $apps ) ) : __( 'Nobody has one right now.', 'towerhound' );
			Ui::row( 'apps', __( 'Delete all application passwords', 'towerhound' ), $text, false, $apps > 0 ? __( 'apps and services that are connected to your site with one. They need a new one. Keys that other plugins give out, for example those of a shop, are not deleted: look for them in these plugins.', 'towerhound' ) : '' );
			Ui::toggle( 'apps', $wish['apps'] );
			Ui::row_end();
		}
		self::keys( $wish['keys'] );
		echo '</section>';

		self::users( $wish );

		echo '<section class="th-card th-stack th-stack-16" aria-labelledby="th-recovery-confirm"><h2 class="th-h3" id="th-recovery-confirm">' . esc_html__( 'Confirm it is you', 'towerhound' ) . '</h2><p class="th-muted">' . esc_html__( 'This cannot be undone. It can take a minute. Leave the page open.', 'towerhound' ) . '</p>';
		Confirm::field( 'th-password', true );
		echo '<div class="th-actions"><button type="submit" class="th-btn th-btn-primary">' . esc_html__( 'Lock attackers out', 'towerhound' ) . '</button></div></section></form>';
	}

	/**
	 * Prints the fields for the password of the current user.
	 *
	 * @param bool $is_kept Whether it is to stay.
	 */
	private static function own( $is_kept ) {
		echo '<section class="th-card th-stack th-stack-16" aria-labelledby="th-recovery-own"><h2 class="th-h3" id="th-recovery-own">' . esc_html__( 'Your own password', 'towerhound' ) . '</h2><p>' . esc_html__( 'If the attacker knows it, they log in again as soon as everybody was logged out. So it is changed first. You stay logged in.', 'towerhound' ) . '</p>';
		echo '<input type="text" name="user_login" value="' . esc_attr( wp_get_current_user()->user_login ) . '" autocomplete="username" readonly hidden>'; // Tells a password manager whose password this is.
		echo '<div class="th-field"><label for="th-own">' . esc_html__( 'New password', 'towerhound' ) . '</label><input type="password" class="th-input th-input-text" id="th-own" name="own" autocomplete="new-password" aria-describedby="th-own-help"><p class="th-muted" id="th-own-help">';
		/* translators: %s: number of characters. */
		echo esc_html( sprintf( __( 'At least %s characters. Take one that you use nowhere else.', 'towerhound' ), self::MIN_LENGTH ) ) . '</p></div>';
		echo '<div class="th-field"><label for="th-repeat">' . esc_html__( 'New password again', 'towerhound' ) . '</label><input type="password" class="th-input th-input-text" id="th-repeat" name="repeat" autocomplete="new-password"></div>';
		echo '<label class="th-check"><input type="checkbox" name="keep" value="1"' . checked( $is_kept, true, false ) . '><span>' . esc_html__( 'I have changed it since the attack, so it can stay', 'towerhound' ) . '</span></label></section>';
	}

	/**
	 * Prints the row about the security keys.
	 *
	 * @param bool $is_on Whether it is selected.
	 */
	private static function keys( $is_on ) {
		$problem = Keys::problem();
		$help    = __( 'WordPress signs login cookies with them. Who has read them can make cookies of their own. Renewing them also logs everybody else out.', 'towerhound' );
		if ( '' === $problem ) {
			$help .= ' ' . __( 'If they are in wp-config.php, TowerHound makes a copy of the file first and puts it back if your site stops working. The next scan reports the file as changed.', 'towerhound' );
		}
		Ui::row( 'keys', __( 'Renew the security keys', 'towerhound' ), $help, false, __( 'plugins that encrypt something with these keys, such as the password of a mail server. You have to enter it again there.', 'towerhound' ) );
		if ( '' === $problem ) {
			Ui::toggle( 'keys', $is_on );
		} else {
			echo '<p>' . esc_html( __( 'Not possible from here.', 'towerhound' ) . ' ' . self::keys_text( $problem ) ) . '</p>';
			if ( 'kept' !== $problem ) {
				self::by_hand();
			}
		}
		Ui::row_end();
	}

	/**
	 * Prints new keys for somebody who changes the file by hand.
	 */
	private static function by_hand() {
		$lines = Keys::lines();
		echo '<details class="th-source"><summary class="th-link">' . esc_html__( 'Do it yourself', 'towerhound' ) . '</summary><div class="th-stack th-by-hand"><p class="th-muted">' . esc_html__( 'Make a copy of wp-config.php. Then replace the lines with the same names in it with these, or add them above the line that says “stop editing”. They were made for you just now and are not stored. Everybody has to log in again afterwards, you as well.', 'towerhound' ) . '</p><pre class="th-code" tabindex="0" aria-label="' . esc_attr__( 'New security keys', 'towerhound' ) . '"><span>' . esc_html( rtrim( $lines ) ) . '</span></pre><div><button type="button" class="th-btn th-btn-small" data-th-copy="' . esc_attr( $lines ) . '" hidden>';
		Ui::icon( 'copy', 16 );
		echo '<span>' . esc_html__( 'Copy', 'towerhound' ) . '</span><span class="screen-reader-text"> ' . esc_html__( 'the new keys', 'towerhound' ) . '</span></button></div></div></details>';
	}

	/**
	 * Prints the users who can get a new password.
	 *
	 * @param array $wish See wish().
	 */
	private static function users( array $wish ) {
		$found = Recovery::users();
		$users = array();
		foreach ( $found['users'] as $user ) {
			if ( get_current_user_id() !== $user->ID && current_user_can( 'edit_user', $user->ID ) ) {
				$users[] = $user;
			}
		}
		echo '<section class="th-card th-card-list" aria-labelledby="th-recovery-users"><div class="th-list-head"><h2 class="th-h3" id="th-recovery-users">' . esc_html__( 'Reset passwords', 'towerhound' ) . '</h2>';
		if ( $users ) {
			echo '<div class="th-actions" data-th-select hidden><button type="button" class="th-btn th-btn-small" data-th-pick="full">' . esc_html__( 'Select administrators', 'towerhound' ) . '</button><button type="button" class="th-btn th-btn-small" data-th-pick="all">' . esc_html__( 'Select all', 'towerhound' ) . '</button><button type="button" class="th-btn th-btn-small" data-th-pick="none">' . esc_html__( 'Select none', 'towerhound' ) . '</button></div>';
		}
		echo '</div><div class="th-stack th-list-text"><p>' . esc_html__( 'The old password stops working at once, and the user gets an email with a link to choose a new one. Everybody who can write or manage something is listed, except you.', 'towerhound' ) . '</p><p><b>' . esc_html__( 'Check the email addresses first.', 'towerhound' ) . '</b> ' . esc_html__( 'An attacker may have added an account or put their own address into one, and would get the link. Delete accounts that nobody knows.', 'towerhound' ) . '</p></div>';
		if ( $users ) {
			echo '<table class="th-table th-table-recovery"><thead><tr><th scope="col"><span class="screen-reader-text">' . esc_html__( 'Select', 'towerhound' ) . '</span></th><th scope="col">' . esc_html__( 'User', 'towerhound' ) . '</th><th scope="col">' . esc_html__( 'Email address', 'towerhound' ) . '</th><th scope="col">' . esc_html__( 'Role', 'towerhound' ) . '</th><th scope="col">' . esc_html__( 'Added', 'towerhound' ) . '</th></tr></thead><tbody>';
			foreach ( $users as $user ) {
				self::user( $user, isset( $wish['users'][ $user->ID ] ) );
			}
			echo '</tbody></table>';
		}
		if ( $found['is_cut'] ) {
			/* translators: %s: number of users. */
			echo '<div class="th-list-foot"><p>' . esc_html( sprintf( __( 'There are more. Only the %s with the most rights are listed. Enter the others below.', 'towerhound' ), Format::number( Recovery::MAX_USERS ) ) ) . '</p></div>';
		}
		echo '<div class="th-stack th-stack-16 th-list-text"><div class="th-field"><label for="th-names">' . esc_html__( 'Other users', 'towerhound' ) . '</label><textarea class="th-input th-textarea" id="th-names" name="names" rows="3" aria-describedby="th-names-help" spellcheck="false" autocapitalize="off">' . esc_textarea( $wish['names'] ) . '</textarea><p class="th-muted" id="th-names-help">' . esc_html__( 'User names or email addresses, one per line. For example customers whose accounts were misused.', 'towerhound' ) . '</p></div>';
		echo '<div><label class="th-check"><input type="checkbox" name="two_factor" value="1" aria-describedby="th-two-factor-help"' . checked( $wish['two_factor'], true, false ) . '><span>' . esc_html__( 'Also reset the two-factor login of these users', 'towerhound' ) . '</span></label><p class="th-muted" id="th-two-factor-help">' . esc_html__( 'Recommended if the attacker could read your database, which is usually the case when malicious PHP code ran on the site. They can then make the same codes as the phones of your users, and new security keys do not change that. Until a user has set it up again, the new password alone is enough.', 'towerhound' ) . '</p></div></div></section>';
	}

	/**
	 * Prints the row of a user.
	 *
	 * @param \WP_User $user       User.
	 * @param bool     $is_checked Whether they are selected.
	 */
	private static function user( $user, $is_checked ) {
		$is_top = Network::is_on() && is_super_admin( $user->ID );
		$role   = $is_top ? __( 'Network administrator', 'towerhound' ) : Events::roles( implode( ', ', $user->roles ) );
		$role   = Network::is_on() && ! $is_top && ! $user->roles ? __( 'On another site of the network', 'towerhound' ) : $role;
		echo '<tr><td><input type="checkbox" id="th-user-' . (int) $user->ID . '" name="users[]" value="' . (int) $user->ID . '"' . checked( $is_checked, true, false ) . ( $is_top || user_can( $user, 'manage_options' ) ? ' data-th-full' : '' ) . '></td><td><label for="th-user-' . (int) $user->ID . '"><b>' . esc_html( $user->user_login ) . '</b></label><br><a class="th-link" href="' . esc_url( get_edit_user_link( $user->ID ) ) . '">' . esc_html__( 'Open profile', 'towerhound' ) . '<span class="screen-reader-text"> ' . esc_html( $user->user_login ) . '</span></a></td><td>' . ( '' !== $user->user_email ? esc_html( $user->user_email ) : '<span class="th-muted">' . esc_html__( 'None, so no link can be sent', 'towerhound' ) . '</span>' ) . '</td><td>' . esc_html( $role );
		if ( ! $is_top && ! $user->roles && ! Network::is_on() ) {
			echo '<br><span class="th-muted">' . esc_html__( 'Has rights without a role', 'towerhound' ) . '</span>';
		}
		if ( TwoFactor::since( $user->ID ) > 0 ) {
			echo '<br><span class="th-muted">' . esc_html__( 'Two-factor login is on', 'towerhound' ) . '</span>';
		}
		echo '</td><td class="th-date">' . esc_html( Format::when( (int) strtotime( $user->user_registered . ' UTC' ) ) ) . '</td></tr>';
	}

	/**
	 * Prints how it went.
	 *
	 * @param array $result See Recovery::run().
	 */
	private static function result( array $result ) {
		echo '<section class="th-card th-stack th-stack-16 th-recovery" role="status" aria-labelledby="th-recovery-done"><h2 class="th-h2" id="th-recovery-done">' . esc_html__( 'What was done', 'towerhound' ) . '</h2><ul class="th-outcome">';
		if ( isset( $result['own'] ) ) {
			self::outcome( $result['own'], $result['own'] ? __( 'Your own password was changed.', 'towerhound' ) : __( 'Your own password could not be changed. Another plugin may manage it.', 'towerhound' ) );
		}
		if ( isset( $result['sessions'] ) ) {
			self::outcome( true, __( 'Everybody was logged out except you.', 'towerhound' ) );
		}
		if ( isset( $result['passwords'] ) ) {
			self::passwords( $result['passwords'] );
		}
		if ( isset( $result['apps'] ) ) {
			self::outcome( $result['apps'], $result['apps'] ? __( 'All application passwords were deleted.', 'towerhound' ) : __( 'Not all application passwords could be deleted. Another plugin may keep them. Look for them in the profiles of your users.', 'towerhound' ) );
		}
		if ( isset( $result['keys'] ) ) {
			self::outcome( '' === $result['keys'], '' === $result['keys'] ? __( 'The security keys were renewed, and your site works with them.', 'towerhound' ) : __( 'The security keys were not renewed.', 'towerhound' ) . ' ' . self::keys_text( $result['keys'] ) );
		}
		if ( 'stopped' === $result['others'] ) {
			self::outcome( false, __( 'While this ran, somebody set a password or made an application password. TowerHound undid that. The activity log may show who it was.', 'towerhound' ) );
		} elseif ( 'going_on' === $result['others'] ) {
			self::outcome( false, __( 'Somebody set passwords or made application passwords again and again while this ran. They may have got in again. Malicious code is probably still running on your site: remove it, and then do this once more.', 'towerhound' ) );
		}
		echo '</ul>';
		if ( ! empty( $result['keys'] ) && 'undo_failed' !== $result['keys'] && 'busy' !== $result['keys'] ) {
			self::by_hand();
		}
		echo '</section>';
	}

	/**
	 * Prints what happened to the passwords.
	 *
	 * @param array $passwords See Recovery::run().
	 */
	private static function passwords( array $passwords ) {
		$sent = array_values( array_diff( $passwords['done'], $passwords['without_mail'] ) );
		if ( $sent ) {
			/* translators: %s: user names. */
			self::outcome( true, sprintf( __( 'New password, and a link was sent by email: %s', 'towerhound' ), implode( ', ', $sent ) ) );
		}
		if ( $passwords['without_mail'] ) {
			/* translators: %s: user names. */
			self::outcome( false, sprintf( __( 'New password, but the email with the link could not be sent. They can use “Lost your password?” on the login page, or you set a password in their profile: %s', 'towerhound' ), implode( ', ', $passwords['without_mail'] ) ) );
		}
		if ( $passwords['failed'] ) {
			/* translators: %s: user names. */
			self::outcome( false, sprintf( __( 'The password could not be changed. Another plugin may manage it: %s', 'towerhound' ), implode( ', ', $passwords['failed'] ) ) );
		}
	}

	/**
	 * Prints one line of the result.
	 *
	 * @param bool   $is_good Whether it worked.
	 * @param string $text    Text.
	 */
	private static function outcome( $is_good, $text ) {
		echo '<li class="' . ( $is_good ? 'is-good' : 'is-bad' ) . '">';
		Ui::icon( $is_good ? 'ok' : 'medium', 20 );
		echo '<span>' . esc_html( $text ) . '</span></li>';
	}

	/**
	 * Prints what is left to do by hand.
	 */
	private static function rest() {
		$steps = array(
			array( __( 'Set up your own two-factor login again if you had it during the attack, or for the first time.', 'towerhound' ), TwoFactorScreen::own_url(), __( 'Open two-factor login', 'towerhound' ) ),
			array( __( 'Change the password of the database at your host and in wp-config.php, and the passwords of your hosting account, SFTP and email.', 'towerhound' ), '', '' ),
			array( __( 'Update WordPress, plugins and themes, and delete those you do not need. Otherwise the attacker can come back the same way.', 'towerhound' ), Network::admin_url( 'update-core.php' ), __( 'Open updates', 'towerhound' ) ),
			array( __( 'Run the scan again, and watch the activity log in the next days.', 'towerhound' ), AdminPage::url( 'activity' ), __( 'Open the activity log', 'towerhound' ) ),
		);
		echo '<section class="th-card th-stack th-stack-16" aria-labelledby="th-recovery-rest"><h2 class="th-h3" id="th-recovery-rest">' . esc_html__( 'What only you can do', 'towerhound' ) . '</h2><ol class="th-rest">';
		foreach ( $steps as $step ) {
			echo '<li>' . esc_html( $step[0] );
			if ( '' !== $step[1] ) {
				echo ' <a class="th-link" href="' . esc_url( $step[1] ) . '">' . esc_html( $step[2] ) . '</a>';
			}
			echo '</li>';
		}
		echo '</ol></section>';
	}
}
