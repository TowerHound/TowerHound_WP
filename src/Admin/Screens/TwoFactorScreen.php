<?php
/**
 * Two-factor login in the firewall tab and in the profiles.
 *
 * @package TowerHound
 */

namespace TowerHound\Admin\Screens;

use TowerHound\Admin\AdminPage;
use TowerHound\Admin\Confirm;
use TowerHound\Admin\Format;
use TowerHound\Admin\Ui;
use TowerHound\Login\TwoFactor;
use TowerHound\Login\TwoFactorAccount;
use TowerHound\Login\TwoFactorPages;
use TowerHound\Login\TwoFactorView;
use TowerHound\Support\Network;
use TowerHound\Support\Settings;

defined( 'ABSPATH' ) || exit;

/**
 * The roles that need it, who has it and who does not, and the reset for somebody who cannot log in any more. Who can open this page
 * also sets up and changes their own second factor here. Everybody else does that on the login page, see TwoFactorPages.
 */
final class TwoFactorScreen {

	const VIEW = 'two-factor';
	const ROWS = 25;

	/** Backup codes at which a user is told to make new ones. */
	const FEW_CODES = 2;

	/**
	 * What to show about the own account, if that was asked for. See TwoFactorAccount::handle().
	 *
	 * @var array|null
	 */
	private static $own = null;

	/**
	 * Registers the section in the profiles. They are on every site of a network.
	 */
	public static function register() {
		add_action( 'show_user_profile', array( __CLASS__, 'profile' ) );
		add_action( 'edit_user_profile', array( __CLASS__, 'profile' ) );
		add_action( 'admin_notices', array( __CLASS__, 'few_codes_notice' ) );
	}

	/**
	 * Address where the current user sets up or changes their own second factor.
	 *
	 * @return string
	 */
	public static function own_url() {
		return self::view_url( array( 'own' => '1' ) );
	}

	/**
	 * Address of the view.
	 *
	 * @param array $args More query arguments.
	 * @return string
	 */
	private static function view_url( array $args = array() ) {
		return AdminPage::url( 'firewall', array( 'view' => self::VIEW ) + $args );
	}

	/**
	 * Handles the forms for the own account, before WordPress prints anything: a new second factor replaces the cookies. They are
	 * not among the Actions, because backup codes are shown in the answer and stored nowhere.
	 */
	public static function handle() {
		if ( 'firewall' !== AdminPage::arg( 'tab' ) || self::VIEW !== AdminPage::arg( 'view' ) || '' === AdminPage::arg( 'own' ) || ! TwoFactor::is_active() || ! current_user_can( Network::capability() ) ) {
			return;
		}
		$own = TwoFactorAccount::handle( wp_get_current_user(), false );
		if ( in_array( $own['page'], array( 'moving', 'kept', 'off' ), true ) ) {
			wp_safe_redirect( 'off' === $own['page'] ? self::view_url( array( 'th_notice' => 'two_factor_off' ) ) : self::own_url() );
			exit;
		}
		self::$own = $own;
	}

	/**
	 * Prints the view.
	 */
	public static function render() {
		if ( self::$own ) {
			TwoFactorView::own(
				wp_get_current_user(),
				self::$own,
				array(
					'url'    => self::own_url(),
					'fields' => array(),
					'level'  => 2,
					'next'   => self::view_url(),
					'back'   => self::view_url(),
				)
			);
			return;
		}
		if ( ! TwoFactor::is_active() ) {
			Ui::note( 'medium', __( 'Two-factor login is suspended for everybody by the TOWERHOUND_DISABLE_TWO_FACTOR constant in wp-config.php. Passwords alone are enough right now. Remove the line as soon as everybody can log in again.', 'towerhound' ) );
		}
		self::own();
		self::roles();
		self::users();
	}

	/**
	 * Prints the state of the account of the current user.
	 */
	private static function own() {
		$user  = wp_get_current_user();
		$since = TwoFactor::since( $user->ID );
		echo '<section class="th-card th-stack th-stack-16 th-early" aria-labelledby="th-own-title"><div class="th-early-head"><h2 class="th-h2" id="th-own-title">' . esc_html__( 'Your account', 'towerhound' ) . '</h2>';
		Ui::pill( $since > 0 ? 'ok' : 'off', $since > 0 ? __( 'On', 'towerhound' ) : __( 'Off', 'towerhound' ) );
		echo '</div><p>' . esc_html__( 'After the password, WordPress asks for a code from an app on your phone. Somebody who steals your password does not get in with it alone.', 'towerhound' ) . '</p>';
		if ( $since > 0 ) {
			echo '<p class="th-muted">' . esc_html( self::codes_left( $user->ID ) ) . '</p>';
		}
		if ( TwoFactor::is_active() ) {
			echo '<div class="th-actions"><a class="th-btn' . ( $since > 0 ? '' : ' th-btn-primary' ) . '" href="' . esc_url( self::own_url() ) . '">' . esc_html( $since > 0 ? __( 'Change', 'towerhound' ) : __( 'Set up for my account', 'towerhound' ) ) . '</a></div>';
		}
		echo '</section>';
	}

	/**
	 * Roles that can be required to have it.
	 *
	 * @return string[] Role => name.
	 */
	public static function choices() {
		$roles = array_map( 'translate_user_role', wp_roles()->get_names() );
		return ( Network::is_on() ? array( TwoFactor::NETWORK_ADMIN => __( 'Network administrator', 'towerhound' ) ) : array() ) + $roles;
	}

	/**
	 * Prints the roles that need it.
	 */
	private static function roles() {
		$required = (array) Settings::get( 'two_factor_roles' );
		Ui::form( 'two_factor_roles', 'towerhound_two_factor', array(), 'th-form' );
		echo '<section class="th-card th-stack th-stack-16" id="th-two_factor_roles"><h2 class="th-h2" id="th-roles-title">' . esc_html__( 'Required for', 'towerhound' ) . '</h2><p class="th-muted">' . esc_html__( 'Everybody can set it up in their profile. People with a role you select here have to: who has not done so is logged out and sets it up after the next login.', 'towerhound' ) . '</p>';
		if ( Network::is_on() ) {
			echo '<p class="th-muted">' . esc_html__( 'A role counts on every site of the network on which somebody has it. Roles that exist only on another site than the main site are not listed.', 'towerhound' ) . '</p>';
		}
		echo '<div class="th-roles" role="group" aria-labelledby="th-roles-title">';
		foreach ( self::choices() as $role => $name ) {
			echo '<label><input type="checkbox" name="roles[]" value="' . esc_attr( $role ) . '"' . checked( in_array( (string) $role, $required, true ), true, false ) . '> ' . esc_html( $name ) . '</label>';
		}
		echo '</div>';
		Ui::risk( __( 'programs that log in with the normal password, for example over XML-RPC. Give them an application password. These work without a code; the security tweak “Block application passwords” turns them off.', 'towerhound' ) );
		echo '<div class="th-actions"><button type="submit" class="th-btn">' . esc_html__( 'Save', 'towerhound' ) . '</button></div></section></form>';
	}

	/**
	 * Prints who has it, and who needs it but does not have it yet.
	 */
	private static function users() {
		$show  = AdminPage::int_arg( 'show', self::ROWS );
		$found = self::query(
			$show,
			array(
				'meta_key'     => TwoFactor::META, // phpcs:ignore WordPress.DB.SlowDBQuery.slow_db_query_meta_key -- only when an administrator opens this view.
				'meta_compare' => 'EXISTS',
			)
		);
		self::missing();
		echo '<section class="th-card th-card-list" id="th-two-factor-users"><div class="th-list-head"><h2 class="th-h3">' . esc_html__( 'Accounts with two-factor login', 'towerhound' ) . '</h2></div>';
		if ( ! $found['users'] ) {
			Ui::nothing( __( 'Nobody has set it up yet', 'towerhound' ), __( 'Begin with your own account. Before others have it, a stolen password still opens theirs.', 'towerhound' ) );
			echo '</section>';
			return;
		}
		echo '<div class="th-stack th-two-factor-confirm">';
		echo '<p class="th-muted">' . esc_html__( 'If somebody lost their phone and their backup codes, reset their account. Then the password alone is enough until they set it up again. Make sure that it is really them who asks you.', 'towerhound' ) . '</p></div>';
		echo '<table class="th-table th-table-two-factor"><thead><tr><th scope="col">' . esc_html__( 'User', 'towerhound' ) . '</th><th scope="col">' . esc_html__( 'Since', 'towerhound' ) . '</th><th scope="col">' . esc_html__( 'Backup codes', 'towerhound' ) . '</th><th scope="col"><span class="screen-reader-text">' . esc_html__( 'Action', 'towerhound' ) . '</span></th></tr></thead><tbody>';
		foreach ( $found['users'] as $user ) {
			echo '<tr><td><b>' . esc_html( $user->user_login ) . '</b><br><span class="th-muted">' . esc_html( $user->user_email ) . '</span></td><td class="th-date">' . esc_html( Format::when( TwoFactor::since( $user->ID ) ) ) . '</td><td>' . esc_html( self::codes_left( $user->ID ) ) . '</td><td class="th-end">';
			if ( get_current_user_id() === $user->ID ) {
				echo '<span class="th-muted">' . esc_html__( 'Your account', 'towerhound' ) . '</span>';
			}
			if ( get_current_user_id() !== $user->ID || ! TwoFactor::is_active() ) {
				/* translators: %s: user name. */
				echo '<details class="th-reset" id="th-reset-' . (int) $user->ID . '"><summary class="th-btn th-btn-small">' . esc_html__( 'Reset', 'towerhound' ) . '<span class="screen-reader-text"> ' . esc_html( $user->user_login ) . '</span></summary>';
				Ui::form( 'two_factor_reset', 'towerhound_two_factor_reset_' . $user->ID, array( 'id' => $user->ID ), 'th-stack' );
				Confirm::field( 'th-password-' . $user->ID );
				/* translators: %s: user name. */
				echo '<button type="submit" class="th-btn th-btn-small">' . esc_html( sprintf( __( 'Reset two-factor login of %s', 'towerhound' ), $user->user_login ) ) . '</button></form></details>';
			}
			echo '</td></tr>';
		}
		echo '</tbody></table>';
		/* translators: 1: number of rows shown, 2: number of all rows. */
		echo '<div class="th-list-foot"><p>' . esc_html( sprintf( __( 'Showing %1$s of %2$s.', 'towerhound' ), Format::number( count( $found['users'] ) ), Format::number( $found['total'] ) ) ) . '</p>';
		if ( $found['total'] > $show ) {
			$args = array(
				'view' => self::VIEW,
				'show' => $show + self::ROWS,
			);
			echo '<div class="th-actions"><a class="th-btn th-btn-small" data-th-nav href="' . esc_url( AdminPage::url( 'firewall', $args ) ) . '">' . esc_html__( 'Show more', 'towerhound' ) . '</a></div>';
		}
		echo '</div></section>';
	}

	/**
	 * Names the accounts that need it and do not have it. On a network, people who have the role only on another site are not found.
	 */
	private static function missing() {
		$required = (array) Settings::get( 'two_factor_roles' );
		$without  = array(
			'meta_key'     => TwoFactor::META, // phpcs:ignore WordPress.DB.SlowDBQuery.slow_db_query_meta_key -- only when an administrator opens this view.
			'meta_compare' => 'NOT EXISTS',
		);
		$names    = array();
		$total    = 0;
		$roles    = array_values( array_diff( $required, array( TwoFactor::NETWORK_ADMIN ) ) );
		if ( $roles ) {
			$found = self::query( self::ROWS, $without + array( 'role__in' => $roles ), false );
			$names = wp_list_pluck( $found['users'], 'user_login' );
			$total = $found['total'];
		}
		if ( Network::is_on() && in_array( TwoFactor::NETWORK_ADMIN, $required, true ) ) {
			$found  = self::query( self::ROWS, $without + array( 'login__in' => get_super_admins() ) );
			$admins = array_diff( wp_list_pluck( $found['users'], 'user_login' ), $names );
			$names  = array_merge( $names, $admins );
			$total += count( $admins );
		}
		if ( 0 === $total ) {
			return;
		}
		/* translators: %s: number of accounts. */
		$text  = sprintf( _n( '%s account needs two-factor login, but has not set it up yet. Until then, whoever has its password can log in and set it up:', '%s accounts need two-factor login, but have not set it up yet. Until then, whoever has their password can log in and set it up:', $total, 'towerhound' ), Format::number( $total ) );
		$text .= ' ' . implode( ', ', array_slice( $names, 0, self::ROWS ) ) . ( $total > count( $names ) ? ' …' : '' );
		Ui::note( 'medium', $text );
	}

	/**
	 * Finds users.
	 *
	 * @param int   $count   How many at most.
	 * @param array $args    See WP_User_Query.
	 * @param bool  $network Whether those of all sites of a network count.
	 * @return array {users, total}
	 */
	private static function query( $count, array $args, $network = true ) {
		$query = new \WP_User_Query(
			$args + array(
				'blog_id' => $network && Network::is_on() ? 0 : get_current_blog_id(),
				'number'  => $count,
				'orderby' => 'login',
			)
		);
		return array(
			'users' => $query->get_results(),
			'total' => (int) $query->get_total(),
		);
	}

	/**
	 * Says how many backup codes a user has.
	 *
	 * @param int $id User.
	 * @return string
	 */
	private static function codes_left( $id ) {
		$left = TwoFactor::backup_codes_left( $id );
		/* translators: %s: number of backup codes. */
		return sprintf( _n( '%s backup code left', '%s backup codes left', $left, 'towerhound' ), Format::number( $left ) );
	}

	/**
	 * Address where the current user sets up or changes their own second factor, for pages that everybody sees.
	 *
	 * @param string $back Where to go afterwards if that is not the TowerHound page.
	 * @return string
	 */
	private static function way_to_own( $back ) {
		return current_user_can( Network::capability() ) ? self::own_url() : TwoFactorPages::url( array( 'redirect_to' => $back ) );
	}

	/**
	 * Prints the section in a profile. It has only links, because it is inside the form of WordPress.
	 *
	 * @param \WP_User $user User whose profile it is.
	 */
	public static function profile( $user ) {
		$is_own = get_current_user_id() === $user->ID;
		if ( ! $is_own && ! current_user_can( Network::capability() ) ) {
			return;
		}
		$is_on = TwoFactor::since( $user->ID ) > 0;
		echo '<h2 id="towerhound-two-factor">' . esc_html__( 'Two-factor login', 'towerhound' ) . '</h2><table class="form-table" role="presentation"><tr><th scope="row">' . esc_html__( 'Code after the password', 'towerhound' ) . '</th><td><p>';
		if ( $is_on ) {
			echo '<b>' . esc_html__( 'On', 'towerhound' ) . '</b>, ' . esc_html( self::codes_left( $user->ID ) );
		} elseif ( TwoFactor::is_required( $user ) ) {
			echo '<b>' . esc_html__( 'Off', 'towerhound' ) . '</b>, ' . esc_html__( 'but required for this role', 'towerhound' );
		} else {
			echo '<b>' . esc_html__( 'Off', 'towerhound' ) . '</b>';
		}
		echo '</p>';
		if ( ! TwoFactor::is_active() ) {
			echo '<p class="description">' . esc_html__( 'Two-factor login is suspended on this site at the moment.', 'towerhound' ) . '</p>';
		} elseif ( $is_own ) {
			echo '<p><a class="button" href="' . esc_url( self::way_to_own( self_admin_url( 'profile.php' ) ) ) . '">' . esc_html( $is_on ? __( 'Change two-factor login', 'towerhound' ) : __( 'Set up two-factor login', 'towerhound' ) ) . '</a></p><p class="description">' . esc_html__( 'With it, your password alone is not enough to log in. You also need a code from an app on your phone.', 'towerhound' ) . '</p>';
		} elseif ( $is_on ) {
			echo '<p><a href="' . esc_url( self::view_url() . '#th-two-factor-users' ) . '">' . esc_html__( 'Reset it in TowerHound', 'towerhound' ) . '</a></p>';
		}
		echo '</td></tr></table>';
	}

	/**
	 * Tells a user on the dashboard of WordPress that the backup codes run out.
	 */
	public static function few_codes_notice() {
		$screen = get_current_screen();
		$id     = get_current_user_id();
		if ( ! $screen || 'dashboard' !== $screen->id || ! TwoFactor::is_active() || 0 === TwoFactor::since( $id ) || TwoFactor::backup_codes_left( $id ) > self::FEW_CODES ) {
			return;
		}
		echo '<div class="notice notice-warning"><p>' . esc_html( __( 'Two-factor login:', 'towerhound' ) . ' ' . self::codes_left( $id ) . '. ' . __( 'Without one you are locked out if you lose your phone.', 'towerhound' ) ) . ' <a href="' . esc_url( self::way_to_own( admin_url() ) ) . '">' . esc_html__( 'Make new backup codes', 'towerhound' ) . '</a></p></div>';
	}
}
