<?php
/**
 * Card for the firewall that runs before WordPress.
 *
 * @package TowerHound
 */

namespace TowerHound\Admin\Screens;

use TowerHound\Admin\Actions;
use TowerHound\Admin\Confirm;
use TowerHound\Admin\Ui;
use TowerHound\Early\Server;
use TowerHound\Early\Setup;

defined( 'ABSPATH' ) || exit;

/**
 * Part of the firewall settings. It has a form of its own, because switching this on changes files, needs the password and can
 * take a minute.
 */
final class EarlyScreen {

	/**
	 * Prints the card.
	 */
	public static function render() {
		Setup::clean();
		$mode = Setup::state()['mode'];
		echo '<section class="th-card th-stack th-stack-16 th-early" id="th-early" tabindex="-1" aria-labelledby="th-early-title"><div class="th-early-head"><h2 class="th-h2" id="th-early-title">' . esc_html__( 'PHP files that do not load WordPress', 'towerhound' ) . '</h2>';
		if ( '' === $mode ) {
			Ui::pill( 'off', __( 'Off', 'towerhound' ) );
		} elseif ( Setup::is_running() ) {
			Ui::pill( 'ok', __( 'On', 'towerhound' ) );
		} else {
			Ui::pill( 'medium', __( 'Waiting for the server', 'towerhound' ) );
		}
		echo '</div><p>' . esc_html__( 'Attackers often send requests straight to a PHP file of a plugin or to a file they left behind. If that file does not load WordPress, the firewall above never sees the request. With this option the server runs TowerHound before every PHP file of the site, so these requests are checked as well.', 'towerhound' ) . '</p>';
		if ( '' === $mode ) {
			self::off();
		} else {
			self::on( $mode );
		}
		echo '</section>';
	}

	/**
	 * The mode is off: the way to switch it on, or why that is not possible here.
	 */
	private static function off() {
		if ( Setup::is_running() || Setup::is_called() ) {
			/* translators: %s: name of a file. */
			Ui::note( 'medium', sprintf( __( 'This is off, but the server still runs the file %s in the WordPress folder. It does nothing now. Do not delete it before the setting auto_prepend_file is gone from the configuration of the server and, if there is one, from .htaccess and .user.ini. Otherwise no PHP file of the site runs any more. A setting in .user.ini is forgotten after a few minutes, one from Nginx when PHP-FPM is reloaded.', 'towerhound' ), Server::LOADER ) );
		}
		if ( Setup::is_called() ) {
			Ui::form( 'early_off', 'towerhound_early' );
			echo '<button type="submit" class="th-btn">' . esc_html__( 'Remove the setting from .htaccess and .user.ini', 'towerhound' ) . '</button></form>';
		}
		$problem = Setup::problem();
		if ( '' !== $problem ) {
			Ui::note( 'info', Actions::messages()[ $problem ][1] );
			self::servers( Setup::kind() );
			return;
		}
		$is_manual = Server::MANUAL === Setup::kind();
		echo '<ul class="th-early-list">';
		foreach ( array(
			__( 'Blocked and always allowed addresses, exceptions, the request rules and log only apply here too. The request limit does not.', 'towerhound' ),
			__( 'Requests to WordPress itself, including the login and the admin pages, are not touched. You cannot lock yourself out of this page.', 'towerhound' ),
			__( 'Other PHP software in or below the WordPress folder is checked as well. If you have any, switch on “Log only” first and look at the activity for a few days.', 'towerhound' ),
			__( 'Before you move the site to another folder or server, switch this off. The setting holds the full path of a file, and without that file no PHP file of the site runs.', 'towerhound' ),
		) as $text ) {
			echo '<li>' . esc_html( $text ) . '</li>';
		}
		echo '</ul>';
		self::servers( Setup::kind() );
		if ( $is_manual ) {
			echo '<p>' . esc_html__( 'On your server, Nginx, TowerHound prepares the file and shows you the line for the configuration of Nginx. You or your host have to add it.', 'towerhound' ) . '</p>';
		} else {
			echo '<p class="th-muted">' . esc_html__( 'TowerHound tries the setting in a new folder first, then makes it for the site and opens your pages. If one of them does not work as before, the setting is removed at once. This can take a minute.', 'towerhound' ) . '</p>';
		}
		Ui::form( 'early_on', 'towerhound_early', array(), 'th-connect-form' );
		Confirm::field( 'th-early-password' );
		echo '<div class="th-actions"><button type="submit" class="th-btn">' . esc_html( $is_manual ? __( 'Prepare', 'towerhound' ) : __( 'Switch on', 'towerhound' ) ) . '</button></div></form>';
	}

	/**
	 * The mode is on: whether it works, and the way to switch it off.
	 *
	 * @param string $mode See Setup::state().
	 */
	private static function on( $mode ) {
		if ( defined( 'TOWERHOUND_DISABLE_FIREWALL' ) && TOWERHOUND_DISABLE_FIREWALL ) {
			Ui::note( 'medium', __( 'The firewall is disabled by the TOWERHOUND_DISABLE_FIREWALL constant in wp-config.php, and so is this.', 'towerhound' ) );
		}
		if ( Server::MANUAL === $mode ) {
			self::manual();
		} elseif ( ! Setup::is_running() ) {
			Ui::note(
				'info',
				Setup::is_called()
					? __( 'The setting is made. PHP reads it again every few minutes, so it can take up to five minutes until it applies in all folders. Reload this page to see it.', 'towerhound' )
					: __( 'The setting is gone from the files in the WordPress folder, so these requests are not checked. Switch this off and on again.', 'towerhound' )
			);
		}
		if ( Setup::is_running() ) {
			echo '<p>' . esc_html__( 'Requests to these PHP files are checked. What the firewall stops is listed under Activity.', 'towerhound' ) . '</p>';
		}
		echo '<p class="th-muted">' . esc_html__( 'Switch this off before you move the site to another folder or server.', 'towerhound' ) . '</p>';
		Ui::form( 'early_off', 'towerhound_early' );
		echo '<button type="submit" class="th-btn">' . esc_html__( 'Switch off', 'towerhound' ) . '</button></form>';
	}

	/**
	 * The line for Nginx.
	 */
	private static function manual() {
		$line = Server::lines( Server::MANUAL, Setup::loader() );
		if ( ! Setup::is_running() ) {
			echo '<p>' . esc_html__( 'Add this line to the configuration of Nginx, in the location block that hands PHP files of this site to PHP-FPM, after the other fastcgi_param lines. Then reload Nginx.', 'towerhound' ) . '</p>';
			echo '<div class="th-early-code"><pre class="th-code" tabindex="0" aria-label="' . esc_attr__( 'Line for the configuration of Nginx', 'towerhound' ) . '"><span>' . esc_html( $line ) . '</span></pre><div><button type="button" class="th-btn th-btn-small" data-th-copy="' . esc_attr( $line ) . '" hidden>';
			Ui::icon( 'copy', 16 );
			echo '<span>' . esc_html__( 'Copy', 'towerhound' ) . '</span><span class="screen-reader-text"> ' . esc_html__( 'the line', 'towerhound' ) . '</span></button></div></div>';
			echo '<p class="th-muted">' . esc_html__( 'Nginx sends only one PHP_VALUE. If there is a line with it already, add the setting to that one, separated by a line break.', 'towerhound' ) . '</p>';
			return;
		}
		/* translators: %s: name of a file. */
		Ui::note( 'info', sprintf( __( 'Before you switch this off or delete the plugin, remove the line with auto_prepend_file from the configuration of Nginx. Reload Nginx and then PHP-FPM, which remembers the setting. Only after that you can delete the file %s in the WordPress folder. Without it no PHP file of the site runs while the setting is in force.', 'towerhound' ), Server::LOADER ) );
	}

	/**
	 * Lists the servers on which this works.
	 *
	 * @param string $kind Kind of this server, see Server::kind().
	 */
	private static function servers( $kind ) {
		$list = array(
			Server::HTACCESS => __( 'Apache with PHP as a module (setting in .htaccess)', 'towerhound' ),
			Server::INI      => __( 'Apache with PHP-FPM or FastCGI (setting in .user.ini)', 'towerhound' ),
			Server::MANUAL   => __( 'Nginx with PHP-FPM (you add one line to the configuration)', 'towerhound' ),
		);
		echo '<div class="th-stack th-early-servers"><h3 class="th-h3">' . esc_html__( 'Supported servers', 'towerhound' ) . '</h3><ul class="th-early-list">';
		foreach ( $list as $key => $text ) {
			echo '<li>' . esc_html( $text ) . ( $key === $kind ? ' <strong>– ' . esc_html__( 'your server', 'towerhound' ) . '</strong>' : '' ) . '</li>';
		}
		echo '</ul></div>';
	}
}
