<?php
/**
 * Security tweaks tab.
 *
 * @package TowerHound
 */

namespace TowerHound\Admin\Screens;

use TowerHound\Admin\Actions;
use TowerHound\Admin\AdminPage;
use TowerHound\Admin\Confirm;
use TowerHound\Admin\Format;
use TowerHound\Admin\Ui;
use TowerHound\Support\Settings;
use TowerHound\Tweaks\Tweaks;
use TowerHound\Tweaks\Uploads;

defined( 'ABSPATH' ) || exit;

/**
 * Every tweak with its state and what it may break. The one for the uploads folder has a form of its own, because it needs the
 * web server and is tested.
 */
final class TweaksScreen {

	/**
	 * Prints the tab.
	 */
	public static function render() {
		$total = count( Settings::TWEAKS ) + 1;
		$on    = count( array_filter( Settings::TWEAKS, array( Tweaks::class, 'is_on' ) ) ) + ( Uploads::is_on() ? 1 : 0 );

		echo '<div class="th-page-head"><div><h1 class="th-h1-page">' . esc_html__( 'Security tweaks', 'towerhound' ) . '</h1><p class="th-muted">' . esc_html__( 'Close parts of WordPress that attackers like and many sites do not need. TowerHound switches nothing on by itself, and you can switch everything off again.', 'towerhound' ) . '</p></div>';
		/* translators: 1: number of tweaks that are on, 2: number of all tweaks. */
		Ui::pill( $on > 0 ? 'ok' : 'off', sprintf( __( '%1$s of %2$s on', 'towerhound' ), Format::number( $on ), Format::number( $total ) ) );
		echo '</div>';
		self::subnav( '' );

		Ui::form( 'save_settings', 'towerhound_settings', array( 'section' => 'tweaks' ), 'th-form' );
		echo '<section class="th-card th-settings"><h2 class="th-h2">' . esc_html__( 'Ways into WordPress', 'towerhound' ) . '</h2>';
		self::row(
			'xmlrpc',
			__( 'Block XML-RPC', 'towerhound' ),
			__( 'Refuses every request to xmlrpc.php, an old interface for other programs. Attackers use it to try many passwords in one request and to send requests from your site to others (pingbacks).', 'towerhound' ),
			__( 'the Jetpack plugin, the WordPress mobile app, other programs that publish over XML-RPC, and pingbacks and trackbacks from other sites.', 'towerhound' ),
			defined( 'JETPACK__VERSION' ) ? __( 'Jetpack is active on this site and needs XML-RPC.', 'towerhound' ) : ''
		);
		self::row(
			'file_editor',
			__( 'Lock the file editor', 'towerhound' ),
			__( 'Removes the plugin and theme file editor from WordPress. With a stolen administrator login it is the easiest way to put code into your site. Updates and installations go on working.', 'towerhound' ),
			__( 'nothing on your site. To change code you need SFTP or the file manager of your host.', 'towerhound' ),
			'' === Tweaks::fixed( 'file_editor' ) ? '' : __( 'A line in wp-config.php does this already (DISALLOW_FILE_EDIT or DISALLOW_FILE_MODS). It can only be changed there.', 'towerhound' )
		);
		self::row(
			'app_passwords',
			__( 'Block application passwords', 'towerhound' ),
			__( 'WordPress lets users make extra passwords for other programs. They usually work without the second step of a two-factor login, and they stay valid when the normal password changes. This refuses them all and hides them in the profiles. They are not deleted and work again when you switch this off.', 'towerhound' ),
			__( 'programs and services that log in with such a password, for example the WordPress mobile app, automation services and tools that manage several sites.', 'towerhound' ),
			self::app_passwords_note()
		);
		echo '</section>';

		echo '<section class="th-card th-settings"><h2 class="th-h2">' . esc_html__( 'User names', 'towerhound' ) . '</h2>';
		self::row(
			'user_names',
			__( 'Hide user names', 'towerhound' ),
			__( 'WordPress tells every visitor the user names of authors: in the REST API, in its sitemap, in embedded posts, in the code of comments and at addresses such as /?author=1. This stops it for visitors who are not logged in. Names that your theme or another plugin shows stay visible, for example in links to author pages.', 'towerhound' ),
			__( 'apps and separate front ends that read authors from the REST API without a login, author pages on sites with plain permalinks, and the listing of author pages in search engines.', 'towerhound' )
		);
		self::row(
			'login_errors',
			__( 'Same message for every failed login', 'towerhound' ),
			__( 'Normally the login form says whether the user name does not exist or only the password is wrong. With this it always says the same. The forms for a lost password and for registration still tell whether an account exists.', 'towerhound' ),
			__( 'nothing, but somebody who mistypes the user name is not told so.', 'towerhound' )
		);
		echo '</section>';
		Ui::save_bar();
		echo '</form>';
		self::uploads();
	}

	/**
	 * Prints the links between the views of the tab.
	 *
	 * @param string $current Current view.
	 */
	public static function subnav( $current ) {
		$views = array(
			''                          => __( 'Tweaks', 'towerhound' ),
			RecommendationsScreen::VIEW => __( 'Recommendations', 'towerhound' ),
		);
		echo '<nav class="th-subnav" aria-label="' . esc_attr__( 'Security tweaks', 'towerhound' ) . '">';
		foreach ( $views as $view => $label ) {
			echo '<a href="' . esc_url( AdminPage::url( 'tweaks', array( 'view' => $view ) ) ) . '"' . ( $view === $current ? ' aria-current="page"' : '' ) . '>' . esc_html( $label ) . '</a>';
		}
		echo '</nav>';
	}

	/**
	 * Prints a tweak with its switch, or its state when there is nothing to switch.
	 *
	 * @param string $name  Name, see Settings::TWEAKS.
	 * @param string $title Title.
	 * @param string $help  What it does and why.
	 * @param string $risk  What may stop working.
	 * @param string $note  What to know about this site, may be empty.
	 */
	private static function row( $name, $title, $help, $risk, $note = '' ) {
		$fixed = Tweaks::fixed( $name );
		Ui::row( 'tweak_' . $name, $title, $help, false, $risk );
		if ( '' === $fixed ) {
			Ui::toggle( 'tweak_' . $name, Tweaks::is_on( $name ) );
		} else {
			echo '<div>';
			Ui::pill( 'on' === $fixed ? 'ok' : 'off', 'on' === $fixed ? __( 'On', 'towerhound' ) : __( 'Not available', 'towerhound' ) );
			echo '</div>';
		}
		if ( '' !== $note ) {
			echo '<p class="th-muted">' . esc_html( $note ) . '</p>';
		}
		Ui::row_end();
	}

	/**
	 * What to know about application passwords on this site.
	 *
	 * @return string
	 */
	private static function app_passwords_note() {
		if ( '' !== Tweaks::fixed( 'app_passwords' ) ) {
			return __( 'Application passwords came with WordPress 5.6. This site has an older version.', 'towerhound' );
		}
		return \WP_Application_Passwords::is_in_use() ? __( 'Users of this site have made application passwords. Find out what uses them before you switch this on.', 'towerhound' ) : '';
	}

	/**
	 * Prints the card for the uploads folder.
	 */
	private static function uploads() {
		$state = Uploads::state();
		$is_on = Uploads::BLOCKED === $state['result'];
		echo '<section class="th-card th-stack th-stack-16 th-early" id="th-uploads" tabindex="-1" aria-labelledby="th-uploads-title"><div class="th-early-head"><h2 class="th-h2" id="th-uploads-title">' . esc_html__( 'PHP files in the uploads folder', 'towerhound' ) . '</h2>';
		if ( $is_on ) {
			Ui::pill( 'ok', __( 'Blocked', 'towerhound' ) );
		} elseif ( Uploads::RUNS === $state['result'] ) {
			Ui::pill( $state['ours'] ? 'medium' : 'off', $state['ours'] ? __( 'Not working', 'towerhound' ) : __( 'Not blocked', 'towerhound' ) );
		} else {
			Ui::pill( 'off', __( 'Not tested', 'towerhound' ) );
		}
		echo '</div><p>' . esc_html__( 'The uploads folder is for images and documents. When a plugin has a gap that lets an attacker upload a PHP file, the attacker runs it by opening its address. This makes the web server refuse such files.', 'towerhound' ) . '</p>';
		Ui::risk( __( 'the few plugins that put PHP files into the uploads folder and have visitors open them directly. Files that WordPress loads by itself are not affected.', 'towerhound' ) );
		echo '<p>' . esc_html( self::result( $state ) ) . '</p>';
		if ( Uploads::misses_sites() ) {
			Ui::note( 'medium', __( 'This covers only the uploads folder of the main site. Your network began before WordPress 3.5 and has the uploads of its other sites in wp-content/blogs.dir. TowerHound neither blocks nor tests PHP files there. Add the same rules for that folder yourself, or ask your host to do so.', 'towerhound' ) );
		}

		if ( $is_on || $state['ours'] ) {
			echo '<div class="th-actions">';
			self::check_button( __( 'Test again', 'towerhound' ) );
			if ( $state['ours'] ) {
				Ui::form( 'uploads_off', 'towerhound_uploads' );
				echo '<button type="submit" class="th-btn">' . esc_html__( 'Switch off', 'towerhound' ) . '</button></form>';
			}
			echo '</div></section>';
			return;
		}

		$problem = Uploads::problem();
		if ( '' === $problem ) {
			echo '<p class="th-muted">' . esc_html__( 'TowerHound writes the rules into the .htaccess file of the uploads folder and tests them. If they do not work or other files no longer open, it takes them back at once.', 'towerhound' ) . '</p>';
			Ui::form( 'uploads_on', 'towerhound_uploads', array(), 'th-connect-form' );
			Confirm::field( 'th-uploads-password' );
			echo '<div class="th-actions"><button type="submit" class="th-btn">' . esc_html__( 'Switch on', 'towerhound' ) . '</button></div></form></section>';
			return;
		}
		self::by_hand( $state['kind'], $problem );
		echo '<div class="th-actions">';
		self::check_button( __( 'Test the server', 'towerhound' ) );
		echo '</div></section>';
	}

	/**
	 * What the last test found out.
	 *
	 * @param array $state See Uploads::state().
	 * @return string
	 */
	private static function result( array $state ) {
		if ( Uploads::UNKNOWN === $state['result'] ) {
			return $state['ours']
				? __( 'The rules of TowerHound are in the .htaccess file of the folder. It is not known whether they work, because the last test failed or something changed since then. Test it again.', 'towerhound' )
				: __( 'It is not known yet whether your server runs PHP files in this folder.', 'towerhound' );
		}
		if ( Uploads::RUNS === $state['result'] ) {
			$text = $state['ours']
				/* translators: %s: date and time. */
				? __( 'The rules of TowerHound are in the .htaccess file of the folder, but the server ignores them. Tested: %s.', 'towerhound' )
				/* translators: %s: date and time. */
				: __( 'Your server runs PHP files in this folder. Tested: %s.', 'towerhound' );
		} else {
			$text = $state['ours']
				/* translators: %s: date and time. */
				? __( 'The rules of TowerHound are in the .htaccess file of the folder, and the server follows them. Tested: %s. TowerHound tests this once a day.', 'towerhound' )
				/* translators: %s: date and time. */
				: __( 'Your server does not run PHP files in this folder. This comes from its own configuration and can only be changed there. Tested: %s. TowerHound tests this once a day.', 'towerhound' );
		}
		return sprintf( $text, Format::when( $state['time'] ) );
	}

	/**
	 * What to do where TowerHound cannot write the rules.
	 *
	 * @param string $kind    See Uploads::kind().
	 * @param string $problem Notice code, see Uploads::problem().
	 */
	private static function by_hand( $kind, $problem ) {
		$is_nginx = Uploads::NGINX === $kind;
		$code     = $is_nginx ? Uploads::nginx_line() : ( in_array( $problem, array( 'file_mods', 'uploads_files' ), true ) ? Uploads::rules() : '' );
		if ( ! $is_nginx && 'uploads_manual' !== $problem ) {
			Ui::note( 'info', Actions::messages()[ $problem ][1] );
		}
		if ( '' === $code ) {
			if ( 'uploads_place' !== $problem ) {
				echo '<p>' . esc_html__( 'TowerHound cannot switch this on, because it has no rules for the software of your server. Ask your host to refuse PHP files in the uploads folder. Then test it here.', 'towerhound' ) . '</p>';
			}
			return;
		}
		echo '<p>' . esc_html(
			$is_nginx
				? __( 'Your server is Nginx, which TowerHound cannot change. Add this line to the configuration of your site, or ask your host to do so. It has to be above the location block that hands PHP files to PHP-FPM, because Nginx uses the first one that matches. Then reload Nginx and test it here.', 'towerhound' )
				: __( 'You can add these lines to the .htaccess file of the uploads folder yourself, or ask your host to do so. Then test it here.', 'towerhound' )
		) . '</p>';
		echo '<div class="th-early-code"><pre class="th-code" tabindex="0" aria-label="' . esc_attr__( 'Rules for the server', 'towerhound' ) . '"><span>' . esc_html( rtrim( $code ) ) . '</span></pre><div><button type="button" class="th-btn th-btn-small" data-th-copy="' . esc_attr( $code ) . '" hidden>';
		Ui::icon( 'copy', 16 );
		echo '<span>' . esc_html__( 'Copy', 'towerhound' ) . '</span><span class="screen-reader-text"> ' . esc_html__( 'the rules', 'towerhound' ) . '</span></button></div></div>';
	}

	/**
	 * Prints the button that tests the server.
	 *
	 * @param string $text Text.
	 */
	private static function check_button( $text ) {
		Ui::form( 'uploads_check', 'towerhound_uploads' );
		echo '<button type="submit" class="th-btn">' . esc_html( $text ) . '</button></form>';
	}
}
