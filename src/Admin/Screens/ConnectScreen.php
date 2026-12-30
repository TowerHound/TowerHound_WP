<?php
/**
 * Connection to TowerHound.
 *
 * @package TowerHound
 */

namespace TowerHound\Admin\Screens;

use TowerHound\Admin\Actions;
use TowerHound\Admin\AdminPage;
use TowerHound\Admin\Confirm;
use TowerHound\Admin\Format;
use TowerHound\Admin\Ui;
use TowerHound\Connect\Address;
use TowerHound\Connect\AttackReports;
use TowerHound\Connect\Commands;
use TowerHound\Connect\Connection;
use TowerHound\Connect\KeyPair;
use TowerHound\Connect\Registration;
use TowerHound\Connect\Trust;
use TowerHound\Support\Network;

defined( 'ABSPATH' ) || exit;

/**
 * The parts of the dashboard and the settings that are about the key and the connection of the site.
 */
final class ConnectScreen {

	/**
	 * Prints the box on the dashboard of a site that is not connected.
	 *
	 * @param array|null $last Last completed scan.
	 */
	public static function card( $last ) {
		$state = Connection::get();
		echo '<section class="th-card th-connect th-stack th-stack-20" id="th-connect">';
		if ( Connection::PENDING === $state['state'] ) {
			self::pending( $state );
		} else {
			self::start( $state, $last );
		}
		echo '</section>';
	}

	/**
	 * Asks for an email address or a key.
	 *
	 * @param array      $state State of the connection.
	 * @param array|null $last  Last completed scan.
	 */
	private static function start( array $state, $last ) {
		$lost = array(
			'removed' => __( 'This site was removed from your TowerHound account, so its connection has ended. You can connect it again with a new or an existing key.', 'towerhound' ),
			'copied'  => __( 'Someone with access to your TowerHound account said that this site is a copy of another one. Connect it as a site of its own to scan it.', 'towerhound' ),
			'expired' => __( 'The link in the email was not used in time, so the registration was deleted. Send it again.', 'towerhound' ),
		);
		if ( $last ) {
			$title = __( 'Connect this site to go on scanning', 'towerhound' );
			/* translators: %s: names a scan, e.g. "yesterday’s scan". */
			$text = sprintf( __( 'Scans need a TowerHound key, which is free. The firewall, login protection and your settings work as before, and the results of %s are still here.', 'towerhound' ), Format::scan_name( $last['finished_at'] ) );
		} else {
			$title = __( 'Get your free key to start scanning', 'towerhound' );
			$text  = __( 'The firewall and login protection work already. Scans start as soon as your site has a key.', 'towerhound' );
		}
		if ( Network::is_on() ) {
			$text .= ' ' . __( 'One key covers the whole network, which is a single site in your TowerHound account.', 'towerhound' );
		}
		echo '<div class="th-connect-head"><h1 class="th-h1">' . esc_html( $title ) . '</h1><p>' . esc_html( $text ) . '</p></div>';
		if ( isset( $lost[ $state['lost'] ] ) ) {
			Ui::note( 'medium', $lost[ $state['lost'] ] );
		}
		if ( ! KeyPair::is_available() ) {
			Ui::note( 'medium', Actions::messages()['connect_no_crypto'][1] );
			return;
		}
		$user = wp_get_current_user();
		self::email_form( $user ? (string) $user->user_email : '', __( 'Email me a key', 'towerhound' ), true );
		self::key_form( 'connect_key', __( 'I already have a key', 'towerhound' ), __( 'Connect this site', 'towerhound' ) );
	}

	/**
	 * Shows that the email is waiting. The page notices the confirmation by itself, see followConnection() in admin.js.
	 *
	 * @param array $state State of the connection.
	 */
	private static function pending( array $state ) {
		echo '<div class="th-connect-head"><h1 class="th-h1">' . esc_html__( 'Check your inbox', 'towerhound' ) . '</h1><p>';
		/* translators: %s: email address. */
		echo esc_html( sprintf( __( 'An email is on its way to %s. Open the link in it and confirm that this site is yours.', 'towerhound' ), $state['email'] ) . ' ' );
		echo esc_html( Registration::starts_scan() ? __( 'The first scan starts right after that.', 'towerhound' ) : __( 'You can start scans right after that.', 'towerhound' ) );
		echo '</p></div>';

		echo '<div class="th-note" data-th-pending><span class="th-spinner th-spinner-dark" aria-hidden="true"></span><p>';
		/* translators: %s: date and time. */
		echo esc_html( sprintf( __( 'Waiting for your confirmation. The link works until %s. You can leave this page.', 'towerhound' ), Format::full( $state['expires_at'] ) ) );
		echo '</p></div>';

		echo '<div class="th-actions">';
		Ui::form( 'connect_check', 'towerhound_connect' );
		echo '<button type="submit" class="th-btn th-btn-primary">' . esc_html__( 'I have confirmed', 'towerhound' ) . '</button></form>';
		Ui::form( 'connect_email', 'towerhound_connect', array( 'email' => $state['email'], 'terms' => '1' ) ); // phpcs:ignore WordPress.Arrays.ArrayDeclarationSpacing.AssociativeArrayFound -- one line of markup.
		echo '<button type="submit" class="th-btn">' . esc_html__( 'Send the email again', 'towerhound' ) . '</button></form>';
		Ui::form( 'disconnect', 'towerhound_connect' );
		echo '<button type="submit" class="th-btn th-btn-plain">' . esc_html__( 'Cancel', 'towerhound' ) . '</button></form></div>';

		self::details( 'th-other-email', __( 'Use another email address', 'towerhound' ) );
		self::email_form( '', __( 'Send to this address', 'towerhound' ), false );
		echo '</details>';
		self::key_form( 'connect_key', __( 'I already have a key', 'towerhound' ), __( 'Connect this site', 'towerhound' ) );
	}

	/**
	 * Prints the form that asks for a key by email.
	 *
	 * @param string $email   Address to start with.
	 * @param string $button  Text of the button.
	 * @param bool   $primary Whether this is the main button of the page.
	 */
	private static function email_form( $email, $button, $primary ) {
		Ui::form( 'connect_email', 'towerhound_connect', array(), 'th-connect-form' );
		echo '<div class="th-field"><label for="th-connect-email">' . esc_html__( 'Email address', 'towerhound' ) . '</label>';
		echo '<input type="email" class="th-input th-input-text th-input-plain" id="th-connect-email" name="email" value="' . esc_attr( $email ) . '" maxlength="255" required autocomplete="email" autocapitalize="none" autocorrect="off" spellcheck="false" aria-describedby="th-connect-email-help"></div>';
		echo '<p class="th-muted" id="th-connect-email-help">' . esc_html__( 'We send the key and a link to confirm to this address. It becomes the login of your free TowerHound account.', 'towerhound' ) . '</p>';
		echo '<div class="th-choice"><input type="checkbox" id="th-connect-terms" name="terms" value="1" required><label for="th-connect-terms">';
		printf(
			/* translators: 1: link to the terms of service, 2: date of the terms, 3: link to the privacy policy. */
			esc_html__( 'I accept the %1$s (version of %2$s) and have read the %3$s', 'towerhound' ),
			'<a class="th-inline-link" href="' . esc_url( Trust::TERMS ) . '" target="_blank" rel="noopener">' . esc_html__( 'terms of service', 'towerhound' ) . '</a>',
			esc_html( date_i18n( get_option( 'date_format' ), (int) strtotime( Trust::TERMS_VERSION . ' 12:00:00 UTC' ) ) ),
			'<a class="th-inline-link" href="' . esc_url( Trust::PRIVACY ) . '" target="_blank" rel="noopener">' . esc_html__( 'privacy policy', 'towerhound' ) . '</a>'
		);
		echo '</label></div>';
		self::statistics_field( 'th-connect-email-statistics' );
		Confirm::field( 'th-connect-email-password' );
		echo '<div class="th-actions"><button type="submit" class="th-btn' . ( $primary ? ' th-btn-primary' : '' ) . '">' . esc_html( $button ) . '</button></div></form>';
	}

	/**
	 * Prints the form for a license key.
	 *
	 * @param string $action Action.
	 * @param string $title  Text that opens the form.
	 * @param string $button Text of the button.
	 */
	private static function key_form( $action, $title, $button ) {
		self::details( 'th-have-key', $title );
		Ui::form( $action, 'towerhound_connect', array(), 'th-connect-form' );
		echo '<div class="th-field"><label for="th-connect-key">' . esc_html__( 'TowerHound key', 'towerhound' ) . '</label>';
		echo '<input type="text" class="th-input th-input-text" id="th-connect-key" name="key" maxlength="64" required autocomplete="off" autocapitalize="none" autocorrect="off" spellcheck="false" aria-describedby="th-connect-key-help"></div>';
		echo '<p class="th-muted" id="th-connect-key-help">' . esc_html__( 'It starts with th_lic_ and is in the email that came with it. A free key works for all your sites, a paid key for the number of sites in its plan. This site does not store it.', 'towerhound' ) . '</p>';
		if ( 'connect_key' === $action ) {
			self::statistics_field( 'th-connect-key-statistics' );
			Confirm::field( 'th-connect-key-password' );
		}
		echo '<div class="th-actions"><button type="submit" class="th-btn">' . esc_html( $button ) . '</button></div></form></details>';
	}

	/**
	 * Prints the question about the attack statistics in a connect form. It is never ticked beforehand, except when the
	 * registration that is waiting was sent with it.
	 *
	 * @param string $id ID.
	 */
	private static function statistics_field( $id ) {
		echo '<input type="hidden" name="asked_statistics" value="1"><div class="th-choice"><input type="checkbox" id="' . esc_attr( $id ) . '" name="attack_statistics" value="1" aria-describedby="' . esc_attr( $id . '-help' ) . '"' . checked( AttackReports::is_on(), true, false ) . '><div><label for="' . esc_attr( $id ) . '">' . esc_html__( 'Optional: report blocked attacks for the public statistics on towerhound.com', 'towerhound' ) . '</label>';
		echo '<p class="th-muted" id="' . esc_attr( $id . '-help' ) . '">' . esc_html( self::statistics_text() ) . '</p></div></div>';
	}

	/**
	 * Says what is sent for the attack statistics.
	 *
	 * @return string
	 */
	public static function statistics_text() {
		return __( 'Once an hour: the IP addresses whose requests the firewall blocked or that were locked out after failed logins, the type of attack and the number of requests. No paths, contents or user names, and nothing about visitors who were not blocked. You can switch it off under Settings at any time.', 'towerhound' );
	}

	/**
	 * Asks for the attack statistics on a site that was connected before there were any. Both answers end the question.
	 *
	 * @param string $css CSS class of the buttons, followed by "-primary" on the first one.
	 */
	private static function statistics_question( $css ) {
		echo '<p><strong>' . esc_html__( 'Do you want to help show which attacks hit WordPress sites?', 'towerhound' ) . '</strong></p><p>';
		echo esc_html__( 'This site can report blocked attacks to TowerHound. towerhound.com shows the numbers of all sites together, with shortened addresses and without naming a site.', 'towerhound' ) . ' ' . esc_html( self::statistics_text() ) . ' ';
		self::link( 'th-inline-link', Trust::PRIVACY, __( 'Privacy policy', 'towerhound' ) );
		echo '</p><div class="th-actions">';
		foreach ( array( AttackReports::ON => __( 'Report blocked attacks', 'towerhound' ), AttackReports::OFF => __( 'No, thanks', 'towerhound' ) ) as $choice => $text ) { // phpcs:ignore WordPress.Arrays.ArrayDeclarationSpacing.AssociativeArrayFound -- two buttons.
			Ui::form( 'attack_statistics', 'towerhound_connect', array( 'choice' => $choice ), 'th-inline-form' );
			echo '<button type="submit" class="' . esc_attr( $css . ( AttackReports::ON === $choice ? ' ' . $css . '-primary' : '' ) ) . '">' . esc_html( $text ) . '</button></form> ';
		}
		echo '</div>';
	}

	/**
	 * Prints the question about the attack statistics on the dashboard of the plugin.
	 */
	public static function statistics() {
		if ( ! AttackReports::is_open_question() ) {
			return;
		}
		echo '<section class="th-card th-stack th-stack-16" id="th-statistics">';
		self::statistics_question( 'th-btn' );
		echo '</section>';
	}

	/**
	 * Opens a part of the page that is folded away.
	 *
	 * @param string $id    ID.
	 * @param string $title Text that opens it.
	 */
	private static function details( $id, $title ) {
		echo '<details class="th-more" id="' . esc_attr( $id ) . '"><summary>';
		Ui::icon( 'right', 16 );
		echo esc_html( $title ) . '</summary>';
	}

	/**
	 * Prints what is sent to TowerHound.
	 */
	public static function sent() {
		$lists = array(
			array(
				__( 'When you connect', 'towerhound' ),
				array(
					__( 'Your email address and the version of the terms you accepted, or your key', 'towerhound' ),
					__( 'Address and language of the site', 'towerhound' ),
					__( 'Versions of WordPress, PHP and TowerHound', 'towerhound' ),
					__( 'A public key that the site makes for itself', 'towerhound' ),
				),
			),
			array(
				__( 'While connected, about every 15 minutes', 'towerhound' ),
				array(
					__( 'Address and versions, as above', 'towerhound' ),
					__( 'Time, state and number of files of the last scan', 'towerhound' ),
					__( 'Number of findings by severity, of ignored ones and of quarantined files', 'towerhound' ),
					__( 'WordPress, plugins and themes in a version with a known vulnerability, unless you ignore the warning: directory name, name, version, whether it is in use, the version that fixes it, and the IDs, titles and fixed versions of the public records. Not what else is installed', 'towerhound' ),
					__( 'Whether changes from the panel are allowed', 'towerhound' ),
					__( 'Once a day: which signature set and which list of known vulnerabilities the site has, to get newer ones', 'towerhound' ),
				),
			),
			array(
				__( 'Only with a paid plan', 'towerhound' ),
				array(
					__( 'For each finding: path, rule, type, severity, line number, status, and when it was first and last seen', 'towerhound' ),
					__( 'Size, time of change and checksum of the file, and whether an original exists', 'towerhound' ),
					__( 'Results of what you start in the panel', 'towerhound' ),
					__( 'If you use the list of known bad addresses: once a day which list the site has, to get a newer one. No addresses of visitors', 'towerhound' ),
				),
			),
			array(
				__( 'Only with a paid plan, while someone has the live traffic of the site open in the panel', 'towerhound' ),
				array(
					__( 'For each request: IP address of the visitor, time, method, path without query string, status, and whether TowerHound blocked it. Deleted within 48 hours', 'towerhound' ),
				),
			),
			array(
				__( 'Only if you agreed to the attack statistics, once an hour', 'towerhound' ),
				array(
					__( 'IP addresses whose requests a firewall rule blocked, or that were locked out after failed logins. Of an IPv6 address only the network (/64). Deleted within 48 hours', 'towerhound' ),
					__( 'For each: the type of attack, the public number (CVE) of the vulnerability if the rule is for one, and how many requests it were', 'towerhound' ),
				),
			),
			array(
				__( 'Never', 'towerhound' ),
				array(
					__( 'Content of your files, or the code that was found', 'towerhound' ),
					__( 'Anything from your database or wp-config.php', 'towerhound' ),
					__( 'Users of your site, passwords, cookies, what visitors enter in forms', 'towerhound' ),
				),
			),
		);
		echo '<section class="th-card th-stack th-stack-16"><div><h2 class="th-h3">' . esc_html__( 'What is sent to TowerHound', 'towerhound' ) . '</h2><p class="th-muted">' . esc_html__( 'Nothing before you connect the site. After that:', 'towerhound' ) . '</p></div><div class="th-sent">';
		foreach ( $lists as $list ) {
			echo '<div><h3 class="th-h4">' . esc_html( $list[0] ) . '</h3><ul>';
			foreach ( $list[1] as $item ) {
				echo '<li>' . esc_html( $item ) . '</li>';
			}
			echo '</ul></div>';
		}
		echo '</div></section>';
	}

	/**
	 * Prints a box when a connected site is used from another address than the registered one.
	 */
	public static function elsewhere() {
		if ( ! Connection::is_elsewhere() ) {
			return;
		}
		$url = Address::current();
		echo '<section class="th-card th-connect th-stack th-stack-16"><div class="th-connect-head"><h2 class="th-h2">' . esc_html__( 'Did this site move, or is it a copy?', 'towerhound' ) . '</h2><p>';
		/* translators: 1: registered address, 2: current address. */
		echo esc_html( sprintf( __( 'TowerHound knows this site as %1$s, but its address is now %2$s. Scans and protection go on. Until this is settled, nothing can be done on this site from the panel, and its results do not show up there.', 'towerhound' ), Connection::get()['url'], '' === $url ? __( 'unknown', 'towerhound' ) : $url ) );
		echo '</p></div><ul class="th-options"><li><b>' . esc_html__( 'It moved:', 'towerhound' ) . '</b> ' . esc_html__( 'open the panel and confirm the new address there.', 'towerhound' ) . '</li><li><b>' . esc_html__( 'It is a copy, such as a staging site:', 'towerhound' ) . '</b> ' . esc_html__( 'separate it from the original and connect it as a site of its own. The original stays connected.', 'towerhound' ) . '</li></ul>';
		Ui::form( 'disconnect', 'towerhound_connect', array(), 'th-connect-form' );
		Confirm::field( 'th-separate-password' );
		echo '<div class="th-actions">';
		self::panel_link( 'th-btn th-btn-primary' );
		echo '<button type="submit" class="th-btn">' . esc_html__( 'Separate this copy', 'towerhound' ) . '</button></div></form></section>';
	}

	/**
	 * Prints the connection on the settings page.
	 */
	public static function settings() {
		$state = Connection::get();
		echo '<section class="th-card th-stack th-stack-16" id="th-connection" aria-labelledby="th-connection-title"><div class="th-card-head"><h2 class="th-h2" id="th-connection-title">' . esc_html__( 'Connection to TowerHound', 'towerhound' ) . '</h2>';
		if ( Connection::ACTIVE !== $state['state'] ) {
			$is_pending = Connection::PENDING === $state['state'];
			Ui::pill( 'off', $is_pending ? __( 'Waiting for your confirmation', 'towerhound' ) : __( 'Not connected', 'towerhound' ) );
			echo '</div><p class="th-muted">' . esc_html__( 'Scans start once the site is connected. The firewall and login protection work without it.', 'towerhound' ) . '</p><div class="th-actions"><a class="th-btn" href="' . esc_url( AdminPage::url() ) . '">' . esc_html( $is_pending ? __( 'See the registration', 'towerhound' ) : __( 'Connect this site', 'towerhound' ) ) . '</a></div></section>';
			return;
		}
		Ui::pill( 'ok', __( 'Connected', 'towerhound' ) );
		echo '</div>';
		if ( '' !== $state['problem'] ) {
			Ui::note( 'medium', self::problem( $state ) );
		}

		$remote = __( 'Not part of the free plan', 'towerhound' );
		if ( Commands::is_monitor_only() ) {
			$remote = __( 'Scans and checks only (TOWERHOUND_MONITOR_ONLY)', 'towerhound' );
		} elseif ( $state['remote_actions'] ) {
			$remote = __( 'Allowed', 'towerhound' );
		}
		$facts = array(
			__( 'Key', 'towerhound' )                    => '' === $state['hint'] ? __( 'Unknown', 'towerhound' ) : $state['hint'] . '…',
			__( 'Plan', 'towerhound' )                   => 'paid' === $state['plan'] ? __( 'Paid', 'towerhound' ) : __( 'Free', 'towerhound' ),
			__( 'Registered address', 'towerhound' )     => $state['url'],
			__( 'Last contact', 'towerhound' )           => Format::when( $state['contact_at'] ),
			__( 'Changes from the panel', 'towerhound' ) => $remote,
		);
		echo '<dl class="th-facts">';
		foreach ( $facts as $name => $value ) {
			echo '<div><dt>' . esc_html( $name ) . '</dt><dd>' . esc_html( $value ) . '</dd></div>';
		}
		echo '</dl><div class="th-actions">';
		self::panel_link( 'th-btn' );
		if ( 'paid' !== $state['plan'] ) {
			self::link( 'th-btn th-btn-plain', Trust::PLANS, __( 'See what a paid plan adds', 'towerhound' ) );
		}
		echo '</div>';
		self::key_form( 'change_key', __( 'Use another key', 'towerhound' ), __( 'Change the key', 'towerhound' ) );
		self::details( 'th-disconnect', __( 'Disconnect this site', 'towerhound' ) );
		Ui::form( 'disconnect', 'towerhound_connect', array(), 'th-connect-form' );
		echo '<p class="th-muted">' . esc_html__( 'Scans stop until you connect the site again, and it is removed from your TowerHound panel. The firewall, login protection, settings and earlier results stay.', 'towerhound' ) . '</p>';
		Confirm::field( 'th-disconnect-password' );
		echo '<div class="th-actions"><button type="submit" class="th-btn">' . esc_html__( 'Disconnect', 'towerhound' ) . '</button></div></form></details>';
		echo '</section>';
	}

	/**
	 * Explains why the last request did not work.
	 *
	 * @param array $state State of the connection.
	 * @return string
	 */
	private static function problem( array $state ) {
		$since = Format::when( $state['problem_at'] );
		switch ( $state['problem'] ) {
			case 'organization_suspended':
				return __( 'The TowerHound account of this site is closed. Scans and protection go on, but the site does not show up in the panel.', 'towerhound' );
			case 'clock_skew':
				return __( 'TowerHound does not accept the requests of this site because the clock of the server is wrong. Ask your host to correct it. Scans and protection go on.', 'towerhound' );
			case 'unknown_site':
				/* translators: %s: day and time. */
				return sprintf( __( 'TowerHound has not recognized this site since %s. If this does not change within a day, the connection ends and you can connect the site again. Scans and protection go on.', 'towerhound' ), $since );
			default:
				/* translators: %s: day and time. */
				return sprintf( __( 'TowerHound could not be reached since %s. It is tried again every few minutes. Scans and protection go on.', 'towerhound' ), $since );
		}
	}

	/**
	 * Prints a line on the pages that show results while no new scans run.
	 *
	 * @param array|null $last Last completed scan.
	 */
	public static function paused( $last ) {
		if ( Connection::can_scan() || ! $last ) {
			return;
		}
		echo '<div class="th-note">';
		Ui::icon( 'info', 20 );
		echo '<p>' . esc_html__( 'These are earlier results. New scans start once the site is connected to TowerHound.', 'towerhound' ) . '</p><a class="th-link" href="' . esc_url( AdminPage::url() ) . '">' . esc_html__( 'Connect this site', 'towerhound' ) . '</a></div>';
	}

	/**
	 * Tells administrators on the WordPress dashboard and the plugins page that scans do not run yet. It goes away once
	 * the site is connected. After that it asks for the attack statistics, until somebody answers.
	 */
	public static function notice() {
		$screen = get_current_screen();
		if ( ! $screen || ! in_array( $screen->id, array( 'dashboard', 'plugins', 'dashboard-network', 'plugins-network' ), true ) || ! current_user_can( Network::capability() ) ) {
			return;
		}
		if ( Connection::can_scan() ) {
			if ( AttackReports::is_open_question() ) {
				echo '<div class="notice notice-info towerhound-question">';
				self::statistics_question( 'button' );
				echo '</div>';
			}
			return;
		}
		$is_pending = Connection::PENDING === Connection::get()['state'];
		$text       = $is_pending
			? __( 'TowerHound is waiting for you to confirm the email it sent. Scans start after that.', 'towerhound' )
			: __( 'TowerHound protects your logins and blocks attacks, but it does not scan your site yet. It needs a free key for that.', 'towerhound' );
		echo '<div class="notice notice-warning is-dismissible"><p>' . esc_html( $text ) . ' <a href="' . esc_url( AdminPage::url() ) . '">' . esc_html( $is_pending ? __( 'See the registration', 'towerhound' ) : __( 'Get a key', 'towerhound' ) ) . '</a></p></div>';
	}

	/**
	 * Prints a link to the panel.
	 *
	 * @param string $css CSS class.
	 */
	private static function panel_link( $css ) {
		self::link( $css, Trust::PANEL, __( 'Open the TowerHound panel', 'towerhound' ) );
	}

	/**
	 * Prints a link that opens in a new tab.
	 *
	 * @param string $css  CSS class.
	 * @param string $url  Address.
	 * @param string $text Text.
	 */
	public static function link( $css, $url, $text ) {
		echo '<a class="' . esc_attr( $css ) . '" href="' . esc_url( $url ) . '" target="_blank" rel="noopener">' . esc_html( $text ) . '<span class="screen-reader-text"> ' . esc_html__( '(opens in a new tab)', 'towerhound' ) . '</span></a>';
	}
}
