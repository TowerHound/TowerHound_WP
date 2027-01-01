<?php
/**
 * Admin actions.
 *
 * @package TowerHound
 */

namespace TowerHound\Admin;

use TowerHound\Activity\Recorder;
use TowerHound\Connect\AttackReports;
use TowerHound\Connect\Connection;
use TowerHound\Connect\CountryUpdates;
use TowerHound\Connect\IpUpdates;
use TowerHound\Connect\Registration;
use TowerHound\Connect\Sync;
use TowerHound\Early\Server;
use TowerHound\Early\Setup;
use TowerHound\Firewall\Blocks;
use TowerHound\Firewall\CountryList;
use TowerHound\Firewall\Exceptions;
use TowerHound\Firewall\Log;
use TowerHound\Firewall\Traffic;
use TowerHound\Login\LoginGuard;
use TowerHound\Login\TwoFactor;
use TowerHound\Repair\Repairs;
use TowerHound\Scanner\Findings;
use TowerHound\Scanner\ScanRunner;
use TowerHound\Scanner\Scans;
use TowerHound\Support\Ip;
use TowerHound\Support\Network;
use TowerHound\Support\Settings;
use TowerHound\Tweaks\Tweaks;
use TowerHound\Tweaks\Uploads;
use TowerHound\Vulnerabilities\Warnings;

defined( 'ABSPATH' ) || exit;

/**
 * Handles everything the admin page can change. Each action checks the capability and a nonce first.
 *
 * The forms of the page post to admin-post.php, which redirects back to the page. With JavaScript, admin.js sends the
 * same form to admin-ajax.php instead and updates the page in place. Both ways run the same code.
 */
final class Actions {

	const AJAX_NONCE = 'towerhound_ajax';

	/**
	 * Actions that change something. Each one is a method of this class that returns an outcome().
	 */
	const CHANGES = array( 'save_settings', 'finding_status', 'recheck', 'scan_start', 'scan_cancel', 'allow_ip', 'block_ip', 'unblock_ip', 'add_exception', 'remove_exception', 'clear_log', 'unlock', 'early_on', 'early_off', 'fix_file', 'restore_file', 'connect_email', 'connect_key', 'connect_check', 'change_key', 'disconnect', 'ignore_vulnerability', 'uploads_on', 'uploads_off', 'uploads_check', 'attack_statistics', 'two_factor_roles', 'two_factor_reset' );

	/**
	 * Actions after which the panel shows something different.
	 */
	const REPORTED = array( 'finding_status', 'recheck', 'scan_start', 'scan_cancel', 'fix_file', 'restore_file', 'ignore_vulnerability' );

	/**
	 * Results that belong in the activity log and are no setting: notice code => {what, before, after}, see Recorder::own_setting().
	 */
	const RECORDED = array(
		'early_on'           => array( 'early', 'off', 'on' ),
		'early_manual'       => array( 'early', 'off', 'on' ),
		'early_off'          => array( 'early', 'on', 'off' ),
		'early_off_manual'   => array( 'early', 'on', 'off' ),
		'early_off_file'     => array( 'early', 'on', 'off' ),
		'early_off_left'     => array( 'early', 'on', 'off' ),
		'uploads_on'         => array( 'uploads', 'off', 'on' ),
		'uploads_off'        => array( 'uploads', 'on', 'off' ),
		'uploads_off_server' => array( 'uploads', 'on', 'off' ),
		'exception_added'    => array( 'exceptions', '', 'added' ),
		'exception_removed'  => array( 'exceptions', '', 'removed' ),
		'log_cleared'        => array( 'firewall_log', '', 'cleared' ),
		'connected'          => array( 'connection', 'off', 'on' ),
		'disconnected'       => array( 'connection', 'on', 'off' ),
		'disconnected_here'  => array( 'connection', 'on', 'off' ),
	);

	/**
	 * Registers the handlers.
	 */
	public static function register() {
		foreach ( self::CHANGES as $action ) {
			add_action( 'admin_post_towerhound_' . $action, array( __CLASS__, 'handle' ) );
			add_action( 'wp_ajax_towerhound_' . $action, array( __CLASS__, 'handle' ) );
		}
		add_action( 'wp_ajax_towerhound_scan', array( __CLASS__, 'ajax_scan' ) );
		add_action( 'wp_ajax_towerhound_find', array( __CLASS__, 'ajax_find' ) );
		add_action( 'wp_ajax_towerhound_traffic', array( __CLASS__, 'ajax_traffic' ) );
		add_action( 'wp_ajax_towerhound_connection', array( __CLASS__, 'ajax_connection' ) );
	}

	/**
	 * Messages shown after an action: code => {tone, text}. The tone is "ok", "error" when nothing was done, or "warning" when
	 * something was done, but the result is not good.
	 *
	 * @return array[]
	 */
	public static function messages() {
		return array(
			'saved'                  => array( 'ok', __( 'Settings saved.', 'towerhound' ) ),
			'country_left_out'       => array( 'warning', __( 'Settings saved, but the country you are in right now was left out, so that you do not lock yourself out. To block it all the same, select it again and confirm.', 'towerhound' ) ),
			'country_unknown'        => array( 'error', __( 'Settings saved. There is no country data yet, so nobody is refused for now, and TowerHound could not tell whether you selected the country you are in. Come back here when the data has arrived and check that.', 'towerhound' ) ),
			'scan_started'           => array( 'ok', __( 'Scan started.', 'towerhound' ) ),
			'scan_running'           => array( 'ok', __( 'A scan is already running.', 'towerhound' ) ),
			'scan_cancel'            => array( 'ok', __( 'Scan stopped. The results of earlier scans are unchanged.', 'towerhound' ) ),
			'scan_no_key'            => array( 'error', __( 'Scans need a free TowerHound key. Connect the site on the dashboard first.', 'towerhound' ) ),
			'scan_over'              => array( 'ok', __( 'The scan had already ended.', 'towerhound' ) ),
			'ignored'                => array( 'ok', __( 'Finding ignored. It comes back if the file changes.', 'towerhound' ) ),
			'restored'               => array( 'ok', __( 'Finding restored to the open list.', 'towerhound' ) ),
			'finding_missing'        => array( 'error', __( 'This finding no longer exists.', 'towerhound' ) ),
			'recheck_open'           => array( 'ok', __( 'File checked again. The finding still applies.', 'towerhound' ) ),
			'recheck_resolved'       => array( 'ok', __( 'File checked again. The problem is gone, so the finding was closed.', 'towerhound' ) ),
			'recheck_unknown'        => array( 'error', __( 'The file could not be checked completely, so the finding stays as it is. The web server cannot read the file, the WordPress.org checksums could not be loaded, or the signature that found it gave up or is not part of your current set.', 'towerhound' ) ),
			'ip_allowed'             => array( 'ok', __( 'Address added to the always allowed addresses.', 'towerhound' ) ),
			'ip_failed'              => array( 'error', __( 'The address could not be added. The list may be full.', 'towerhound' ) ),
			'ip_blocked'             => array( 'ok', __( 'Address blocked. You can remove the block under Blocked addresses.', 'towerhound' ) ),
			'ip_unblocked'           => array( 'ok', __( 'Block removed.', 'towerhound' ) ),
			'block_failed'           => array( 'error', __( 'Nothing was changed, because the database did not accept it. Try again.', 'towerhound' ) ),
			'block_missing'          => array( 'error', __( 'This block no longer exists.', 'towerhound' ) ),
			/* translators: 1: largest IPv4 range, 2: largest IPv6 range. */
			'block_invalid'          => array( 'error', sprintf( __( 'Enter an IP address such as 203.0.113.7 or a range such as 203.0.113.0/24. The largest ranges are %1$s for IPv4 and %2$s for IPv6.', 'towerhound' ), '/' . Blocks::MIN_BITS_IPV4, '/' . Blocks::MIN_BITS_IPV6 ) ),
			'block_self'             => array( 'error', __( 'Not blocked: this is your own address, or your address is in this range.', 'towerhound' ) ),
			'block_server'           => array( 'error', __( 'Not blocked: this is the address of your site itself, or it is in this range. WordPress and TowerHound send requests from it.', 'towerhound' ) ),
			'block_allowed'          => array( 'error', __( 'Not blocked: this is on the list of always allowed addresses. Remove it under Firewall settings first.', 'towerhound' ) ),
			/* translators: %s: number of addresses. */
			'block_full'             => array( 'error', sprintf( __( 'Not blocked: the list is full (%s). Remove blocks you no longer need, or block a range instead of single addresses.', 'towerhound' ), Blocks::MAX ) ),
			'exception_added'        => array( 'ok', __( 'Exception added. You can remove it under Exceptions.', 'towerhound' ) ),
			'exception_removed'      => array( 'ok', __( 'Exception removed.', 'towerhound' ) ),
			'exception_failed'       => array( 'error', __( 'Nothing was changed, because the database did not accept it. Try again.', 'towerhound' ) ),
			'exception_missing'      => array( 'error', __( 'This exception no longer exists.', 'towerhound' ) ),
			'exception_unclear'      => array( 'error', __( 'No exception was added. The log entry no longer exists or does not hold the complete path and field name.', 'towerhound' ) ),
			/* translators: %s: number of exceptions. */
			'exception_full'         => array( 'error', sprintf( __( 'No exception was added: the list is full (%s). Remove exceptions you no longer need.', 'towerhound' ), Exceptions::MAX ) ),
			'vulnerability_ignored'  => array( 'ok', __( 'Warning ignored. It comes back when the version changes or another vulnerability becomes known.', 'towerhound' ) ),
			'vulnerability_restored' => array( 'ok', __( 'The warning is shown again.', 'towerhound' ) ),
			'vulnerability_missing'  => array( 'error', __( 'This warning no longer exists. The version may have changed.', 'towerhound' ) ),
			'log_cleared'            => array( 'ok', __( 'Firewall log cleared.', 'towerhound' ) ),
			'unlocked'               => array( 'ok', __( 'Lockout removed.', 'towerhound' ) ),
		) + self::early_messages() + self::two_factor_messages() + self::uploads_messages() + self::repair_messages() + self::connect_messages();
	}

	/**
	 * Messages about the firewall for PHP files that do not load WordPress.
	 *
	 * @return array[]
	 */
	private static function early_messages() {
		return array(
			'early_on'          => array( 'ok', __( 'Switched on. Your pages work as before. On some servers it takes up to five minutes until all folders are covered.', 'towerhound' ) ),
			'early_already'     => array( 'ok', __( 'This is switched on already. Nothing was changed.', 'towerhound' ) ),
			'early_manual'      => array( 'ok', __( 'Prepared. Now add the line to the configuration of Nginx.', 'towerhound' ) ),
			'early_off'         => array( 'ok', __( 'Switched off. The setting is gone. The file in the WordPress folder that it named is deleted in a few minutes, when PHP has forgotten the setting.', 'towerhound' ) ),
			/* translators: %s: name of a file. */
			'early_off_manual'  => array( 'ok', sprintf( __( 'Switched off. PHP still runs the file %s in the WordPress folder, which does nothing now. Remove the line from the configuration of Nginx, reload Nginx and then PHP-FPM, and delete the file only after that.', 'towerhound' ), Server::LOADER ) ),
			/* translators: %s: name of a file. */
			'early_off_file'    => array( 'ok', sprintf( __( 'Switched off. If the line is no longer in the configuration of Nginx and PHP-FPM was reloaded since then, you can delete the file %s in the WordPress folder.', 'towerhound' ), Server::LOADER ) ),
			'early_off_left'    => array( 'error', __( 'These requests are not checked any more, but the web server is not allowed to change .htaccess or .user.ini in the WordPress folder. Remove the lines between “BEGIN TowerHound” and “END TowerHound” there yourself.', 'towerhound' ) ),
			'early_unsupported' => array( 'error', __( 'This cannot be switched on here, because TowerHound does not support it on the software of this server.', 'towerhound' ) ),
			'early_disabled'    => array( 'error', __( 'This cannot be switched on while the TOWERHOUND_DISABLE_FIREWALL constant in wp-config.php disables the firewall.', 'towerhound' ) ),
			'early_path'        => array( 'error', __( 'This cannot be switched on, because the path of the WordPress folder has characters that cannot be written into the configuration of the server.', 'towerhound' ) ),
			'early_taken'       => array( 'error', __( 'This cannot be switched on, because PHP already runs another file first (auto_prepend_file). It may belong to another security plugin or to your host, and PHP allows only one.', 'towerhound' ) ),
			/* translators: %s: name of a file. */
			'early_name'        => array( 'error', sprintf( __( 'This cannot be switched on, because there is a file %s in the WordPress folder that is not from TowerHound. Look at it and remove it.', 'towerhound' ), Server::LOADER ) ),
			'early_files'       => array( 'error', __( 'This cannot be switched on, because the web server is not allowed to write the files that are needed: .htaccess or .user.ini and a new file in the WordPress folder, and a folder in uploads. Correct the permissions or ask your host.', 'towerhound' ) ),
			'early_refused'     => array( 'error', __( 'Nothing was changed. The server does not accept the setting: a test in a new folder ended with an error. Your host may not allow PHP settings in .htaccess.', 'towerhound' ) ),
			'early_ignored'     => array( 'error', __( 'Nothing was changed. A test in a new folder showed that the server ignores the setting. Your host may have turned off .htaccess or .user.ini files.', 'towerhound' ) ),
			'early_unchecked'   => array( 'error', __( 'Nothing was changed. TowerHound tries the setting in a new folder in the WordPress folder first, but the server did not run the PHP file there. A rule of the server or of another security plugin may forbid it.', 'towerhound' ) ),
			'early_undone'      => array( 'error', __( 'Your site did not work as before with this setting, so TowerHound removed it at once. Everything is as it was.', 'towerhound' ) ),
		);
	}

	/**
	 * Messages about two-factor login.
	 *
	 * @return array[]
	 */
	private static function two_factor_messages() {
		return array(
			'two_factor_saved'   => array( 'ok', __( 'Saved. Who needs two-factor login now and does not have it sets it up after the next login.', 'towerhound' ) ),
			'two_factor_own'     => array( 'error', __( 'Nothing was changed. Set up two-factor login for your own account first. Otherwise you would be logged out right now.', 'towerhound' ) ),
			'two_factor_off'     => array( 'ok', __( 'Two-factor login is off for your account. Your password alone is enough now.', 'towerhound' ) ),
			'two_factor_reset'   => array( 'ok', __( 'Two-factor login was reset for this account. It can be set up again after the next login or in the profile.', 'towerhound' ) ),
			'two_factor_missing' => array( 'error', __( 'This account does not have two-factor login.', 'towerhound' ) ),
		);
	}

	/**
	 * Messages about PHP files in the uploads folder.
	 *
	 * @return array[]
	 */
	private static function uploads_messages() {
		return array(
			'uploads_on'         => array( 'ok', __( 'Switched on. A test showed that the server no longer runs PHP files in the uploads folder.', 'towerhound' ) ),
			'uploads_already'    => array( 'ok', __( 'Nothing was changed. A test showed that your server does not run PHP files in the uploads folder anyway.', 'towerhound' ) ),
			'uploads_off'        => array( 'ok', __( 'Switched off. The rules are gone from the uploads folder.', 'towerhound' ) ),
			'uploads_off_server' => array( 'ok', __( 'Switched off. The rules are gone from the uploads folder, but a test showed that your server refuses PHP files there even without them.', 'towerhound' ) ),
			'uploads_left'       => array( 'error', __( 'Nothing was changed, because the web server is not allowed to change the .htaccess file in the uploads folder. Remove the lines between “BEGIN TowerHound” and “END TowerHound” there yourself.', 'towerhound' ) ),
			'uploads_safe'       => array( 'ok', __( 'Checked. The server does not run PHP files in the uploads folder.', 'towerhound' ) ),
			'uploads_runs'       => array( 'warning', __( 'Checked. The server runs PHP files in the uploads folder.', 'towerhound' ) ),
			'uploads_unchecked'  => array( 'warning', __( 'TowerHound could not find out whether the server runs PHP files in the uploads folder, so nothing was changed. For the test it puts a few small files there and opens them. Either the folder is not writable, or your site cannot open its own addresses.', 'towerhound' ) ),
			'uploads_removed'    => array( 'warning', __( 'Checked. With the rules of TowerHound the server no longer sent files from the uploads folder, so TowerHound removed the rules. Your host may have changed what is allowed in .htaccess.', 'towerhound' ) ),
			'uploads_ignored'    => array( 'error', __( 'Nothing was changed. TowerHound tried the rules, but the server ignores them and still runs PHP files. Your host may have turned off .htaccess files, or Nginx in front of the server runs the PHP files. Ask your host to refuse PHP files in the uploads folder.', 'towerhound' ) ),
			'uploads_refused'    => array( 'error', __( 'Nothing was changed. With the rules the server no longer sent files from the uploads folder as it should, so TowerHound removed them at once. Your host may not allow them in .htaccess.', 'towerhound' ) ),
			'uploads_manual'     => array( 'error', __( 'TowerHound cannot switch this on, because your server does not read .htaccess files.', 'towerhound' ) ),
			'uploads_place'      => array( 'error', __( 'TowerHound cannot switch this on, because WordPress, plugins or themes are inside the uploads folder of this site and would stop working.', 'towerhound' ) ),
			'uploads_files'      => array( 'error', __( 'TowerHound cannot switch this on, because the web server is not allowed to write the .htaccess file in the uploads folder, or the folder is a link.', 'towerhound' ) ),
		);
	}

	/**
	 * Messages about changed files.
	 *
	 * @return array[]
	 */
	private static function repair_messages() {
		return array(
			'file_quarantined'   => array( 'ok', __( 'File moved to quarantine. You can put it back under Quarantine.', 'towerhound' ) ),
			'file_replaced'      => array( 'ok', __( 'File replaced with the original from WordPress.org. The earlier version is kept under Quarantine.', 'towerhound' ) ),
			'file_restored'      => array( 'ok', __( 'File put back as it was.', 'towerhound' ) ),
			'restored_unchecked' => array( 'ok', __( 'File put back as it was. TowerHound could not check whether your site still works, so open it now.', 'towerhound' ) ),
			'fix_undone'         => array( 'error', __( 'Your site stopped working after this change, so TowerHound took it back at once. Everything is as it was before.', 'towerhound' ) ),
			'undo_failed'        => array( 'error', __( 'Your site stopped working after this change, and the file could not be put back. Try to put it back under Quarantine, or upload a clean copy over SFTP.', 'towerhound' ) ),
			'fix_unchecked'      => array( 'error', __( 'Nothing was changed. TowerHound opens your site after such a change to make sure that it still works, but your site could not open its own pages. Ask your host to allow requests from the site to itself.', 'towerhound' ) ),
			'fix_busy'           => array( 'error', __( 'Nothing was changed, because TowerHound is still busy with another file change. Try again in a few minutes.', 'towerhound' ) ),
			'fix_cached'         => array( 'error', __( 'Nothing was changed. This server keeps old versions of PHP files in memory (OPcache) and does not let TowerHound clear them, so the change would have no effect and could not be checked. Ask your host to allow opcache_invalidate() for your site.', 'towerhound' ) ),
			'vault_failed'       => array( 'error', __( 'Nothing was changed, because no copy of the file could be saved. Check that the uploads folder is writable and that there is enough disk space.', 'towerhound' ) ),
			'original_none'      => array( 'error', __( 'Nothing was changed. TowerHound found no original of this file on WordPress.org.', 'towerhound' ) ),
			'original_failed'    => array( 'error', __( 'Nothing was changed. The original could not be downloaded from WordPress.org, or the download did not match the official checksum. Try again later.', 'towerhound' ) ),
			'file_changed'       => array( 'error', __( 'Nothing was changed, because the file was changed or locked by something else at the same moment. Check it again.', 'towerhound' ) ),
			'file_mods'          => array( 'error', __( 'File changes are turned off on this site (DISALLOW_FILE_MODS in wp-config.php), and TowerHound respects that.', 'towerhound' ) ),
			'file_config'        => array( 'error', __( 'wp-config.php holds the database access of your site. Without it your site is down, and WordPress offers every visitor to set it up anew. TowerHound therefore never moves this file. Open it over SFTP and remove only the lines that do not belong there.', 'towerhound' ) ),
			'file_own'           => array( 'error', __( 'This file belongs to TowerHound itself. To repair it, delete the plugin and install it again.', 'towerhound' ) ),
			'file_loader'        => array( 'error', __( 'PHP may still run this file before every PHP file of the site, and no page would open without it. To get a clean copy, open Firewall settings and switch on the check of PHP files that do not load WordPress. If it is on, switch it off first.', 'towerhound' ) ),
			'file_unsafe'        => array( 'error', __( 'TowerHound does not change this file, because its path does not lead to a regular file of your site.', 'towerhound' ) ),
			'file_link'          => array( 'error', __( 'TowerHound does not change this file, because it is a symbolic link or inside a linked folder. The real file may belong to something else.', 'towerhound' ) ),
			'file_missing'       => array( 'error', __( 'The file is not there any more. Check it again to close this finding.', 'towerhound' ) ),
			'file_unreadable'    => array( 'error', __( 'The web server is not allowed to read this file, so no copy of it can be saved.', 'towerhound' ) ),
			'file_readonly'      => array( 'error', __( 'Nothing was changed, because the web server is not allowed to change files in this folder. Correct the permissions of the folder or ask your host.', 'towerhound' ) ),
			'restore_missing'    => array( 'error', __( 'This file is no longer in quarantine.', 'towerhound' ) ),
			'restore_no_dir'     => array( 'error', __( 'The folder of this file does not exist any more, so the file cannot be put back.', 'towerhound' ) ),
			'restore_conflict'   => array( 'error', __( 'Nothing was changed. There is a different file in this place now, for example from an update, and it would be overwritten.', 'towerhound' ) ),
			'restore_damaged'    => array( 'error', __( 'Nothing was changed. The saved copy is missing or damaged, or the folder of the file is not writable.', 'towerhound' ) ),
			'file_gone'          => array( 'error', __( 'This did not work, because something else deleted or changed the new file at once, for example a virus scanner of your host.', 'towerhound' ) ),
			'password_wrong'     => array( 'error', __( 'Nothing was changed. The password is not correct.', 'towerhound' ) ),
			'password_wait'      => array( 'error', __( 'Nothing was changed. There were too many wrong passwords. Try again in 15 minutes.', 'towerhound' ) ),
		);
	}

	/**
	 * Messages about the connection to TowerHound.
	 *
	 * @return array[]
	 */
	private static function connect_messages() {
		return array(
			'statistics_on'           => array( 'ok', __( 'Thank you. This site reports blocked attacks from now on. You can switch it off under Settings.', 'towerhound' ) ),
			'statistics_off'          => array( 'ok', __( 'This site does not report blocked attacks.', 'towerhound' ) ),
			'connect_sent'            => array( 'ok', __( 'The email is on its way. Open the link in it to confirm.', 'towerhound' ) ),
			'connected'               => array( 'ok', __( 'This site is connected. Scans can run now.', 'towerhound' ) ),
			'key_changed'             => array( 'ok', __( 'This site uses the other key now.', 'towerhound' ) ),
			'disconnected'            => array( 'ok', __( 'This site is no longer connected. The firewall and login protection go on.', 'towerhound' ) ),
			'disconnected_here'       => array( 'ok', __( 'This site is no longer connected, but TowerHound could not be reached. If it still shows up in your panel, remove it there.', 'towerhound' ) ),
			'connect_cancelled'       => array( 'ok', __( 'Registration cancelled. The link in the email no longer works.', 'towerhound' ) ),
			'connect_waiting'         => array( 'error', __( 'Not confirmed yet. Open the link in the email and press the button on the page that opens. If there is no email, look in the spam folder or send it again.', 'towerhound' ) ),
			'connect_ended'           => array( 'error', __( 'This site is not connected any more. Reload the page to connect it again.', 'towerhound' ) ),
			'connect_terms'           => array( 'error', __( 'Nothing was sent. Please accept the terms of service first.', 'towerhound' ) ),
			'connect_email_invalid'   => array( 'error', __( 'Enter an email address such as name@example.com.', 'towerhound' ) ),
			'connect_key_format'      => array( 'error', __( 'This is not a TowerHound key. It starts with th_lic_ and has 32 letters and digits after that.', 'towerhound' ) ),
			'connect_key_invalid'     => array( 'error', __( 'TowerHound does not know this key. It may have been replaced by a new one. You find your keys in the TowerHound panel.', 'towerhound' ) ),
			'connect_key_unconfirmed' => array( 'error', __( 'This key does not work yet. Open the link in the email that it came with first.', 'towerhound' ) ),
			'connect_key_closed'      => array( 'error', __( 'The TowerHound account of this key is closed or cannot be changed at the moment.', 'towerhound' ) ),
			'connect_key_full'        => array( 'error', __( 'The plan of this key already covers as many sites as it can. Remove a site from it or choose a larger plan in the TowerHound panel.', 'towerhound' ) ),
			'connect_key_other'       => array( 'error', __( 'The key was not changed, because it belongs to another TowerHound account. To move this site there, disconnect it and connect it with that key.', 'towerhound' ) ),
			'connect_key_address'     => array( 'error', __( 'The key was not changed, because this site is not at the address it is registered with. If the site moved, confirm the new address in the TowerHound panel. If it is a copy, separate it on the TowerHound dashboard and connect it as a site of its own.', 'towerhound' ) ),
			'connect_address'         => array( 'error', __( 'TowerHound cannot use the address of this site. Check the site address under Settings, General.', 'towerhound' ) ),
			'connect_limit'           => array( 'error', __( 'There were too many attempts. Try again in an hour.', 'towerhound' ) ),
			'connect_busy'            => array( 'error', __( 'The site is already being connected. Wait a moment and reload the page.', 'towerhound' ) ),
			'connect_clock'           => array( 'error', __( 'TowerHound did not accept the request because the clock of your server is wrong. Ask your host to correct it.', 'towerhound' ) ),
			'connect_unreachable'     => array( 'error', __( 'TowerHound could not be reached. Try again in a few minutes. If this goes on, ask your host whether the server may send requests to api.towerhound.com.', 'towerhound' ) ),
			'connect_failed'          => array( 'error', __( 'The site could not be connected. Try again later.', 'towerhound' ) ),
			'connect_no_crypto'       => array( 'error', __( 'This site cannot be connected, because its server cannot sign requests. Update WordPress to 5.2 or newer, or ask your host to turn on the sodium extension of PHP.', 'towerhound' ) ),
		);
	}

	/**
	 * Runs the action that the current hook stands for and answers the request.
	 */
	public static function handle() {
		$action = str_replace( array( 'admin_post_towerhound_', 'wp_ajax_towerhound_' ), '', current_action() );
		if ( ! in_array( $action, self::CHANGES, true ) ) {
			return;
		}
		list( $tab, $notice, $args ) = call_user_func( array( __CLASS__, $action ) );
		if ( in_array( $action, self::REPORTED, true ) ) {
			Sync::soon();
		}
		if ( isset( self::RECORDED[ $notice ] ) ) {
			Recorder::own_setting( ...self::RECORDED[ $notice ] );
		}
		if ( wp_doing_ajax() ) {
			self::answer( $tab, $notice, $args );
		}
		self::redirect( $tab, $notice, $args );
	}

	/**
	 * AJAX: progress of the running scan. With op=step the request also works on the scan, which keeps it going on
	 * sites that cannot send requests to themselves.
	 */
	public static function ajax_scan() {
		self::ajax_guard();
		$op = isset( $_POST['op'] ) ? sanitize_key( wp_unslash( $_POST['op'] ) ) : ''; // phpcs:ignore WordPress.Security.NonceVerification.Missing -- verified in ajax_guard().

		$scan = 'step' === $op ? ScanRunner::tick( ScanRunner::budget( 8 ) ) : Scans::running();
		$busy = ! empty( $scan['busy'] );
		if ( ! $scan ) {
			$scan = Scans::latest();
		}
		wp_send_json_success( $scan ? Screens\ScanScreen::payload( $scan ) + array( 'busy' => $busy ) : array( 'status' => 'none' ) );
	}

	/**
	 * AJAX: search.
	 */
	public static function ajax_find() {
		self::ajax_guard();
		$query = isset( $_POST['q'] ) && is_string( $_POST['q'] ) ? sanitize_text_field( wp_unslash( $_POST['q'] ) ) : ''; // phpcs:ignore WordPress.Security.NonceVerification.Missing -- verified in ajax_guard().
		wp_send_json_success( Finder::search( substr( $query, 0, 200 ) ) );
	}

	/**
	 * AJAX: requests that arrived since the last call. Each call keeps the recording going.
	 */
	public static function ajax_traffic() {
		self::ajax_guard();
		wp_send_json_success( Screens\TrafficScreen::news( isset( $_POST['after'] ) ? absint( $_POST['after'] ) : 0 ) ); // phpcs:ignore WordPress.Security.NonceVerification.Missing -- verified in ajax_guard().
	}

	/**
	 * AJAX: whether the registration by email was confirmed. The page asks while the registration is on the screen.
	 */
	public static function ajax_connection() {
		self::ajax_guard();
		wp_send_json_success( array( 'state' => Registration::check() ) );
	}

	/**
	 * Saves a settings section.
	 *
	 * @return array See outcome().
	 */
	private static function save_settings() {
		self::guard( 'towerhound_settings' );
		// phpcs:disable WordPress.Security.NonceVerification.Missing -- verified in guard().
		$section = isset( $_POST['section'] ) ? sanitize_key( wp_unslash( $_POST['section'] ) ) : '';
		$text    = function ( $key ) {
			return isset( $_POST[ $key ] ) && is_string( $_POST[ $key ] ) ? sanitize_textarea_field( wp_unslash( $_POST[ $key ] ) ) : '';
		};
		$checked = function ( $key ) {
			return ! empty( $_POST[ $key ] );
		};
		// phpcs:enable WordPress.Security.NonceVerification.Missing

		if ( 'firewall' === $section ) {
			$source = $text( 'ip_source' );
			$list   = $text( 'allowlist_ips' );
			$before = Settings::blocked_countries();
			if ( $checked( 'add_my_address' ) ) {
				$list .= "\n" . Ip::client( $source ); // The button works without JavaScript as well.
			}
			Settings::update(
				array(
					'firewall_enabled'      => $checked( 'firewall_enabled' ),
					'firewall_log_only'     => $checked( 'firewall_log_only' ),
					'ip_list_enabled'       => $checked( 'ip_list_enabled' ),
					'country_scope'         => $text( 'country_scope' ),
					'rate_limit_enabled'    => $checked( 'rate_limit_enabled' ),
					'rate_limit_requests'   => $text( 'rate_limit_requests' ),
					'rate_limit_minutes'    => $text( 'rate_limit_minutes' ),
					'login_guard_enabled'   => $checked( 'login_guard_enabled' ),
					'login_max_attempts'    => $text( 'login_max_attempts' ),
					'login_window_minutes'  => $text( 'login_window_minutes' ),
					'login_lockout_minutes' => $text( 'login_lockout_minutes' ),
					'ip_source'             => $source,
					'allowlist_ips'         => $list,
					'log_retention_days'    => $text( 'log_retention_days' ),
				)
			);
			IpUpdates::run(); // Asks only when the list is on and not up to date.
			$countries = isset( $_POST['countries'] ) && is_array( $_POST['countries'] ) ? array_map( 'sanitize_text_field', wp_unslash( $_POST['countries'] ) ) : array(); // phpcs:ignore WordPress.Security.NonceVerification.Missing -- verified in guard().
			return self::outcome( 'firewall', self::save_countries( $countries, $before, $text( 'own_country' ) ), array( 'view' => 'settings' ) );
		}
		if ( 'tweaks' === $section ) {
			$values = array();
			foreach ( Settings::TWEAKS as $name ) {
				if ( '' === Tweaks::fixed( $name ) ) { // Otherwise there is no switch in the form.
					$values[ 'tweak_' . $name ] = $checked( 'tweak_' . $name );
				}
			}
			Settings::update( $values );
			return self::outcome( 'tweaks', 'saved' );
		}
		if ( 'scan' === $section ) {
			// Saving another setting is no answer to a question that was not decided yet.
			$attacks = '' === Settings::get( 'attack_statistics' ) ? '' : AttackReports::OFF;
			$attacks = $checked( 'attack_statistics' ) ? AttackReports::ON : $attacks;
			Settings::update(
				array(
					'scan_schedule'          => $checked( 'scan_daily' ) ? 'daily' : 'off',
					'scan_exclude'           => $text( 'scan_exclude' ),
					'scan_max_file_mb'       => $text( 'scan_max_file_mb' ),
					'keep_data_on_uninstall' => $checked( 'keep_data_on_uninstall' ),
					'attack_statistics'      => $attacks,
				)
			);
		}
		return self::outcome( 'settings', 'saved' );
	}

	/**
	 * Stores which countries are blocked. The country that the administrator is in right now is left out until they say that they
	 * mean it. That is only known once the data is there, so it comes first.
	 *
	 * @param string[] $countries Selected countries.
	 * @param array    $before    What was blocked before, see Settings::blocked_countries().
	 * @param string   $confirmed Country that the administrator confirmed.
	 * @return string Notice, see messages().
	 */
	private static function save_countries( array $countries, array $before, $confirmed ) {
		CountryUpdates::run(); // Asks only when countries are blocked and the data is not up to date.
		$ip         = Ip::client( (string) Settings::get( 'ip_source' ) );
		$own        = CountryList::code_of( CountryList::file(), $ip );
		$was_on     = '' !== $before['scope'] && in_array( $own, $before['countries'], true );
		$is_allowed = Ip::in_ranges( $ip, (array) Settings::get( 'allowlist_ips' ) );
		$is_safe    = '' === $own || $own === $confirmed || $was_on || ! in_array( $own, $countries, true ) || $is_allowed;
		Settings::update( array( 'country_list' => $is_safe ? $countries : array_diff( $countries, array( $own ) ) ) );
		if ( ! $is_safe ) {
			return 'country_left_out';
		}
		$head = CountryList::head();
		return '' === Settings::blocked_countries()['scope'] || $is_allowed || ( $head && CountryList::is_recent( $head ) ) ? 'saved' : 'country_unknown';
	}

	/**
	 * Saves which roles need two-factor login.
	 *
	 * @return array See outcome().
	 */
	private static function two_factor_roles() {
		self::guard( 'towerhound_two_factor' );
		$roles = isset( $_POST['roles'] ) && is_array( $_POST['roles'] ) ? array_map( 'sanitize_text_field', wp_unslash( $_POST['roles'] ) ) : array(); // phpcs:ignore WordPress.Security.NonceVerification.Missing -- verified in guard().
		$roles = array_values( array_intersect( array_map( 'strval', array_keys( Screens\TwoFactorScreen::choices() ) ), $roles ) );
		$args  = array( 'view' => Screens\TwoFactorScreen::VIEW );
		$user  = wp_get_current_user();
		if ( 0 === TwoFactor::since( $user->ID ) && TwoFactor::is_required( $user, $roles ) ) {
			return self::outcome( 'firewall', 'two_factor_own', $args );
		}
		Settings::update( array( 'two_factor_roles' => $roles ) );
		return self::outcome( 'firewall', $roles ? 'two_factor_saved' : 'saved', $args );
	}

	/**
	 * Takes the second factor from an account whose user cannot log in any more.
	 *
	 * @return array See outcome().
	 */
	private static function two_factor_reset() {
		$id = self::posted_id();
		self::guard( 'towerhound_two_factor_reset_' . $id );
		$args    = array( 'view' => Screens\TwoFactorScreen::VIEW );
		$problem = Confirm::check();
		if ( '' !== $problem ) {
			return self::outcome( 'firewall', $problem, $args );
		}
		if ( 0 === TwoFactor::since( $id ) ) {
			return self::outcome( 'firewall', 'two_factor_missing', $args );
		}
		TwoFactor::reset( $id );
		return self::outcome( 'firewall', 'two_factor_reset', $args );
	}

	/**
	 * Ignores or restores a finding.
	 *
	 * @return array See outcome().
	 */
	private static function finding_status() {
		$id = self::posted_id();
		self::guard( 'towerhound_finding_' . $id );
		$status = isset( $_POST['status'] ) ? sanitize_key( wp_unslash( $_POST['status'] ) ) : ''; // phpcs:ignore WordPress.Security.NonceVerification.Missing -- verified in guard().
		$row    = Findings::get( $id );
		if ( ! $row || ! Findings::set_status( $id, $status ) ) {
			return self::outcome( 'findings', 'finding_missing', self::list_args() );
		}
		return self::outcome( 'findings', 'ignored' === $status ? 'ignored' : 'restored', self::list_args( true ) );
	}

	/**
	 * Sets the warning about a vulnerable version aside or brings it back.
	 *
	 * @return array See outcome().
	 */
	private static function ignore_vulnerability() {
		self::guard( 'towerhound_vulnerability' );
		// phpcs:disable WordPress.Security.NonceVerification.Missing -- verified in guard().
		$key    = isset( $_POST['key'] ) && is_string( $_POST['key'] ) ? rawurldecode( wp_unslash( $_POST['key'] ) ) : ''; // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- only compared with the known keys.
		$ignore = ! empty( $_POST['ignore'] );
		// phpcs:enable WordPress.Security.NonceVerification.Missing
		$args = array(
			'view'   => Screens\VulnerabilitiesScreen::VIEW,
			'status' => $ignore ? '' : 'ignored',
		);
		return self::outcome( 'findings', Warnings::set_ignored( $key, $ignore ), $args );
	}

	/**
	 * Checks the file of a finding again.
	 *
	 * @return array See outcome().
	 */
	private static function recheck() {
		$id = self::posted_id();
		self::guard( 'towerhound_finding_' . $id );
		$row = Findings::get( $id );
		if ( ! $row ) {
			return self::outcome( 'findings', 'finding_missing', self::list_args() );
		}
		$result = ScanRunner::recheck( $row );
		$args   = 'resolved' === $result ? self::list_args( true ) : array( 'finding' => $id ) + self::list_args();
		return self::outcome( 'findings', 'recheck_' . $result, $args );
	}

	/**
	 * Starts a scan.
	 *
	 * @return array See outcome().
	 */
	private static function scan_start() {
		self::guard( 'towerhound_scan_start' );
		ScanRunner::expire_stale();
		$was_running = null !== Scans::running();
		if ( ! ScanRunner::start( 'manual' ) ) {
			return self::outcome( 'dashboard', 'scan_no_key' );
		}
		// Without JavaScript the browser goes to the progress of the scan, which needs no further message.
		return self::outcome( 'findings', $was_running ? 'scan_running' : ( wp_doing_ajax() ? 'scan_started' : '' ) );
	}

	/**
	 * Stops the running scan.
	 *
	 * @return array See outcome().
	 */
	private static function scan_cancel() {
		self::guard( 'towerhound_scan_cancel' );
		return self::outcome( 'findings', ScanRunner::cancel() ? 'scan_cancel' : 'scan_over' );
	}

	/**
	 * Adds the address of a blocked request to the allowlist.
	 *
	 * @return array See outcome().
	 */
	private static function allow_ip() {
		$ip = self::posted_ip();
		self::guard( 'towerhound_allow_' . $ip );
		return self::outcome( 'firewall', Settings::allow_ip( $ip ) ? 'ip_allowed' : 'ip_failed' );
	}

	/**
	 * Blocks an address or range.
	 *
	 * @return array See outcome().
	 */
	private static function block_ip() {
		self::guard( 'towerhound_block_ip' );
		$range = Ip::normalize_range( self::posted_ip() );
		$code  = Blocks::refusal( $range, Ip::client( (string) Settings::get( 'ip_source' ) ), Ip::own(), (array) Settings::get( 'allowlist_ips' ) );
		if ( '' === $code ) {
			$code = Blocks::add( $range, isset( $_POST['duration'] ) ? sanitize_key( wp_unslash( $_POST['duration'] ) ) : '' ); // phpcs:ignore WordPress.Security.NonceVerification.Missing -- verified in guard().
		}
		return self::outcome( 'firewall', $code, self::view_args() );
	}

	/**
	 * Removes a block.
	 *
	 * @return array See outcome().
	 */
	private static function unblock_ip() {
		$range = self::posted_ip();
		self::guard( 'towerhound_unblock_' . $range );
		return self::outcome( 'firewall', Blocks::remove( $range ), self::view_args() );
	}

	/**
	 * Makes an exception from a log entry. Rule, path and field come from the log, not from the browser.
	 *
	 * @return array See outcome().
	 */
	private static function add_exception() {
		$id = self::posted_id();
		self::guard( 'towerhound_add_exception_' . $id );
		$row  = Log::get( $id );
		$item = $row ? Exceptions::from_entry( $row ) : null;
		return self::outcome( 'firewall', $item ? Exceptions::add( $item ) : 'exception_unclear' );
	}

	/**
	 * Removes an exception.
	 *
	 * @return array See outcome().
	 */
	private static function remove_exception() {
		$key = isset( $_POST['key'] ) && is_string( $_POST['key'] ) ? sanitize_key( wp_unslash( $_POST['key'] ) ) : ''; // phpcs:ignore WordPress.Security.NonceVerification.Missing -- part of the nonce action that is verified next.
		self::guard( 'towerhound_remove_exception_' . $key );
		return self::outcome( 'firewall', Exceptions::remove( $key ), wp_doing_ajax() ? array() : array( 'view' => 'exceptions' ) );
	}

	/**
	 * Switches the firewall on for PHP files that do not load WordPress.
	 *
	 * @return array See outcome().
	 */
	private static function early_on() {
		self::guard( 'towerhound_early' );
		$code = Confirm::check();
		return self::outcome( 'firewall', '' === $code ? Setup::switch_on() : $code, array( 'view' => 'settings' ) );
	}

	/**
	 * Switches it off.
	 *
	 * @return array See outcome().
	 */
	private static function early_off() {
		self::guard( 'towerhound_early' );
		return self::outcome( 'firewall', Setup::switch_off(), array( 'view' => 'settings' ) );
	}

	/**
	 * Has the server refuse PHP files in the uploads folder.
	 *
	 * @return array See outcome().
	 */
	private static function uploads_on() {
		self::guard( 'towerhound_uploads' );
		$code = Confirm::check();
		return self::outcome( 'tweaks', '' === $code ? Uploads::switch_on() : $code );
	}

	/**
	 * Takes that back.
	 *
	 * @return array See outcome().
	 */
	private static function uploads_off() {
		self::guard( 'towerhound_uploads' );
		return self::outcome( 'tweaks', Uploads::switch_off() );
	}

	/**
	 * Tests whether the server runs PHP files in the uploads folder.
	 *
	 * @return array See outcome().
	 */
	private static function uploads_check() {
		self::guard( 'towerhound_uploads' );
		return self::outcome( 'tweaks', Uploads::check() );
	}

	/**
	 * View of the firewall tab that a form without JavaScript returns to. admin.js stays where it is.
	 *
	 * @return array
	 */
	private static function view_args() {
		$view = isset( $_POST['from'] ) ? sanitize_key( wp_unslash( $_POST['from'] ) ) : ''; // phpcs:ignore WordPress.Security.NonceVerification.Missing -- called after guard().
		return wp_doing_ajax() ? array() : array( 'view' => $view );
	}

	/**
	 * Clears the firewall log.
	 *
	 * @return array See outcome().
	 */
	private static function clear_log() {
		self::guard( 'towerhound_clear_log' );
		Log::clear();
		return self::outcome( 'firewall', 'log_cleared' );
	}

	/**
	 * Ends a lockout.
	 *
	 * @return array See outcome().
	 */
	private static function unlock() {
		$id = self::posted_id();
		self::guard( 'towerhound_unlock_' . $id );
		LoginGuard::unlock( $id );
		return self::outcome( 'firewall', 'unlocked' );
	}

	/**
	 * Quarantines the file of a finding or replaces it with the original.
	 *
	 * @return array See outcome().
	 */
	private static function fix_file() {
		$id = self::posted_id();
		self::guard( 'towerhound_fix_' . $id );
		$row = Findings::get( $id );
		if ( ! $row || 'resolved' === $row['status'] ) {
			return self::outcome( 'findings', 'finding_missing', self::list_args() );
		}
		$code = Confirm::check();
		if ( '' === $code ) {
			$kind = isset( $_POST['kind'] ) && Repairs::REPLACE === $_POST['kind'] ? Repairs::REPLACE : Repairs::QUARANTINE; // phpcs:ignore WordPress.Security.NonceVerification.Missing -- verified in guard().
			$code = Repairs::fix( $id, $kind, get_current_user_id() );
		}
		if ( in_array( $code, array( 'file_quarantined', 'file_replaced', 'finding_missing' ), true ) ) {
			return self::outcome( 'findings', $code, self::list_args( true ) );
		}
		$args = array(
			'finding' => $id,
			'do'      => 'fix',
		);
		return self::outcome( 'findings', $code, $args + self::list_args() );
	}

	/**
	 * Puts a quarantined or replaced file back.
	 *
	 * @return array See outcome().
	 */
	private static function restore_file() {
		$id = self::posted_id();
		self::guard( 'towerhound_restore_' . $id );
		$code = Confirm::check();
		if ( '' === $code ) {
			$code = Repairs::restore( $id );
		}
		$is_done = in_array( $code, array( 'file_restored', 'restored_unchecked' ), true );
		$args    = array(
			'view' => 'quarantine',
			'item' => $is_done ? '' : $id,
		);
		return self::outcome( 'findings', $code, $args );
	}

	/**
	 * Registers the site by email.
	 *
	 * @return array See outcome().
	 */
	private static function connect_email() {
		self::guard( 'towerhound_connect' );
		// phpcs:disable WordPress.Security.NonceVerification.Missing -- verified in guard().
		if ( empty( $_POST['terms'] ) ) {
			return self::outcome( 'dashboard', 'connect_terms' );
		}
		$email = isset( $_POST['email'] ) && is_string( $_POST['email'] ) ? sanitize_text_field( wp_unslash( $_POST['email'] ) ) : '';
		// phpcs:enable WordPress.Security.NonceVerification.Missing
		$state = Connection::get();
		// Sending the same email again changes nothing about who owns the site.
		$is_repeated = Connection::PENDING === $state['state'] && '' !== $email && $state['email'] === $email;
		$code        = $is_repeated ? '' : Confirm::check();
		return self::outcome( 'dashboard', '' === $code ? self::connected( Registration::with_email( $email ) ) : $code );
	}

	/**
	 * Registers the site with a key.
	 *
	 * @return array See outcome().
	 */
	private static function connect_key() {
		self::guard( 'towerhound_connect' );
		$code = Confirm::check();
		return self::outcome( 'dashboard', '' === $code ? self::connected( Registration::with_key( self::posted_key() ) ) : $code );
	}

	/**
	 * Stores the choice about the attack statistics that was sent with the connect form, if the connection worked. The form that sends
	 * the email again has no such field, and then the choice stays.
	 *
	 * @param string $code What came of the connection.
	 * @return string The same.
	 */
	private static function connected( $code ) {
		// phpcs:disable WordPress.Security.NonceVerification.Missing -- called after guard().
		if ( in_array( $code, array( 'connected', 'connect_sent' ), true ) && ! empty( $_POST['asked_statistics'] ) ) {
			Settings::update( array( 'attack_statistics' => empty( $_POST['attack_statistics'] ) ? AttackReports::OFF : AttackReports::ON ) );
		}
		// phpcs:enable WordPress.Security.NonceVerification.Missing
		return $code;
	}

	/**
	 * Stores the answer to the question about the attack statistics on a site that is connected already.
	 *
	 * @return array See outcome().
	 */
	private static function attack_statistics() {
		self::guard( 'towerhound_connect' );
		$is_on = isset( $_POST['choice'] ) && AttackReports::ON === $_POST['choice']; // phpcs:ignore WordPress.Security.NonceVerification.Missing -- verified in guard().
		Settings::update( array( 'attack_statistics' => $is_on ? AttackReports::ON : AttackReports::OFF ) );
		return self::outcome( 'dashboard', $is_on ? 'statistics_on' : 'statistics_off' );
	}

	/**
	 * Asks whether the registration was confirmed.
	 *
	 * @return array See outcome().
	 */
	private static function connect_check() {
		self::guard( 'towerhound_connect' );
		$codes = array(
			Connection::ACTIVE  => 'connected',
			Connection::PENDING => 'connect_waiting',
			Connection::NONE    => 'connect_ended',
		);
		return self::outcome( 'dashboard', $codes[ Registration::check() ] );
	}

	/**
	 * Moves the site to another key. This needs no password: TowerHound accepts only keys of the same account.
	 *
	 * @return array See outcome().
	 */
	private static function change_key() {
		self::guard( 'towerhound_connect' );
		return self::outcome( 'settings', Registration::change_key( self::posted_key() ) );
	}

	/**
	 * Ends the connection, or cancels a registration that waits for the email to be confirmed.
	 *
	 * @return array See outcome().
	 */
	private static function disconnect() {
		self::guard( 'towerhound_connect' );
		$was_pending = Connection::PENDING === Connection::get()['state'];
		$code        = $was_pending ? '' : Confirm::check();
		if ( '' !== $code ) {
			return self::outcome( Connection::is_elsewhere() ? 'dashboard' : 'settings', $code );
		}
		ScanRunner::cancel();
		$code = Registration::disconnect();
		return self::outcome( 'dashboard', $was_pending ? 'connect_cancelled' : $code );
	}

	/**
	 * License key sent with an action.
	 *
	 * @return string
	 */
	private static function posted_key() {
		return isset( $_POST['key'] ) && is_string( $_POST['key'] ) ? sanitize_text_field( wp_unslash( $_POST['key'] ) ) : ''; // phpcs:ignore WordPress.Security.NonceVerification.Missing -- called after guard().
	}

	/**
	 * Row ID sent with an action.
	 *
	 * @return int
	 */
	private static function posted_id() {
		return isset( $_POST['id'] ) ? absint( $_POST['id'] ) : 0; // phpcs:ignore WordPress.Security.NonceVerification.Missing -- part of the nonce action that is verified next.
	}

	/**
	 * Address or range sent with an action.
	 *
	 * @return string
	 */
	private static function posted_ip() {
		return isset( $_POST['ip'] ) && is_string( $_POST['ip'] ) ? sanitize_text_field( wp_unslash( $_POST['ip'] ) ) : ''; // phpcs:ignore WordPress.Security.NonceVerification.Missing -- part of the nonce action, or read after guard().
	}

	/**
	 * Filters of the findings list that the action was started from.
	 *
	 * @param bool $move_on Whether to select the next finding of the list.
	 * @return array
	 */
	private static function list_args( $move_on = false ) {
		$args = array( 'view' => 'list' );
		foreach ( array( 'list_status', 'severity', 's', 'show' ) as $name ) {
			$args[ 'list_status' === $name ? 'status' : $name ] = isset( $_POST[ $name ] ) && is_string( $_POST[ $name ] ) ? sanitize_text_field( wp_unslash( $_POST[ $name ] ) ) : ''; // phpcs:ignore WordPress.Security.NonceVerification.Missing -- called after guard().
		}
		if ( $move_on && ! empty( $_POST['next'] ) ) { // phpcs:ignore WordPress.Security.NonceVerification.Missing -- called after guard().
			$args['finding'] = absint( $_POST['next'] ); // phpcs:ignore WordPress.Security.NonceVerification.Missing -- called after guard().
		}
		return $args;
	}

	/**
	 * Checks capability and nonce of an action that changes something; stops the request otherwise.
	 *
	 * @param string $action Nonce action.
	 */
	private static function guard( $action ) {
		$denied = __( 'You do not have permission to do this.', 'towerhound' );
		if ( wp_doing_ajax() ) {
			if ( ! current_user_can( Network::capability() ) ) {
				wp_send_json_error( array( 'message' => $denied ), 403 );
			}
			if ( ! check_ajax_referer( $action, '_wpnonce', false ) ) {
				wp_send_json_error( array( 'message' => __( 'This page has been open for too long, so nothing was changed. Reload the page and try again.', 'towerhound' ) ), 403 );
			}
			Traffic::skip();
			return;
		}
		if ( ! current_user_can( Network::capability() ) ) {
			wp_die( esc_html( $denied ), 403 );
		}
		check_admin_referer( $action );
		Traffic::skip();
	}

	/**
	 * Checks capability and nonce of an AJAX action; stops the request otherwise.
	 */
	private static function ajax_guard() {
		check_ajax_referer( self::AJAX_NONCE, 'nonce' );
		if ( ! current_user_can( Network::capability() ) ) {
			wp_send_json_error( array( 'message' => __( 'You do not have permission to do this.', 'towerhound' ) ), 403 );
		}
		Traffic::skip();
	}

	/**
	 * Result of an action.
	 *
	 * @param string $tab    Tab that shows the result.
	 * @param string $notice Notice code, empty for none.
	 * @param array  $args   Extra query args of the tab.
	 * @return array {tab, notice code, query args}
	 */
	private static function outcome( $tab, $notice, array $args = array() ) {
		return array( $tab, $notice, $args );
	}

	/**
	 * Tells admin.js how the action went and ends the request.
	 *
	 * @param string $tab    Tab.
	 * @param string $notice Notice code.
	 * @param array  $args   Extra query args. Without any, the page stays at the address it has.
	 */
	private static function answer( $tab, $notice, array $args ) {
		$messages            = self::messages();
		list( $tone, $text ) = $messages[ $notice ];
		if ( 'error' === $tone ) {
			wp_send_json_error( array( 'message' => $text ) );
		}
		wp_send_json_success(
			array(
				'message' => $text,
				'tone'    => 'ok' === $tone ? 'ok' : 'error',
				'url'     => $args ? AdminPage::url( $tab, $args ) : '',
			)
		);
	}

	/**
	 * Redirects to a tab with a notice and ends the request.
	 *
	 * @param string $tab    Tab.
	 * @param string $notice Notice code, empty for none.
	 * @param array  $args   Extra query args.
	 */
	private static function redirect( $tab, $notice, array $args = array() ) {
		wp_safe_redirect( AdminPage::url( $tab, array_merge( $args, array( 'th_notice' => $notice ) ) ) );
		exit;
	}
}
