<?php
/**
 * Plugin bootstrap.
 *
 * @package TowerHound
 */

namespace TowerHound;

use TowerHound\Activity\Journal;
use TowerHound\Activity\Logins;
use TowerHound\Activity\Recorder;
use TowerHound\Admin\AdminPage;
use TowerHound\Admin\Screens\TwoFactorScreen;
use TowerHound\Cli\Command;
use TowerHound\Connect\Commands;
use TowerHound\Connect\CountryUpdates;
use TowerHound\Connect\IpUpdates;
use TowerHound\Connect\KnownUpdates;
use TowerHound\Connect\PanelTraffic;
use TowerHound\Connect\RuleUpdates;
use TowerHound\Connect\Sync;
use TowerHound\Connect\Wake;
use TowerHound\Early\Setup;
use TowerHound\Firewall\AdminCookie;
use TowerHound\Firewall\Blocks;
use TowerHound\Firewall\Firewall;
use TowerHound\Firewall\Log;
use TowerHound\Firewall\RateLimit;
use TowerHound\Firewall\Traffic;
use TowerHound\Login\LoginGuard;
use TowerHound\Login\TwoFactorGate;
use TowerHound\Repair\Probe;
use TowerHound\Recovery\Keys;
use TowerHound\Repair\Repairs;
use TowerHound\Scanner\Findings;
use TowerHound\Scanner\ScanRunner;
use TowerHound\Scanner\Scans;
use TowerHound\Support\Network;
use TowerHound\Support\Options;
use TowerHound\Support\Schedule;
use TowerHound\Support\Schema;
use TowerHound\Support\Settings;
use TowerHound\Tweaks\Tweaks;
use TowerHound\Tweaks\Uploads;
use TowerHound\Update\Updater;
use TowerHound\Vulnerabilities\Warnings;

defined( 'ABSPATH' ) || exit;

/**
 * Registers hooks. Only what the current request needs is loaded.
 */
final class Plugin {

	const DAILY_HOOK = 'towerhound_daily';

	/**
	 * Days that scans, file changes and resolved findings are kept.
	 */
	const SCAN_RETENTION_DAYS = 90;

	/**
	 * Hooks the plugin into WordPress.
	 */
	public static function boot() {
		// Tables must exist before the firewall can log; this is one autoloaded option compare per request.
		Schema::maybe_upgrade();

		$boot = Settings::boot();
		Traffic::register();
		Firewall::register( $boot['firewall'], $boot['rate_limit'] > 0, 'login' === $boot['country'] );
		if ( $boot['ip_list'] || '' !== $boot['country'] ) {
			AdminCookie::register();
		}
		Setup::register();
		Tweaks::register( $boot['tweaks'] );
		if ( $boot['login'] ) {
			LoginGuard::register();
		}
		TwoFactorGate::register();
		Logins::register();
		Recorder::register();
		if ( is_admin() ) {
			TwoFactorScreen::register();
		}

		Warnings::register();
		if ( class_exists( Updater::class ) ) { // Not in the build for the WordPress.org directory.
			Updater::register();
		}
		PanelTraffic::register();
		if ( Network::is_main_site() ) {
			self::boot_management();
		}
		if ( defined( 'WP_CLI' ) && WP_CLI ) {
			\WP_CLI::add_command(
				'towerhound',
				Command::class,
				array(
					'before_invoke' => function () {
						if ( ! Network::is_main_site() ) {
							switch_to_blog( Network::main_site() ); // Until the command ends.
						}
					},
				)
			);
		}
	}

	/**
	 * Everything that manages TowerHound or works for it: scheduled events, scans, the panel and the admin page. In a network that
	 * is up to the main site. The other sites do not have any of it.
	 */
	private static function boot_management() {
		add_action( self::DAILY_HOOK, array( __CLASS__, 'daily' ) );
		add_action( ScanRunner::CRON_HOOK, array( ScanRunner::class, 'cron_tick' ) );
		// Sent by the site to itself without a login and authorized by a token, see ScanRunner::dispatch().
		add_action( 'wp_ajax_' . ScanRunner::LOOPBACK, array( ScanRunner::class, 'loopback' ) );
		add_action( 'wp_ajax_nopriv_' . ScanRunner::LOOPBACK, array( ScanRunner::class, 'loopback' ) );
		add_action( 'wp_ajax_nopriv_' . Probe::ACTION, array( Probe::class, 'answer' ) );
		add_action( Sync::HOOK, array( Sync::class, 'cron' ) );
		Wake::register();

		if ( is_admin() ) {
			AdminPage::register();
		}
	}

	/**
	 * Activation: tables, settings, schedules.
	 */
	public static function activate() {
		Options::adopt();
		Schema::install();
		Options::add( Settings::OPTION, Settings::defaults(), false );
		Settings::flush_cache();
		Settings::sync_boot();
		if ( ! Schedule::next( self::DAILY_HOOK ) ) {
			Schedule::repeat( time() + HOUR_IN_SECONDS, 'daily', self::DAILY_HOOK );
		}
		Sync::maintain();
	}

	/**
	 * Deactivation: schedules, locks, recorded traffic, request counts and the settings of the web server are removed, other data and the connection stay.
	 */
	public static function deactivate() {
		Schedule::clear( self::DAILY_HOOK );
		Schedule::clear( ScanRunner::CRON_HOOK );
		Schedule::clear( Sync::HOOK );
		remove_action( 'deactivated_plugin', array( Warnings::class, 'expire' ), 20 ); // It would plan the next one.
		Schedule::clear( PanelTraffic::HOOK );
		ScanRunner::unlock();
		Traffic::clear();
		RateLimit::clear();
		Setup::deactivate();
		Uploads::remove();
		Keys::settle();
	}

	/**
	 * Daily maintenance: retention, then the scheduled scan. The scan only starts on a connected site.
	 */
	public static function daily() {
		$now       = time();
		$log_days  = (int) Settings::get( 'log_retention_days' );
		$scan_keep = $now - self::SCAN_RETENTION_DAYS * DAY_IN_SECONDS;

		Log::prune( $now - $log_days * DAY_IN_SECONDS );
		LoginGuard::prune( $now - $log_days * DAY_IN_SECONDS );
		Journal::prune( $now - $log_days * DAY_IN_SECONDS );
		Blocks::prune();
		Traffic::prune();
		RateLimit::prune( PHP_INT_MAX );
		Repairs::settle();
		Keys::settle();
		Setup::maintain();
		Uploads::maintain();
		Scans::prune( $scan_keep );
		Findings::prune_resolved( $scan_keep );
		Commands::prune();
		Sync::maintain();

		RuleUpdates::run();
		KnownUpdates::run();
		IpUpdates::run();
		CountryUpdates::run();
		Warnings::refresh();
		if ( 'daily' === Settings::get( 'scan_schedule' ) ) {
			ScanRunner::start( 'scheduled' );
		}
	}
}
