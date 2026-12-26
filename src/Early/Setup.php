<?php
/**
 * Switches the firewall for PHP files that do not load WordPress on and off.
 *
 * @package TowerHound
 */

namespace TowerHound\Early;

use TowerHound\Connect\Wake;
use TowerHound\Repair\Probe;
use TowerHound\Repair\Repairs;
use TowerHound\Repair\SafeFile;
use TowerHound\Support\Paths;

defined( 'ABSPATH' ) || exit;

// phpcs:disable WordPress.WP.AlternativeFunctions -- WP_Filesystem may ask for FTP credentials and has no atomic replacement.
// phpcs:disable WordPress.PHP.NoSilencedErrors -- every result is checked.

/**
 * The server is told to run a small file, the loader, before every PHP file of the site. That is the only setting of TowerHound
 * that can bring down the whole site, so nothing is done without a way back:
 *
 * - The setting is tried in a new folder first, where nobody else notices when the server does not accept it.
 * - After it is made for the whole site, the site is opened. If anything is worse than before, the setting goes again. The
 *   same happens when PHP stops half way.
 * - The setting goes before the loader does. PHP remembers .user.ini files for some minutes and stops with an error when the
 *   file that they name is missing, so the loader stays for at least that long. Without the plugin it does nothing.
 *
 * All methods that change something answer with a notice code of Admin\Actions::messages().
 */
final class Setup {

	/** Autoloaded option {mode: a constant of Server or empty; basis and retry: see Snapshot::register(); trying: time at which it was switched on, 0 when that is over}. */
	const OPTION = 'towerhound_early';

	/** Time at which the loader may go. 0 when somebody has to delete it by hand. */
	const LEFT = 'towerhound_early_left';

	/** Moves log entries, hourly. */
	const MOVE_HOOK = 'towerhound_early_move';

	/** Deletes the loader, once. */
	const CLEAN_HOOK = 'towerhound_early_clean';

	/** Start of the name of a folder in which the setting is tried. */
	const CHECK = 'towerhound-check-';

	/** Seconds after which switching it on counts as interrupted. */
	const TIMEOUT = 600;

	/** Seconds after which no request that was there before a change of .htaccess is still about to start. */
	const HTACCESS_SECONDS = 60;

	/**
	 * Whether switching it on has to be taken back: 0 for no, 1 for the files that nothing calls, 2 for the setting as well.
	 *
	 * @var int
	 */
	private static $undo = 0;

	/**
	 * Folder in which the setting is being tried, empty when there is none.
	 *
	 * @var string
	 */
	private static $trial = '';

	/**
	 * Creates the option when it does not exist, see Blocks::install().
	 */
	public static function install() {
		add_option( self::OPTION, array(), '', true );
	}

	/**
	 * Registers the hooks. When the mode is off this only looks at an autoloaded option.
	 */
	public static function register() {
		add_action( self::MOVE_HOOK, array( __CLASS__, 'collect' ) );
		add_action( self::CLEAN_HOOK, array( __CLASS__, 'clean' ) );
		$state = self::state();
		if ( '' !== $state['mode'] ) {
			Passes::register();
			Snapshot::register( $state );
		}
	}

	/**
	 * What is stored.
	 *
	 * @return array See OPTION.
	 */
	public static function state() {
		$state = get_option( self::OPTION, array() );
		return array_merge(
			array(
				'mode'   => '',
				'basis'  => '',
				'retry'  => 0,
				'trying' => 0,
			),
			is_array( $state ) ? $state : array()
		);
	}

	/**
	 * Stores the state.
	 *
	 * @param array $state See OPTION.
	 */
	public static function store( array $state ) {
		update_option( self::OPTION, $state, true );
	}

	/**
	 * How the setting is made on this server, see Server::kind().
	 *
	 * @return string
	 */
	public static function kind() {
		$software = isset( $_SERVER['SERVER_SOFTWARE'] ) && is_string( $_SERVER['SERVER_SOFTWARE'] ) ? sanitize_text_field( wp_unslash( $_SERVER['SERVER_SOFTWARE'] ) ) : '';
		return Server::kind( PHP_SAPI, $software, (string) ini_get( 'user_ini.filename' ), PHP_OS );
	}

	/**
	 * Absolute path of the loader.
	 *
	 * @return string
	 */
	public static function loader() {
		return Paths::root() . Server::LOADER;
	}

	/**
	 * Whether the current request ran the loader of this site. PHP-FPM can run that of another site that it works for.
	 *
	 * @return bool
	 */
	public static function is_running() {
		return defined( 'TOWERHOUND_EARLY' ) && realpath( self::loader() ) === TOWERHOUND_EARLY;
	}

	/**
	 * Why the mode cannot be switched on here.
	 *
	 * @return string Notice code, empty when it can.
	 */
	public static function problem() {
		$kind = self::kind();
		if ( '' === $kind ) {
			return 'early_unsupported';
		}
		if ( defined( 'TOWERHOUND_DISABLE_FIREWALL' ) && TOWERHOUND_DISABLE_FIREWALL ) {
			return 'early_disabled';
		}
		if ( defined( 'DISALLOW_FILE_MODS' ) && DISALLOW_FILE_MODS ) {
			return 'file_mods';
		}
		if ( ! Server::is_plain( self::loader() ) ) {
			return 'early_path';
		}
		$set = (string) ini_get( 'auto_prepend_file' );
		if ( '' !== $set && 'none' !== $set && Server::LOADER !== basename( $set ) ) {
			return 'early_taken';
		}
		foreach ( self::files() as $file ) {
			if ( Server::is_taken( (string) @file_get_contents( $file ) ) ) {
				return 'early_taken';
			}
		}
		$loader = self::loader();
		if ( file_exists( $loader ) && ! self::is_ours( $loader ) ) {
			return 'early_name';
		}
		foreach ( Server::MANUAL === $kind ? array( $loader ) : array( $loader, self::file_of( $kind ) ) as $file ) {
			if ( '' !== SafeFile::problem( Paths::rel( $file ), false ) || ( file_exists( $file ) && ! is_writable( $file ) ) ) {
				return 'early_files';
			}
		}
		return '';
	}

	/**
	 * Switches the mode on.
	 *
	 * @return string Notice code.
	 */
	public static function switch_on() {
		$problem = self::problem();
		if ( '' !== $problem ) {
			return $problem;
		}
		register_shutdown_function( array( __CLASS__, 'undo' ) ); // Does nothing unless PHP stops before the end.
		return Repairs::alone(
			function () {
				return self::begin( self::kind() );
			}
		);
	}

	/**
	 * Switches the mode on unless it is on, and takes everything back when that fails. No other request does the same meanwhile.
	 *
	 * @param string $kind See kind().
	 * @return string Notice code.
	 */
	private static function begin( $kind ) {
		self::forget();
		$state = self::state();
		if ( '' !== $state['mode'] ) {
			if ( ! $state['trying'] ) {
				return 'early_already';
			}
			self::take_out( true ); // Whoever began this holds the lock no more, so it was stopped half way.
		}
		try {
			return self::switch_on_now( $kind );
		} finally {
			self::undo();
		}
	}

	/**
	 * Has the options read again. Another request may have changed them while this one waited.
	 */
	private static function forget() {
		foreach ( array( 'alloptions', 'notoptions', self::OPTION, self::LEFT ) as $name ) {
			wp_cache_delete( $name, 'options' );
		}
	}

	/**
	 * See switch_on().
	 *
	 * @param string $kind See kind().
	 * @return string Notice code.
	 */
	private static function switch_on_now( $kind ) {
		$before = Probe::run();
		if ( null === $before ) {
			return 'fix_unchecked';
		}
		ignore_user_abort( true );
		if ( function_exists( 'set_time_limit' ) ) {
			@set_time_limit( 300 ); // phpcs:ignore Squiz.PHP.DiscouragedFunctions.Discouraged -- being stopped half way would be worse.
		}
		$is_manual = Server::MANUAL === $kind;
		if ( file_exists( self::loader() ) && false === get_option( self::LEFT ) ) {
			// Nobody knows since when, for example after the plugin was deleted and installed again. PHP may still call it.
			update_option( self::LEFT, $is_manual ? 0 : time() + self::wait( $kind ), false );
		}
		self::$undo = 1;
		self::store(
			array(
				'mode'   => $kind,
				'trying' => $is_manual ? 0 : time(),
			) + self::state()
		);
		Passes::grant();
		if ( ! Snapshot::write() || ! self::put_loader() ) {
			return 'early_files';
		}
		if ( ! $is_manual ) {
			$code = self::set( $kind, $before );
			if ( '' !== $code ) {
				return $code;
			}
		}
		self::store(
			array(
				'trying' => 0,
				'basis'  => Snapshot::basis(),
				'retry'  => 0,
			) + self::state()
		);
		self::$undo = 0;
		delete_option( self::LEFT );
		wp_clear_scheduled_hook( self::CLEAN_HOOK );
		self::schedule();
		return $is_manual ? 'early_manual' : 'early_on';
	}

	/**
	 * Tries the setting in a folder of its own, makes it for the whole site and looks at the site.
	 *
	 * @param string $kind   HTACCESS or INI of Server.
	 * @param int[]  $before State of the site, see Probe::run().
	 * @return string Notice code, empty when everything is as it should be.
	 */
	private static function set( $kind, array $before ) {
		$with_wordpress = '' !== self::trial( '', true )['answer']; // A plugin may send every visitor somewhere else.
		$trial          = self::trial( $kind, false );
		if ( 'on' !== $trial['answer'] ) {
			return 'off' === $trial['answer'] ? 'early_ignored' : ( $trial['status'] >= 500 ? 'early_refused' : 'early_unchecked' );
		}
		self::$undo = 2;
		$file       = self::file_of( $kind );
		$old        = file_exists( $file ) ? @file_get_contents( $file ) : '';
		// Once more, because a request that still deletes the plugin, see uninstall(), may have deleted the loader.
		if ( false === $old || ! self::put_loader() || ! self::put( $file, Server::lines( $kind, self::loader() ) . Server::strip( $old ) ) ) {
			return 'early_files';
		}
		// PHP can still have the old .user.ini of the other folders in mind, but not that of a new one.
		$is_good = 'on' === self::trial( '', $with_wordpress )['answer'] && Probe::still_works( $before );
		return $is_good ? '' : 'early_undone';
	}

	/**
	 * Runs a PHP file in a new folder of the site.
	 *
	 * @param string $kind           Kind of the setting to make in the folder, empty for none.
	 * @param bool   $with_wordpress Whether the file loads WordPress.
	 * @return array {status: of the answer; answer: whether the firewall ran before the file, "on" or "off", empty when the file
	 *               did not get to its end}
	 */
	private static function trial( $kind, $with_wordpress ) {
		$name  = self::CHECK . bin2hex( random_bytes( 8 ) );
		$dir   = Paths::root() . $name;
		$token = bin2hex( random_bytes( 16 ) );
		$code  = "<?php\n\$towerhound = class_exists( 'TowerHound\\Early\\Snapshot', false ) ? 'on' : 'off';\n"
			. ( $with_wordpress ? "require dirname( __DIR__ ) . '/wp-load.php';\n" : '' ) . "echo '{$token} ', \$towerhound;\n";
		$body  = '';
		$error = 0;

		self::$trial = $dir;
		if ( @mkdir( $dir ) && @chmod( $dir, 0755 ) && ( '' === $kind || self::put( $dir . '/' . basename( self::file_of( $kind ) ), Server::lines( $kind, self::loader() ) ) ) && self::put( $dir . '/check.php', $code ) ) {
			$response = Probe::fetch( site_url( '/' . $name . '/check.php' ) );
			$error    = (int) wp_remote_retrieve_response_code( $response );
			$body     = (string) wp_remote_retrieve_body( $response );
		}
		self::remove_trial( $dir );
		self::$trial = '';
		return array(
			'status' => $error,
			'answer' => preg_match( '/' . $token . ' (on|off)/', $body, $found ) ? $found[1] : '',
		);
	}

	/**
	 * Deletes a folder that trial() made.
	 *
	 * @param string $dir Absolute path.
	 */
	private static function remove_trial( $dir ) {
		foreach ( array( 'check.php', '.htaccess', Server::ini_name( (string) ini_get( 'user_ini.filename' ) ) ) as $name ) {
			if ( '' !== $name && is_file( $dir . '/' . $name ) ) {
				@unlink( $dir . '/' . $name );
			}
		}
		@rmdir( $dir );
	}

	/**
	 * Takes back what switch_on() did when it did not get to its end.
	 */
	public static function undo() {
		$level      = self::$undo;
		self::$undo = 0;
		if ( '' !== self::$trial ) {
			self::remove_trial( self::$trial );
			self::$trial = '';
		}
		if ( $level > 0 ) {
			self::take_out( 2 === $level );
		}
	}

	/**
	 * Switches the mode off.
	 *
	 * @return string Notice code.
	 */
	public static function switch_off() {
		return Repairs::alone(
			function () {
				self::forget();
				return self::take_out( true );
			}
		);
	}

	/**
	 * Seconds for which PHP may still call the loader after the setting is gone.
	 *
	 * @param string $kind HTACCESS or INI of Server. Anything else counts as INI.
	 * @return int
	 */
	private static function wait( $kind ) {
		// PHP reads the time only when it starts, so the value here holds for every process.
		return Server::HTACCESS === $kind ? self::HTACCESS_SECONDS : max( 300, (int) ini_get( 'user_ini.cache_ttl' ) ) + self::HTACCESS_SECONDS;
	}

	/**
	 * Removes the setting and everything that belongs to it. The loader stays until nothing can call it any more.
	 *
	 * @param bool $was_set Whether the setting was made for the whole site. It was as well if one of the files has it.
	 * @return string Notice code.
	 */
	private static function take_out( $was_set ) {
		$mode    = self::state()['mode'];
		$is_gone = true;
		foreach ( self::files() as $file ) {
			$old = @file_get_contents( $file );
			$new = Server::strip( (string) $old );
			if ( false === $old || Server::calls_loader( $new ) ) {
				$is_gone = false;
			}
			if ( $new !== (string) $old ) {
				$was_set = true;
				$is_gone = ( '' === $new ? @unlink( $file ) : self::put( $file, $new ) ) && $is_gone;
			}
		}
		self::collect();
		self::store(
			array(
				'mode'   => '',
				'trying' => 0,
				'basis'  => '',
			) + self::state()
		);
		Snapshot::destroy();
		delete_option( Passes::OPTION );
		wp_clear_scheduled_hook( self::MOVE_HOOK );
		$left = get_option( self::LEFT );
		if ( Server::MANUAL === $mode || ( false !== $left && 0 === (int) $left ) ) {
			update_option( self::LEFT, 0, false );
			return self::is_running() ? 'early_off_manual' : 'early_off_file';
		}
		// PHP can still have the setting in mind from the time before this one, which was switched off a moment ago.
		$wait = max( $was_set ? self::wait( $mode ) : 0, (int) $left - time() );
		update_option( self::LEFT, time() + $wait, false );
		if ( ! $is_gone ) {
			return 'early_off_left';
		}
		if ( 0 === $wait ) {
			self::clean();
		} else {
			wp_clear_scheduled_hook( self::CLEAN_HOOK ); // WordPress does not add one that is close to another.
			wp_schedule_single_event( time() + $wait, self::CLEAN_HOOK );
		}
		return 'early_off';
	}

	/**
	 * Deletes the loader when its time has come and nothing calls it.
	 */
	public static function clean() {
		$at = get_option( self::LEFT );
		if ( false === $at || '' !== self::state()['mode'] || 0 === (int) $at || time() < (int) $at ) {
			return;
		}
		if ( self::remove_loader() ) {
			delete_option( self::LEFT );
		}
	}

	/**
	 * Deletes the loader unless something still calls it.
	 *
	 * @param bool $is_tried Whether another request showed that the server does not run it. Otherwise the current one counts.
	 * @return bool Whether it is gone.
	 */
	private static function remove_loader( $is_tried = false ) {
		$loader = self::loader();
		clearstatcache();
		if ( ( ! $is_tried && self::is_running() ) || self::is_called() ) {
			return false;
		}
		return ! file_exists( $loader ) || ( self::is_ours( $loader ) && @unlink( $loader ) );
	}

	/**
	 * Whether a file in the WordPress folder names the loader. One that cannot be read may do so.
	 *
	 * @return bool
	 */
	public static function is_called() {
		foreach ( self::files() as $file ) {
			$content = @file_get_contents( $file );
			if ( false === $content || Server::calls_loader( $content ) ) {
				return true;
			}
		}
		return false;
	}

	/**
	 * Whether PHP may still call the loader, so that no PHP file of the site would run without it.
	 *
	 * @return bool
	 */
	public static function needs_loader() {
		$left = get_option( self::LEFT );
		return '' !== self::state()['mode'] || self::is_running() || self::is_called() || ( false !== $left && ( 0 === (int) $left || time() < (int) $left ) );
	}

	/**
	 * Daily: takes back what was interrupted, repairs the files and deletes what is left over.
	 */
	public static function maintain() {
		$state = self::state();
		if ( $state['trying'] > 0 && time() - $state['trying'] > self::TIMEOUT ) {
			self::switch_off();
			$state = self::state();
		}
		foreach ( (array) @glob( Paths::root() . self::CHECK . '*', GLOB_ONLYDIR ) as $dir ) {
			if ( preg_match( '/-[a-f0-9]{16}$/D', (string) $dir ) && time() - (int) @filemtime( $dir ) > self::TIMEOUT ) {
				self::remove_trial( $dir );
			}
		}
		if ( '' !== $state['mode'] ) {
			self::collect();
			Snapshot::sync();
			self::put_loader();
			self::schedule();
		}
		self::clean();
	}

	/**
	 * Has the log entries moved every hour. Otherwise they would wait until somebody opens the log.
	 */
	private static function schedule() {
		if ( ! wp_next_scheduled( self::MOVE_HOOK ) ) {
			wp_schedule_event( time() + HOUR_IN_SECONDS, 'hourly', self::MOVE_HOOK );
		}
	}

	/**
	 * Moves the log entries to the database.
	 */
	public static function collect() {
		$file = '' === self::state()['mode'] ? '' : Snapshot::file();
		if ( '' !== $file ) {
			Spool::move( dirname( $file ) );
		}
	}

	/**
	 * Deactivation of the plugin. Afterwards there is no WP-Cron event that could delete the loader.
	 */
	public static function deactivate() {
		if ( '' !== self::state()['mode'] || self::is_called() ) {
			self::take_out( true );
		}
		$at = (int) get_option( self::LEFT );
		// With .user.ini the last minute begins only when no process remembers the setting any more.
		if ( $at > 0 && $at - time() <= self::HTACCESS_SECONDS ) {
			sleep( 2 ); // For requests that have read .htaccess but not the loader.
			// This request may have run the loader itself, so a new one has to tell whether anything still calls it.
			if ( 'off' === self::trial( '', false )['answer'] && self::remove_loader( true ) ) {
				delete_option( self::LEFT );
			}
		}
		wp_clear_scheduled_hook( self::CLEAN_HOOK );
	}

	/**
	 * Deletion of the plugin. When PHP may still call the loader, the file is deleted by this request once that is over. Where
	 * that is not possible the file stays, which does no harm.
	 */
	public static function uninstall() {
		self::deactivate();
		$at = get_option( self::LEFT );
		delete_option( self::LEFT );
		delete_option( self::OPTION );
		delete_option( Passes::OPTION );
		Snapshot::destroy();
		if ( false === $at || 0 === (int) $at ) {
			return;
		}
		$wait = (int) $at - time();
		if ( $wait <= 0 ) {
			self::remove_loader();
		} elseif ( function_exists( 'fastcgi_finish_request' ) ) {
			class_exists( Wake::class ); // The files of the plugin are gone by then.
			$content = (string) @file_get_contents( self::loader() );
			register_shutdown_function(
				function () use ( $wait, $content ) {
					Wake::hang_up();
					sleep( $wait );
					self::remove_old_loader( $content );
				}
			);
		}
	}

	/**
	 * Deletes the loader some minutes after the plugin. If the plugin was installed again and switched on in the meantime, there
	 * is another loader, with the path of another folder in it. The new plugin takes care of that one.
	 *
	 * @param string $content What the loader contained when the plugin was deleted.
	 */
	private static function remove_old_loader( $content ) {
		$loader = self::loader();
		clearstatcache();
		// The setting of this process is as old as the process. Only the files count.
		if ( ! self::is_called() && self::is_ours( $loader ) && @file_get_contents( $loader ) === $content ) {
			@unlink( $loader );
		}
	}

	/**
	 * Makes sure that the loader is there before a file from the quarantine that names it gets its place back.
	 *
	 * @param string $path    Stored path at which the file will be.
	 * @param string $copy Absolute path of a copy.
	 * @return bool False when the loader cannot be written.
	 */
	public static function allows( $path, $copy ) {
		if ( ! in_array( Paths::abs( $path ), self::names(), true ) || ! Server::calls_loader( (string) @file_get_contents( $copy ) ) ) {
			return true;
		}
		return self::is_ours( self::loader() ) || self::put_loader();
	}

	/**
	 * Files in the WordPress folder that can hold the setting, whether they exist or not.
	 *
	 * @return string[] Absolute paths.
	 */
	private static function names() {
		$ini = Server::ini_name( (string) ini_get( 'user_ini.filename' ) );
		return array_map(
			function ( $name ) {
				return Paths::root() . $name;
			},
			array_unique( array_filter( array( '.htaccess', '.user.ini', $ini ) ) )
		);
	}

	/**
	 * The same, but only those that exist.
	 *
	 * @return string[] Absolute paths.
	 */
	private static function files() {
		return array_filter( self::names(), 'is_file' );
	}

	/**
	 * File that holds the setting.
	 *
	 * @param string $kind HTACCESS or INI of Server.
	 * @return string Absolute path.
	 */
	private static function file_of( $kind ) {
		return Paths::root() . ( Server::HTACCESS === $kind ? '.htaccess' : Server::ini_name( (string) ini_get( 'user_ini.filename' ) ) );
	}

	/**
	 * Whether a file is a loader of TowerHound.
	 *
	 * @param string $file Absolute path.
	 * @return bool
	 */
	private static function is_ours( $file ) {
		return is_file( $file ) && ! is_link( $file ) && false !== strpos( (string) @file_get_contents( $file, false, null, 0, 200 ), Server::TITLE );
	}

	/**
	 * Writes the loader, unless it is there as it should be.
	 *
	 * @return bool
	 */
	private static function put_loader() {
		$file    = self::loader();
		$content = self::loader_content();
		if ( SafeFile::sha256( $file ) === hash( 'sha256', $content ) ) {
			return true;
		}
		if ( ! Snapshot::replace( $file, $content ) ) {
			return false;
		}
		SafeFile::refresh( $file );
		return true;
	}

	/**
	 * What the loader has to contain.
	 *
	 * @return string
	 */
	private static function loader_content() {
		return Server::loader( wp_normalize_path( TOWERHOUND_DIR ) . 'src/Early/run.php', wp_normalize_path( Snapshot::file() ), Paths::root() );
	}

	/**
	 * Stored paths of files that the scanner has nothing to say about, see Snapshot::paths(). The loader is one if it has exactly
	 * the content that it should have.
	 *
	 * @return string[]
	 */
	public static function paths() {
		if ( '' === self::state()['mode'] ) {
			return array();
		}
		$is_good = SafeFile::sha256( self::loader() ) === hash( 'sha256', self::loader_content() );
		return array_merge( Snapshot::paths(), $is_good ? array( Server::LOADER ) : array() );
	}

	/**
	 * Writes a file. The new content takes the place of the old in one step, unless the file belongs to another user: it would
	 * then belong to the web server, and the owner could no longer change it over FTP.
	 *
	 * @param string $file    Absolute path.
	 * @param string $content Content.
	 * @return bool
	 */
	private static function put( $file, $content ) {
		clearstatcache();
		if ( is_link( $file ) ) {
			return false;
		}
		$mode = is_file( $file ) ? @fileperms( $file ) & 0777 : 0644;
		$new  = SafeFile::beside( $file );
		if ( ! SafeFile::write( $new, $content ) ) {
			return false;
		}
		if ( is_file( $file ) && @fileowner( $file ) !== @fileowner( $new ) ) {
			@unlink( $new );
			return strlen( $content ) === @file_put_contents( $file, $content, LOCK_EX );
		}
		if ( ! @chmod( $new, $mode ) || ! @rename( $new, $file ) ) {
			@unlink( $new );
			return false;
		}
		return true;
	}
}
