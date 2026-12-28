<?php
/**
 * Keeps the web server from running PHP files in the uploads folder.
 *
 * @package TowerHound
 */

namespace TowerHound\Tweaks;

use TowerHound\Early\Server;
use TowerHound\Repair\Probe;
use TowerHound\Repair\Repairs;
use TowerHound\Repair\SafeFile;
use TowerHound\Support\Paths;

defined( 'ABSPATH' ) || exit;

// phpcs:disable WordPress.WP.AlternativeFunctions -- WP_Filesystem may ask for FTP credentials and has no atomic replacement.
// phpcs:disable WordPress.PHP.NoSilencedErrors -- every result is checked.

/**
 * The only tweak that depends on the web server. Apache and LiteSpeed read rules from a .htaccess file in the folder, which
 * TowerHound writes. Nginx needs lines in its own configuration, which only the administrator or the host can add.
 *
 * What counts is what the server does, not what is written somewhere: TowerHound puts a PHP file and a text file into the folder
 * for a moment and opens both. The tweak is shown as on only if the text file opened and the PHP file did not run.
 *
 * The rules are in force if the .htaccess file has them, so there is no setting that could say something else. The option only
 * remembers the last test.
 */
final class Uploads {

	/** Option {result: RUNS, BLOCKED or UNKNOWN; time; kind: see kind(); dir: folder; file: hash of its .htaccess file}. */
	const OPTION = 'towerhound_uploads_check';

	/** Kinds of servers. */
	const HTACCESS = 'htaccess';
	const NGINX    = 'nginx';

	/** The server runs PHP files in the folder. */
	const RUNS = 'runs';

	/** It does not. */
	const BLOCKED = 'blocked';

	/** There was no test, or it did not work. */
	const UNKNOWN = 'unknown';

	/** Start of the name of a folder for the test. */
	const CHECK = 'towerhound-check-';

	/** Seconds after which a folder of a test is left over. */
	const TIMEOUT = 600;

	/** File names that servers run as PHP, also with another ending behind it (image.php.jpg). */
	const PATTERN = '\.(?:php[0-9]*|phtml|phar|pht)';

	/**
	 * Folder of a test that is going on, empty when there is none.
	 *
	 * @var string
	 */
	private static $trial = '';

	/**
	 * While the rules are being tried: what the option said before. Null when there is nothing to take back.
	 *
	 * @var array|null
	 */
	private static $undo = null;

	/**
	 * Kind of the web server.
	 *
	 * @param string $software Name that the web server gives itself.
	 * @return string One of the constants, empty when TowerHound has no rules for it.
	 */
	public static function kind( $software ) {
		if ( preg_match( '~^(?:Apache|LiteSpeed)~i', $software ) ) {
			return self::HTACCESS;
		}
		return preg_match( '~^(?:nginx|openresty)\b~i', $software ) ? self::NGINX : '';
	}

	/**
	 * Kind of the server that handles this request.
	 *
	 * @return string|null Null on the command line, where nobody can tell.
	 */
	private static function current_kind() {
		if ( empty( $_SERVER['SERVER_SOFTWARE'] ) || ! is_string( $_SERVER['SERVER_SOFTWARE'] ) ) {
			return null;
		}
		return self::kind( sanitize_text_field( wp_unslash( $_SERVER['SERVER_SOFTWARE'] ) ) );
	}

	/**
	 * What the page shows.
	 *
	 * @return array {kind: see kind(); result: of the last test, UNKNOWN when it says nothing about the site as it is now; time:
	 *               of the test, 0 for none; ours: whether the .htaccess file has rules of TowerHound}
	 */
	public static function state() {
		$last = self::last();
		$now  = self::circumstances();
		// The site may have moved to another server or folder, or somebody changed the .htaccess file.
		$is_valid = $last['time'] > 0 && array_intersect_key( $last, $now ) == $now; // phpcs:ignore Universal.Operators.StrictComparisons.LooseEqual -- the order of the keys does not matter.
		return array(
			'kind'   => $now['kind'],
			'result' => $is_valid ? $last['result'] : self::UNKNOWN,
			'time'   => $is_valid ? $last['time'] : 0,
			'ours'   => self::is_ours(),
		);
	}

	/**
	 * What the result of a test depends on.
	 *
	 * @return array Part of OPTION.
	 */
	private static function circumstances() {
		$kind = self::current_kind();
		return array(
			'kind' => null === $kind ? self::last()['kind'] : $kind,
			'dir'  => self::dir(),
			'file' => md5( self::content() ),
		);
	}

	/**
	 * Result of the last test.
	 *
	 * @return array See OPTION.
	 */
	private static function last() {
		$last = get_option( self::OPTION, array() );
		return ( is_array( $last ) ? $last : array() ) + array(
			'result' => self::UNKNOWN,
			'time'   => 0,
			'kind'   => '',
			'dir'    => '',
			'file'   => '',
		);
	}

	/**
	 * Whether the server was seen to refuse PHP files in the folder as it is now.
	 *
	 * @return bool
	 */
	public static function is_on() {
		return self::BLOCKED === self::state()['result'];
	}

	/**
	 * Why TowerHound cannot write the rules.
	 *
	 * @return string Notice code, empty when it can.
	 */
	public static function problem() {
		if ( self::HTACCESS !== self::state()['kind'] ) {
			return 'uploads_manual';
		}
		if ( defined( 'DISALLOW_FILE_MODS' ) && DISALLOW_FILE_MODS ) {
			return 'file_mods';
		}
		wp_mkdir_p( self::dir() ); // WordPress itself makes it with the first upload.
		if ( ! self::is_apart() ) {
			return 'uploads_place';
		}
		$file = self::file();
		return '' !== SafeFile::problem( Paths::rel( $file ), false ) || ( file_exists( $file ) && ! is_writable( $file ) ) ? 'uploads_files' : '';
	}

	/**
	 * Whether the folder holds nothing but uploads. Some sites set it to a folder that has WordPress or plugins below it, and the
	 * rules would switch those off.
	 *
	 * @return bool
	 */
	private static function is_apart() {
		$dir = self::real( self::dir() );
		foreach ( array( ABSPATH, WP_CONTENT_DIR, WP_PLUGIN_DIR, defined( 'WPMU_PLUGIN_DIR' ) ? WPMU_PLUGIN_DIR : WP_PLUGIN_DIR, get_theme_root(), TOWERHOUND_DIR ) as $other ) {
			if ( 0 === strpos( self::real( $other ), $dir ) ) {
				return false;
			}
		}
		return true;
	}

	/**
	 * Path without links, with a slash at the end.
	 *
	 * @param string $path Absolute path.
	 * @return string
	 */
	private static function real( $path ) {
		$real = realpath( $path );
		return trailingslashit( wp_normalize_path( false === $real ? $path : $real ) );
	}

	/**
	 * Uploads folder.
	 *
	 * @return string Absolute path without a slash at the end.
	 */
	private static function dir() {
		return untrailingslashit( wp_normalize_path( wp_upload_dir( null, false )['basedir'] ) );
	}

	/**
	 * File with the rules.
	 *
	 * @return string Absolute path.
	 */
	private static function file() {
		return self::dir() . '/.htaccess';
	}

	/**
	 * Address of the folder on the server of this site. The address that WordPress uses for images may be that of a CDN, which
	 * says nothing about this server.
	 *
	 * @return string Without a slash at the end.
	 */
	private static function url() {
		$dir = self::dir();
		foreach ( array(
			ABSPATH        => site_url( '/' ),
			WP_CONTENT_DIR => content_url( '/' ),
		) as $path => $url ) {
			$path = trailingslashit( wp_normalize_path( $path ) );
			if ( 0 === strpos( $dir, $path ) ) {
				return $url . substr( $dir, strlen( $path ) );
			}
		}
		return untrailingslashit( wp_upload_dir( null, false )['baseurl'] );
	}

	/**
	 * Content of the .htaccess file.
	 *
	 * @return string Empty when there is none or it cannot be read.
	 */
	private static function content() {
		return is_file( self::file() ) ? (string) @file_get_contents( self::file() ) : '';
	}

	/**
	 * Whether the .htaccess file has rules of TowerHound.
	 *
	 * @return bool
	 */
	private static function is_ours() {
		$content = self::content();
		return Server::strip( $content ) !== $content;
	}

	/**
	 * Rules for the .htaccess file.
	 *
	 * There is no mod_rewrite in them: "RewriteEngine On" in this folder would switch off the rules of the folders above for all
	 * images, for example a redirect to HTTPS.
	 *
	 * @return string
	 */
	public static function rules() {
		return "# BEGIN TowerHound\n# No PHP files run in this folder. Switch this off under TowerHound > Security tweaks.\n"
			. '<FilesMatch "(?i)' . self::PATTERN . "(?:\\.|\$)\">\n"
			. "\t<IfModule mod_authz_core.c>\n\t\tRequire all denied\n\t</IfModule>\n"
			. "\t<IfModule !mod_authz_core.c>\n\t\tOrder allow,deny\n\t\tDeny from all\n\t</IfModule>\n"
			. "</FilesMatch>\n# END TowerHound\n";
	}

	/**
	 * Line for the configuration of Nginx.
	 *
	 * @return string Empty when the address of the folder has characters that mean something there.
	 */
	public static function nginx_line() {
		$path = (string) wp_parse_url( self::url(), PHP_URL_PATH );
		if ( ! preg_match( '#^/[a-z0-9._~/-]+$#iD', $path ) ) {
			return '';
		}
		return 'location ~* ^' . str_replace( '.', '\.', $path ) . '/.*' . self::PATTERN . '(?:/|$) { deny all; }';
	}

	/**
	 * Writes the rules, if they are needed and work.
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
				ignore_user_abort( true );
				try {
					return self::switch_on_now();
				} finally {
					self::undo();
				}
			}
		);
	}

	/**
	 * See switch_on().
	 *
	 * @return string Notice code.
	 */
	private static function switch_on_now() {
		$before = self::test();
		if ( self::UNKNOWN === $before ) {
			return 'uploads_unchecked';
		}
		if ( self::BLOCKED === $before ) {
			return self::is_ours() ? 'uploads_on' : 'uploads_already';
		}
		$file = self::file();
		$old  = is_file( $file ) ? @file_get_contents( $file ) : '';
		if ( false === $old ) {
			return 'uploads_files';
		}
		self::$undo = self::last();
		if ( ! SafeFile::put( $file, self::rules() . Server::strip( $old ) ) ) {
			return 'uploads_files';
		}
		$after = self::test();
		if ( self::BLOCKED !== $after ) {
			return self::RUNS === $after ? 'uploads_ignored' : 'uploads_refused';
		}
		self::$undo = null;
		return 'uploads_on';
	}

	/**
	 * Takes back what did not get to its end.
	 */
	public static function undo() {
		if ( '' !== self::$trial ) {
			self::remove_trial( self::$trial );
			self::$trial = '';
		}
		if ( null !== self::$undo ) {
			$last       = self::$undo;
			self::$undo = null;
			self::take_out();
			update_option( self::OPTION, $last, false ); // The file is as it was, so this is true again.
		}
	}

	/**
	 * Removes the rules.
	 *
	 * @return string Notice code.
	 */
	public static function switch_off() {
		register_shutdown_function( array( __CLASS__, 'undo' ) );
		return Repairs::alone(
			function () {
				if ( ! self::take_out() ) {
					return 'uploads_left';
				}
				return self::BLOCKED === self::test() ? 'uploads_off_server' : 'uploads_off';
			}
		);
	}

	/**
	 * Removes the rules from the .htaccess file, and the file if nothing else is in it.
	 *
	 * @return bool Whether they are gone.
	 */
	private static function take_out() {
		$file = self::file();
		clearstatcache();
		if ( is_file( $file ) ) {
			$old = @file_get_contents( $file );
			$new = Server::strip( (string) $old );
			if ( false === $old || ( $new !== $old && ! ( '' === $new ? @unlink( $file ) : SafeFile::put( $file, $new ) ) ) ) {
				return false;
			}
		}
		return true;
	}

	/**
	 * Tests what the server does and says so.
	 *
	 * @return string Notice code.
	 */
	public static function check() {
		register_shutdown_function( array( __CLASS__, 'undo' ) );
		$codes = array(
			self::RUNS    => 'uploads_runs',
			self::BLOCKED => 'uploads_safe',
			self::UNKNOWN => 'uploads_unchecked',
		);
		return $codes[ self::test() ];
	}

	/**
	 * Opens a PHP file and a text file in a new folder below uploads, and remembers the result.
	 *
	 * @return string RUNS, BLOCKED or UNKNOWN.
	 */
	private static function test() {
		$name   = self::CHECK . bin2hex( random_bytes( 8 ) );
		$first  = bin2hex( random_bytes( 8 ) );
		$second = bin2hex( random_bytes( 8 ) );
		$result = self::UNKNOWN;

		wp_mkdir_p( self::dir() );
		self::$trial = self::dir() . '/' . $name;
		// Only PHP puts the two halves together. A server that sends the file as it is does not run it.
		if ( @mkdir( self::$trial ) && @chmod( self::$trial, 0755 ) && SafeFile::put( self::$trial . '/check.txt', $first ) && SafeFile::put( self::$trial . '/check.php', "<?php echo '{$first}', '{$second}';\n" ) ) {
			$php = self::open( $name . '/check.php' );
			if ( false !== strpos( $php['body'], $first . $second ) ) {
				$result = self::RUNS;
			} elseif ( self::is_refusal( $php, $first . "', '" . $second ) && trim( self::open( $name . '/check.txt' )['body'] ) === $first ) {
				$result = self::BLOCKED;
			}
		}
		self::remove_trial( self::$trial );
		self::$trial = '';

		update_option(
			self::OPTION,
			array(
				'result' => $result,
				'time'   => time(),
			) + self::circumstances(),
			false
		);
		return $result;
	}

	/**
	 * Whether an answer means that the server did not run the PHP file: it refused, or it sent the file as it is. Any other page
	 * says nothing, it may come from something in front of the server.
	 *
	 * @param array  $answer See open().
	 * @param string $source Part of the file.
	 * @return bool
	 */
	private static function is_refusal( array $answer, $source ) {
		return in_array( $answer['status'], array( 403, 404, 405, 410 ), true ) || ( 200 === $answer['status'] && false !== strpos( $answer['body'], $source ) );
	}

	/**
	 * Opens a file of the test.
	 *
	 * @param string $path Path below the uploads folder.
	 * @return array {status: 0 without an answer; body}
	 */
	private static function open( $path ) {
		$response = Probe::fetch( self::url() . '/' . $path );
		return array(
			'status' => (int) wp_remote_retrieve_response_code( $response ),
			'body'   => (string) wp_remote_retrieve_body( $response ),
		);
	}

	/**
	 * Deletes a folder that test() made.
	 *
	 * @param string $dir Absolute path.
	 */
	private static function remove_trial( $dir ) {
		foreach ( array( 'check.php', 'check.txt' ) as $name ) {
			if ( is_file( $dir . '/' . $name ) ) {
				@unlink( $dir . '/' . $name );
			}
		}
		if ( is_dir( $dir ) ) {
			@rmdir( $dir );
		}
	}

	/**
	 * Daily: repeats the test if the page shows something that has to stay true, and deletes what is left over.
	 */
	public static function maintain() {
		foreach ( (array) @glob( self::dir() . '/' . self::CHECK . '*', GLOB_ONLYDIR ) as $dir ) {
			if ( preg_match( '/-[a-f0-9]{16}$/D', (string) $dir ) && time() - (int) @filemtime( $dir ) > self::TIMEOUT ) {
				self::remove_trial( $dir );
			}
		}
		$last = self::last();
		if ( self::is_ours() || ( $last['time'] > 0 && self::RUNS !== $last['result'] ) ) {
			self::test();
		}
	}

	/**
	 * Deactivation and deletion of the plugin: the rules go, because nobody could switch them off any more.
	 */
	public static function remove() {
		self::take_out();
		delete_option( self::OPTION );
	}
}
