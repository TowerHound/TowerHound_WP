<?php
/**
 * Directories of the plugin below the uploads directory.
 *
 * @package TowerHound
 */

namespace TowerHound\Support;

defined( 'ABSPATH' ) || exit;

// phpcs:disable WordPress.WP.AlternativeFunctions -- WP_Filesystem may ask for FTP credentials.
// phpcs:disable WordPress.PHP.NoSilencedErrors -- every result is checked.

/**
 * A directory with a random name that refuses web requests where the server reads .htaccess files. Uploads is the only
 * place that is writable on every host and survives an update of the plugin.
 */
final class PrivateDir {

	/**
	 * Option with the name of the directory.
	 *
	 * @var string
	 */
	private $option;

	/**
	 * Start of the name.
	 *
	 * @var string
	 */
	private $prefix;

	/**
	 * Whether every request needs the option.
	 *
	 * @var bool
	 */
	private $autoload;

	/**
	 * Constructor.
	 *
	 * @param string $option   Option with the name of the directory.
	 * @param string $prefix   Start of the name; lower case letters.
	 * @param bool   $autoload Whether every request needs the option.
	 */
	public function __construct( $option, $prefix, $autoload = false ) {
		$this->option   = $option;
		$this->prefix   = $prefix;
		$this->autoload = $autoload;
	}

	/**
	 * Absolute path of the directory.
	 *
	 * @param bool $create Whether to create it.
	 * @return string Empty when there is none.
	 */
	public function path( $create = false ) {
		$name = (string) get_option( $this->option, '' );
		if ( ! preg_match( '/^' . $this->prefix . '-[a-f0-9]{32}$/D', $name ) ) {
			if ( ! $create ) {
				return '';
			}
			$name = $this->prefix . '-' . bin2hex( random_bytes( 16 ) );
			update_option( $this->option, $name, $this->autoload );
		}
		$uploads = wp_upload_dir( null, false );
		$parent  = untrailingslashit( wp_normalize_path( $uploads['basedir'] ) ) . '/towerhound';
		$dir     = $parent . '/' . $name;
		if ( $create && ! is_link( $parent ) && ! is_link( $dir ) && wp_mkdir_p( $dir ) ) {
			@chmod( $dir, 0700 );
			$index = "<?php\n// Silence is golden.\n";
			$deny  = "<IfModule mod_authz_core.c>\n\tRequire all denied\n</IfModule>\n<IfModule !mod_authz_core.c>\n\tOrder deny,allow\n\tDeny from all\n</IfModule>\n";
			foreach ( array(
				$parent . '/index.php' => $index,
				$dir . '/index.php'    => $index,
				$dir . '/.htaccess'    => $deny,
			) as $file => $content ) {
				if ( ! file_exists( $file ) && ! is_link( $file ) ) {
					@file_put_contents( $file, $content );
				}
			}
		}
		return is_dir( $dir ) && ! is_link( $parent ) && ! is_link( $dir ) ? $dir : '';
	}

	/**
	 * Deletes the directory with everything that TowerHound put there (uninstall only).
	 *
	 * @param string $names Regular expression without delimiters for the names of these files.
	 */
	public function destroy( $names ) {
		$dir = $this->path();
		if ( '' !== $dir ) {
			foreach ( (array) @scandir( $dir ) as $name ) {
				if ( preg_match( '/^(?:' . $names . '|index\.php|\.htaccess)$/D', (string) $name ) ) {
					@unlink( $dir . '/' . $name );
				}
			}
			// The last directory takes the one above with it.
			if ( @rmdir( $dir ) && array( 'index.php' ) === array_values( array_diff( (array) @scandir( dirname( $dir ) ), array( '.', '..' ) ) ) ) {
				@unlink( dirname( $dir ) . '/index.php' );
				@rmdir( dirname( $dir ) );
			}
		}
		delete_option( $this->option );
	}
}
