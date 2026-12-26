<?php
/**
 * How the web server is told to run a file before every PHP file.
 *
 * @package TowerHound
 */

namespace TowerHound\Early;

defined( 'ABSPATH' ) || exit;

/**
 * Knows the servers on which this works, and the lines that they need. It changes nothing itself, see Setup.
 */
final class Server {

	/** PHP runs inside Apache, which reads the setting from .htaccess. */
	const HTACCESS = 'htaccess';

	/** PHP runs next to Apache (PHP-FPM or FastCGI) and reads the setting from .user.ini. */
	const INI = 'ini';

	/** Nginx with PHP-FPM. The setting is made in the configuration of Nginx, by hand. */
	const MANUAL = 'manual';

	/** Name of the loader in the WordPress folder. */
	const LOADER = 'towerhound-firewall.php';

	/** First line of the comment in the loader. */
	const TITLE = 'TowerHound firewall for PHP files that do not load WordPress.';

	/**
	 * How the setting is made on this server.
	 *
	 * @param string $sapi     PHP_SAPI.
	 * @param string $software Name that the web server gives itself.
	 * @param string $ini_name Name of the files that PHP reads settings from in each folder, empty when it does not.
	 * @param string $os       PHP_OS.
	 * @return string One of the constants, empty when the server is not supported.
	 */
	public static function kind( $sapi, $software, $ini_name, $os ) {
		if ( 0 === stripos( $os, 'WIN' ) ) {
			return '';
		}
		if ( 'apache2handler' === $sapi ) {
			return self::HTACCESS;
		}
		if ( ! in_array( $sapi, array( 'fpm-fcgi', 'cgi-fcgi' ), true ) ) {
			return '';
		}
		if ( 0 === stripos( $software, 'Apache' ) ) {
			return '' === self::ini_name( $ini_name ) ? '' : self::INI;
		}
		return 'fpm-fcgi' === $sapi && preg_match( '~^(?:nginx|openresty)\b~i', $software ) ? self::MANUAL : '';
	}

	/**
	 * Name of the files that PHP reads settings from in each folder, if it is one that can be used.
	 *
	 * @param string $name Setting user_ini.filename.
	 * @return string Empty when it cannot be used.
	 */
	public static function ini_name( $name ) {
		return 1 === preg_match( '/^\.[a-z0-9][a-z0-9._-]*$/iD', $name ) && '.htaccess' !== strtolower( $name ) ? $name : '';
	}

	/**
	 * Whether a path can be written into all the files here. A few characters mean something in one of them.
	 *
	 * @param string $path Absolute path.
	 * @return bool
	 */
	public static function is_plain( $path ) {
		return 1 === preg_match( '#^/[\p{L}\p{N} _.,+@:=~/-]+$#uD', $path );
	}

	/**
	 * The lines that make PHP run the loader first.
	 *
	 * @param string $kind HTACCESS, INI or MANUAL.
	 * @param string $path Absolute path of the loader, see is_plain().
	 * @return string
	 */
	public static function lines( $kind, $path ) {
		if ( self::MANUAL === $kind ) {
			return 'fastcgi_param PHP_VALUE "auto_prepend_file=' . $path . '";';
		}
		$note = 'Switch this off under TowerHound > Firewall > Firewall settings.';
		if ( self::INI === $kind ) {
			return "; BEGIN TowerHound\n; {$note}\nauto_prepend_file = \"{$path}\"\n; END TowerHound\n";
		}
		$line = "\tphp_value auto_prepend_file \"{$path}\"\n";
		return "# BEGIN TowerHound\n# {$note}\n<IfModule mod_php.c>\n{$line}</IfModule>\n<IfModule mod_php7.c>\n{$line}</IfModule>\n# END TowerHound\n";
	}

	/**
	 * Removes the lines from the content of a file. The rest stays as it is, byte for byte.
	 *
	 * The content is read line by line. A regular expression over all of it gives up on a long file, with an empty result.
	 *
	 * @param string $content Content.
	 * @return string
	 */
	public static function strip( $content ) {
		$rest  = array();
		$start = null; // Index in $rest at which a block starts.
		$mark  = '';
		$lines = explode( "\n", $content );
		$last  = count( $lines ) - 1;
		foreach ( $lines as $i => $line ) {
			$text = rtrim( $line, "\r" );
			if ( null !== $start && $mark . ' END TowerHound' === $text ) {
				$rest  = array_slice( $rest, 0, $start );
				$start = null;
				continue;
			}
			if ( preg_match( '/^([#;]) (BEGIN|END) /', $text, $found ) ) {
				$start = $found[0] . 'TowerHound' === $text && 'BEGIN' === $found[2] ? count( $rest ) : null;
				$mark  = $found[1];
			}
			$rest[] = $i < $last ? $line . "\n" : $line;
		}
		// Without the last line of a block that somebody edited, at least the setting goes.
		return implode(
			'',
			array_filter(
				$rest,
				function ( $line ) {
					return ! self::calls_loader( $line ) || '/' . self::LOADER !== substr( rtrim( $line, " \t\r\n\"'" ), -1 - strlen( self::LOADER ) );
				}
			)
		);
	}

	/**
	 * Whether the content of a file makes PHP run something else first, for example another firewall.
	 *
	 * @param string $content Content.
	 * @return bool
	 */
	public static function is_taken( $content ) {
		foreach ( self::values( $content ) as $value ) {
			if ( false === stripos( $value, '/' . self::LOADER ) ) {
				return true;
			}
		}
		return false;
	}

	/**
	 * Whether the content of a file makes PHP run the loader first.
	 *
	 * @param string $content Content.
	 * @return bool
	 */
	public static function calls_loader( $content ) {
		foreach ( self::values( $content ) as $value ) {
			if ( false !== stripos( $value, '/' . self::LOADER ) ) {
				return true;
			}
		}
		return false;
	}

	/**
	 * What follows the name of the setting in each line that has it and is no comment.
	 *
	 * @param string $content Content of a file.
	 * @return string[]
	 */
	private static function values( $content ) {
		$values = array();
		if ( false === stripos( $content, 'auto_prepend_file' ) ) {
			return $values;
		}
		foreach ( explode( "\n", $content ) as $line ) {
			$line = ltrim( $line );
			if ( '' !== $line && '#' !== $line[0] && ';' !== $line[0] ) {
				$parts = (array) preg_split( '/\bauto_prepend_file\b/i', $line );
				if ( count( $parts ) > 1 ) {
					$values[] = end( $parts );
				}
			}
		}
		return $values;
	}

	/**
	 * Content of the loader. Every PHP file of the site runs after it, so it does nothing when the plugin or its data are gone,
	 * and it can be read by any PHP version.
	 *
	 * @param string $run  Absolute path of run.php in the plugin.
	 * @param string $data Absolute path of the file written by Snapshot.
	 * @param string $root WordPress folder with a slash at the end.
	 * @return string
	 */
	public static function loader( $run, $data, $root ) {
		$paths = array();
		foreach ( array( $run, $data ) as $path ) {
			// This way it still works when the whole folder is moved.
			$paths[] = 0 === strpos( $path, $root ) ? "dirname( __FILE__ ) . '/" . self::quote( substr( $path, strlen( $root ) ) ) . "'" : "'" . self::quote( $path ) . "'";
		}
		return "<?php\n/**\n * " . self::TITLE . "\n *\n"
			. " * The server runs this file before every PHP file of the site. Do not delete it while the PHP setting\n"
			. " * auto_prepend_file names it: no PHP file would run any more. Switch it off in WordPress instead, under\n"
			. " * TowerHound > Firewall > Firewall settings.\n */\n\n"
			. "if ( PHP_VERSION_ID >= 70300 && ! defined( 'TOWERHOUND_EARLY' ) && is_file( {$paths[0]} ) ) {\n"
			. "\tdefine( 'TOWERHOUND_EARLY', __FILE__ );\n"
			. "\tcall_user_func(\n\t\tfunction ( \$towerhound_root, \$towerhound_data, \$towerhound_run ) {\n"
			. "\t\t\ttry {\n\t\t\t\tinclude \$towerhound_run;\n"
			. "\t\t\t} catch ( \\Exception \$towerhound_error ) {\n\t\t\t\terror_log( 'TowerHound: ' . \$towerhound_error->getMessage() );\n"
			. "\t\t\t} catch ( \\Throwable \$towerhound_error ) {\n\t\t\t\terror_log( 'TowerHound: ' . \$towerhound_error->getMessage() );\n\t\t\t}\n"
			. "\t\t},\n\t\tdirname( __FILE__ ),\n\t\t{$paths[1]},\n\t\t{$paths[0]}\n\t);\n}\n";
	}

	/**
	 * Text for a PHP string in single quotes.
	 *
	 * @param string $text Text.
	 * @return string
	 */
	private static function quote( $text ) {
		return str_replace( array( '\\', "'" ), array( '\\\\', "\\'" ), $text );
	}
}
