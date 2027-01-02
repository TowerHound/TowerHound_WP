<?php
/**
 * Settings of the site that are risky and easy to correct.
 *
 * @package TowerHound
 */

namespace TowerHound\Tweaks;

use TowerHound\Activity\Rights;
use TowerHound\Admin\AdminPage;
use TowerHound\Admin\Format;
use TowerHound\Recovery\Keys;
use TowerHound\Support\Network;
use TowerHound\Support\Options;

defined( 'ABSPATH' ) || exit;

// phpcs:disable WordPress.PHP.NoSilencedErrors -- a server may forbid looking at files outside the site (open_basedir).

/**
 * Looks at the settings of WordPress, PHP and the site, and says what to do about those that are risky.
 *
 * It only reads. Nothing here changes a setting or a file, opens an address or is sent anywhere, and nothing is stored but the
 * answer about the sites of a network, for an hour.
 */
final class Recommendations {

	/** Last day on which a version of PHP gets security fixes, from https://www.php.net/supported-versions.php. */
	const PHP_ENDS = array(
		'7.3' => '2021-12-06',
		'7.4' => '2022-11-28',
		'8.0' => '2023-11-26',
		'8.1' => '2025-12-31',
		'8.2' => '2026-12-31',
		'8.3' => '2027-12-31',
		'8.4' => '2028-12-31',
		'8.5' => '2029-12-31',
		'8.6' => '2030-12-31',
	);

	/** Name under which insecure_sites() is kept for some time. */
	const SITES = 'towerhound_insecure_sites';

	/** Sites that are asked with one query. */
	const SITES_AT_ONCE = 100;

	/** Order of the levels. */
	const LEVELS = array( 'high', 'medium', 'low', '' );

	/**
	 * Everything that was looked at, the most important first.
	 *
	 * @param bool $fresh Whether to ask the sites of a network again.
	 * @return array[] Name => {level: high, medium or low, empty if there is nothing to do; title; now: how it is; risk; fix: what to do,
	 *                 both empty if there is nothing to do; link: {text, address}, may be empty}.
	 */
	public static function all( $fresh = false ) {
		$items  = array_filter(
			array(
				'registration' => self::registration(),
				'https'        => self::https( $fresh ),
				'php'          => self::php( PHP_VERSION, time() ),
				'errors'       => self::errors(),
				'debug_log'    => self::debug_log(),
				'config'       => self::config(),
				'updates'      => self::updates(),
				'admin'        => self::admin(),
				'file_editor'  => self::file_editor(),
			)
		);
		$sorted = array();
		foreach ( self::LEVELS as $level ) {
			foreach ( $items as $name => $item ) {
				if ( $level === $item['level'] ) {
					$sorted[ $name ] = $item;
				}
			}
		}
		return $sorted;
	}

	/**
	 * What there is something to do about.
	 *
	 * @return array[] See all().
	 */
	public static function open() {
		return array_filter( array_column( self::all(), null, 'title' ), array( __CLASS__, 'is_open' ) );
	}

	/**
	 * Whether there is something to do.
	 *
	 * @param array $item See all().
	 * @return bool
	 */
	public static function is_open( array $item ) {
		return '' !== $item['level'];
	}

	/**
	 * One entry with nothing to do.
	 *
	 * @param string $title Title.
	 * @param string $now   How it is.
	 * @return array See all().
	 */
	private static function fine( $title, $now ) {
		return self::item( '', $title, $now, '', '' );
	}

	/**
	 * One entry.
	 *
	 * @param string   $level See all().
	 * @param string   $title Title.
	 * @param string   $now   How it is.
	 * @param string   $risk  What can happen.
	 * @param string   $fix   What to do.
	 * @param string[] $link  {text, address}.
	 * @return array See all().
	 */
	private static function item( $level, $title, $now, $risk, $fix, array $link = array() ) {
		return array(
			'level' => $level,
			'title' => $title,
			'now'   => $now,
			'risk'  => $risk,
			'fix'   => $fix,
			'link'  => $link,
		);
	}

	/**
	 * Version of PHP.
	 *
	 * @param string $version Version.
	 * @param int    $time    Unix time.
	 * @return array See all().
	 */
	public static function php( $version, $time ) {
		$title  = __( 'PHP version', 'towerhound' );
		$branch = implode( '.', array_slice( explode( '.', $version ), 0, 2 ) );
		if ( ! isset( self::PHP_ENDS[ $branch ] ) ) {
			/* translators: %s: version number. */
			return self::fine( $title, sprintf( __( 'This site runs on PHP %s. TowerHound does not know yet how long this version gets security fixes.', 'towerhound' ), $version ) );
		}
		$end = (int) strtotime( self::PHP_ENDS[ $branch ] . ' 12:00:00 UTC' );
		$day = date_i18n( get_option( 'date_format' ), $end );
		if ( gmdate( 'Y-m-d', $time ) <= self::PHP_ENDS[ $branch ] ) {
			/* translators: 1: version number, 2: date. */
			return self::fine( $title, sprintf( __( 'This site runs on PHP %1$s. The makers of PHP fix security problems in it until %2$s.', 'towerhound' ), $version, $day ) );
		}
		return self::item(
			'medium',
			$title,
			/* translators: 1: version number, 2: date. */
			sprintf( __( 'This site runs on PHP %1$s. The makers of PHP stopped fixing security problems in it on %2$s.', 'towerhound' ), $version, $day ),
			__( 'Problems that become known in this version stay open, and attackers can use them. Some hosts go on fixing old versions themselves. Ask yours if you cannot change the version.', 'towerhound' ),
			/* translators: %s: version number. */
			sprintf( __( 'Make a backup and update WordPress, your plugins and your theme. Then select PHP %s or newer in the control panel of your host, and look at your site afterwards. If something does not work, you can go back to the old version there.', 'towerhound' ), self::php_to_choose( $time ) )
		);
	}

	/**
	 * Oldest version of PHP that gets security fixes for another year.
	 *
	 * @param int $time Unix time.
	 * @return string
	 */
	private static function php_to_choose( $time ) {
		$year = gmdate( 'Y-m-d', $time + YEAR_IN_SECONDS );
		foreach ( self::PHP_ENDS as $branch => $end ) {
			if ( $end >= $year ) {
				return (string) $branch;
			}
		}
		return (string) $branch;
	}

	/**
	 * Whether the addresses of the site begin with https.
	 *
	 * @param bool $fresh See all().
	 * @return array See all().
	 */
	private static function https( $fresh ) {
		$title = __( 'Encrypted connection (HTTPS)', 'towerhound' );
		$risk  = __( 'Passwords, login cookies and everything that visitors enter travel unencrypted. Others can read and change them on the way, for example in a public Wi-Fi.', 'towerhound' );
		if ( is_ssl() ) {
			$cert = __( 'The server has a certificate already, because you opened this page over HTTPS.', 'towerhound' );
		} elseif ( self::is_behind_https() ) { // With https:// in the addresses WordPress would send every request for the login page to itself, forever.
			$cert = __( 'Do not change the addresses yet, or you may not be able to log in any more. You opened this page over HTTPS, but a service in front of your server (such as Cloudflare) passes it on in a way that WordPress does not recognize. In Cloudflare, set the encryption mode to Full (strict), which needs a certificate on your server. With another service, ask your host to tell PHP about HTTPS. Then open this page again, and go on only when it says here that the server has a certificate.', 'towerhound' );
		} else {
			$cert = __( 'Switch on a certificate in the control panel of your host first. Most hosts have free ones. Then open this page with https:// at the beginning, and go on only when it says here that the server has a certificate.', 'towerhound' );
		}

		if ( Network::is_on() ) {
			$sites = self::insecure_sites( $fresh );
			if ( 0 === $sites['count'] ) {
				return self::fine( $title, __( 'The addresses of all sites of the network begin with https://.', 'towerhound' ) );
			}
			$names = implode( ', ', $sites['some'] ) . ( $sites['count'] > count( $sites['some'] ) ? ', …' : '' );
			return self::item(
				'medium',
				$title,
				/* translators: 1: number of sites, 2: addresses of some of them. */
				sprintf( _n( '%1$s site of the network has an address that begins with http://: %2$s', '%1$s sites of the network have addresses that begin with http://: %2$s', $sites['count'], 'towerhound' ), Format::number( $sites['count'] ), $names ),
				$risk,
				$cert . ' ' . __( 'Then open each site in the list of sites, click Edit and change http:// to https://. WordPress does not let you change the address of the main site there. Change its options “home” and “siteurl” with WP-CLI, or ask your host to do so.', 'towerhound' ),
				array( __( 'Open the list of sites', 'towerhound' ), Network::admin_url( 'sites.php' ) )
			);
		}

		if ( self::is_https( get_option( 'home' ) ) && self::is_https( get_option( 'siteurl' ) ) ) {
			return self::fine( $title, __( 'The address of the site begins with https://.', 'towerhound' ) );
		}
		$is_fixed = defined( 'WP_HOME' ) || defined( 'WP_SITEURL' );
		return self::item(
			'medium',
			$title,
			/* translators: %s: address. */
			sprintf( __( 'WordPress uses an address without encryption: %s', 'towerhound' ), self::is_https( get_option( 'home' ) ) ? get_option( 'siteurl' ) : get_option( 'home' ) ),
			$risk,
			$cert . ' ' . ( $is_fixed
				? __( 'Then change http:// to https:// in the lines with WP_HOME and WP_SITEURL in wp-config.php. If one of the two is missing there, change it under Settings, General.', 'towerhound' )
				: __( 'Then change http:// to https:// in both addresses under Settings, General. You have to log in again after that.', 'towerhound' ) ),
			array( __( 'Open the general settings', 'towerhound' ), admin_url( 'options-general.php' ) )
		);
	}

	/**
	 * Whether a service in front of the server says that the visitor uses HTTPS. Anybody can send these headers, so they only choose a text.
	 *
	 * @return bool
	 */
	private static function is_behind_https() {
		$proto   = isset( $_SERVER['HTTP_X_FORWARDED_PROTO'] ) ? sanitize_text_field( wp_unslash( $_SERVER['HTTP_X_FORWARDED_PROTO'] ) ) : '';
		$visitor = isset( $_SERVER['HTTP_CF_VISITOR'] ) ? sanitize_text_field( wp_unslash( $_SERVER['HTTP_CF_VISITOR'] ) ) : '';
		return 1 === preg_match( '/^\s*https\b/i', $proto ) || 1 === preg_match( '/"scheme"\s*:\s*"https"/i', $visitor );
	}

	/**
	 * Whether an address is encrypted.
	 *
	 * @param mixed $url Address.
	 * @return bool
	 */
	private static function is_https( $url ) {
		return is_string( $url ) && 0 === stripos( $url, 'https://' );
	}

	/**
	 * Sites of the network whose address is not encrypted. Those that are archived, deleted or marked as spam do not count, because
	 * nobody can open them.
	 *
	 * @param bool $fresh Whether to ask them again.
	 * @return array {count: number of sites, some: addresses of the first three}
	 */
	private static function insecure_sites( $fresh ) {
		$found = $fresh ? false : Options::get_cached( self::SITES );
		if ( is_array( $found ) ) {
			return $found;
		}
		$sites = get_sites(
			array(
				'fields'     => 'ids',
				'number'     => 0,
				'network_id' => get_current_network_id(),
				'archived'   => 0,
				'deleted'    => 0,
				'spam'       => 0,
			)
		);
		$found = array();
		foreach ( array_chunk( $sites, self::SITES_AT_ONCE ) as $some ) {
			foreach ( self::addresses( $some ) as $row ) {
				if ( ! self::is_https( $row->url ) ) {
					$found[ (int) $row->site ] = $row->url;
				}
			}
		}
		$found = array(
			'count' => count( $found ),
			'some'  => array_slice( array_values( $found ), 0, 3 ),
		);
		Options::set_cached( self::SITES, $found, HOUR_IN_SECONDS );
		return $found;
	}

	/**
	 * Addresses of some sites of the network, two for each.
	 *
	 * @param int[] $sites Sites.
	 * @return object[] {site, url}
	 */
	private static function addresses( array $sites ) {
		global $wpdb;
		$parts = array();
		foreach ( $sites as $site ) {
			// Not get_blog_option(), which would load all autoloaded options of every site. As bytes, because the tables of old and new sites can
			// have different collations, which do not go together in one answer.
			$table   = esc_sql( $wpdb->get_blog_prefix( $site ) . 'options' );
			$parts[] = $wpdb->prepare( "SELECT %d AS site, CAST(option_value AS BINARY) AS url FROM {$table} WHERE option_name IN ('home', 'siteurl')", $site ); // phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared,PluginCheck.Security.DirectDB.UnescapedDBParameter -- name of a WordPress table.
		}
		$quiet = $wpdb->suppress_errors();
		$rows  = (array) $wpdb->get_results( implode( ' UNION ALL ', $parts ) ); // phpcs:ignore WordPress.DB.PreparedSQL.NotPrepared,WordPress.DB.DirectDatabaseQuery,PluginCheck.Security.DirectDB.UnescapedDBParameter -- prepared above.
		$wpdb->suppress_errors( $quiet );
		if ( $rows || count( $sites ) < 2 ) {
			return $rows;
		}
		// One site without its table is enough for no answer at all, so each is asked alone.
		$found = array();
		foreach ( $sites as $site ) {
			$found = array_merge( $found, self::addresses( array( $site ) ) );
		}
		return $found;
	}

	/**
	 * Whether visitors see error messages of PHP.
	 *
	 * @return array See all().
	 */
	private static function errors() {
		$title = __( 'Error messages', 'towerhound' );
		if ( ! self::shows_errors( (string) ini_get( 'display_errors' ) ) ) {
			return self::fine( $title, __( 'Visitors do not see error messages of PHP.', 'towerhound' ) );
		}
		// WordPress switches them on with these two, and otherwise leaves the setting of the server as it is.
		$by_wordpress = defined( 'WP_DEBUG' ) && WP_DEBUG && defined( 'WP_DEBUG_DISPLAY' ) && WP_DEBUG_DISPLAY;
		return self::item(
			'medium',
			$title,
			$by_wordpress
				? __( 'The debug mode of WordPress is on (WP_DEBUG) and shows error messages of PHP on the pages of your site, to visitors as well.', 'towerhound' )
				: __( 'The PHP settings of your server (display_errors) show error messages on the pages of your site, to visitors as well.', 'towerhound' ),
			__( 'The messages name folders, plugins and sometimes parts of database queries. This helps attackers to find a way in.', 'towerhound' ),
			$by_wordpress
				? __( 'In wp-config.php, set WP_DEBUG to false. The debug mode is only needed while somebody looks for an error. To keep it on without showing the messages, set WP_DEBUG_DISPLAY to false.', 'towerhound' )
				: __( 'Switch off display_errors in the PHP settings in the control panel of your host. If you do not find it there, add the line ini_set( \'display_errors\', \'0\' ); to wp-config.php, above the line that says to stop editing.', 'towerhound' )
		);
	}

	/**
	 * Whether a value of display_errors puts messages on the page. PHP also takes "stderr", which goes to the log of the server.
	 *
	 * @param string $value Value.
	 * @return bool
	 */
	public static function shows_errors( $value ) {
		return in_array( strtolower( trim( $value ) ), array( '1', 'on', 'yes', 'true', 'stdout' ), true );
	}

	/**
	 * Whether the debug log is where visitors may be able to open it.
	 *
	 * @return array See all().
	 */
	private static function debug_log() {
		$title   = __( 'Debug log', 'towerhound' );
		$default = WP_CONTENT_DIR . '/debug.log';
		$written = self::log_path( defined( 'WP_DEBUG' ) && WP_DEBUG, defined( 'WP_DEBUG_LOG' ) ? WP_DEBUG_LOG : false );
		$is_on   = '' !== $written && self::is_public( $written );
		if ( ! $is_on && ! @file_exists( $default ) ) {
			return self::fine( $title, '' === $written ? __( 'WordPress writes no debug log, and there is no old one in wp-content.', 'towerhound' ) : __( 'WordPress writes its debug log into a folder outside your site.', 'towerhound' ) );
		}
		$file = $is_on ? $written : $default;
		return self::item(
			'medium',
			$title,
			$is_on
				/* translators: %s: path of a file. */
				? sprintf( __( 'The debug mode of WordPress is on and writes errors to a file inside your site: %s', 'towerhound' ), self::short( $file ) )
				/* translators: %s: path of a file. */
				: sprintf( __( 'There is an old debug log inside your site: %s', 'towerhound' ), self::short( $file ) ),
			__( 'Unless your server refuses it, everybody who knows the address of this file can read it. Such logs name folders, plugins and database queries, and sometimes hold email addresses or keys.', 'towerhound' ),
			$is_on
				? __( 'If you are not looking for an error right now, set WP_DEBUG and WP_DEBUG_LOG to false in wp-config.php and delete the file. If you need the log, set WP_DEBUG_LOG to the path of a file outside the folder of your site (WordPress 5.1 or newer).', 'towerhound' )
				: __( 'Delete the file over SFTP or with the file manager of your host. WordPress does not need it.', 'towerhound' ),
			$file === $default && @file_exists( $file ) ? array( __( 'See whether it opens', 'towerhound' ), content_url( 'debug.log' ) ) : array()
		);
	}

	/**
	 * File that WordPress writes errors to, as wp_debug_mode() finds it out.
	 *
	 * @param bool  $debug Whether the debug mode is on.
	 * @param mixed $log   Value of WP_DEBUG_LOG.
	 * @return string Empty for none.
	 */
	public static function log_path( $debug, $log ) {
		if ( ! $debug || ! $log || 'false' === $log ) {
			return '';
		}
		if ( ! is_string( $log ) || in_array( strtolower( $log ), array( 'true', '1' ), true ) || version_compare( get_bloginfo( 'version' ), '5.1', '<' ) ) {
			return WP_CONTENT_DIR . '/debug.log'; // Before WordPress 5.1 there was no other place.
		}
		return $log;
	}

	/**
	 * Whether a file is in a folder that is open to visitors: that of WordPress, wp-content, or that of the web server, which is above
	 * WordPress if it has a folder of its own.
	 *
	 * @param string $file Path. The file does not have to exist yet.
	 * @return bool
	 */
	private static function is_public( $file ) {
		$dir  = self::real( dirname( $file ) );
		$open = array( ABSPATH, WP_CONTENT_DIR );
		if ( ! empty( $_SERVER['DOCUMENT_ROOT'] ) ) {
			$open[] = wp_unslash( $_SERVER['DOCUMENT_ROOT'] ); // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- a path of the server, only compared.
		}
		foreach ( array_map( array( __CLASS__, 'real' ), $open ) as $folder ) {
			if ( '/' !== $folder && 0 === strpos( $dir, $folder ) ) { // Some servers give "/", which would be everything.
				return true;
			}
		}
		return false;
	}

	/**
	 * Path without links, with a slash at the end.
	 *
	 * @param string $path Path.
	 * @return string
	 */
	private static function real( $path ) {
		$real = @realpath( $path );
		return trailingslashit( wp_normalize_path( false === $real ? $path : $real ) );
	}

	/**
	 * Path below the folder of WordPress.
	 *
	 * @param string $file Path.
	 * @return string The path itself if it is somewhere else.
	 */
	private static function short( $file ) {
		$file = wp_normalize_path( $file );
		$root = wp_normalize_path( ABSPATH );
		return 0 === strpos( $file, $root ) ? substr( $file, strlen( $root ) ) : $file;
	}

	/**
	 * Whether everybody on the server may change wp-config.php.
	 *
	 * @return array|null See all(), null if it cannot be found out.
	 */
	private static function config() {
		$file = Keys::file();
		$mode = '' === $file || '\\' === DIRECTORY_SEPARATOR ? false : @fileperms( $file ); // Windows has other rights and always says 666.
		if ( false === $mode ) {
			return null;
		}
		$title = __( 'Rights of wp-config.php', 'towerhound' );
		$text  = sprintf( '%03o', $mode & 0777 );
		if ( 0 === ( $mode & 0002 ) ) {
			/* translators: %s: rights of a file, for example 644. */
			return self::fine( $title, sprintf( __( 'Other accounts of the server cannot change the file (%s).', 'towerhound' ), $text ) );
		}
		return self::item(
			'medium',
			$title,
			/* translators: %s: rights of a file, for example 666. */
			sprintf( __( 'Every account of the server may change the file (%s).', 'towerhound' ), $text ),
			__( 'This file has the password of your database, and PHP runs it with every page. If your server is shared, an attacker who got into another site on it can take over yours.', 'towerhound' ),
			__( 'Set the rights (permissions) of the file to 640, or to 644 if your site does not open with that. You can do this in an SFTP program or the file manager of your host.', 'towerhound' )
		);
	}

	/**
	 * Whether WordPress installs its security updates by itself.
	 *
	 * @return array See all().
	 */
	private static function updates() {
		$title = __( 'Security updates of WordPress', 'towerhound' );
		$cause = self::updates_off();
		if ( null === $cause ) {
			return self::fine( $title, __( 'WordPress installs its security updates by itself.', 'towerhound' ) );
		}
		if ( 'vcs' === $cause ) {
			$now = __( 'WordPress does not install them by itself, because the files of your site are under version control (such as Git).', 'towerhound' );
			$fix = __( 'Make sure that somebody installs new versions of WordPress within a few days. If nobody uses the version control any more, delete its folder (.git, .svn or .hg). It should not be open to visitors anyway.', 'towerhound' );
		} elseif ( 'files' === $cause ) {
			$now = __( 'WordPress cannot install them by itself, because PHP may not change the files of your site, or works with another account than the one they belong to.', 'towerhound' );
			$fix = __( 'Ask your host to run PHP with the account that the files belong to. Until then, make sure that somebody installs new versions of WordPress within a few days. If your host or a service installs them for you, there is nothing to do.', 'towerhound' );
		} elseif ( '' === $cause ) {
			$now = __( 'WordPress does not install them by itself, because a plugin, the theme or a setting of the site switched that off.', 'towerhound' );
			$fix = __( 'Look for a plugin that manages updates and allow minor updates of WordPress there. If your host or a service installs them for you, there is nothing to do.', 'towerhound' );
		} else {
			/* translators: %s: name of a constant. */
			$now = sprintf( __( 'WordPress does not install them by itself, because a line with %s in wp-config.php switches that off.', 'towerhound' ), $cause );
			/* translators: %s: name of a constant. */
			$fix = sprintf( __( 'Remove the line with %s from wp-config.php. If your host or a service installs the updates for you, leave it as it is.', 'towerhound' ), $cause );
		}
		return self::item( 'low', $title, $now, __( 'Attackers often start to use a security problem of WordPress within hours after the update is out. Without automatic updates your site stays open to them until somebody installs it.', 'towerhound' ), $fix, array( __( 'Go to the updates', 'towerhound' ), Network::admin_url( 'update-core.php' ) ) );
	}

	/**
	 * What keeps WordPress from installing its security updates. WordPress itself is asked, so that all its settings and filters count.
	 *
	 * Not with WP_Automatic_Updater::should_update(), which can send an email to the administrator.
	 *
	 * @return string|null Name of a constant, "vcs", "files", empty for something else, null if nothing does.
	 */
	private static function updates_off() {
		require_once ABSPATH . 'wp-admin/includes/file.php';
		require_once ABSPATH . 'wp-admin/includes/class-wp-upgrader.php';
		$updater = new \WP_Automatic_Updater();
		if ( $updater->is_disabled() ) {
			foreach ( array( 'DISALLOW_FILE_MODS', 'AUTOMATIC_UPDATER_DISABLED' ) as $name ) {
				if ( defined( $name ) && constant( $name ) ) {
					return $name;
				}
			}
			return '';
		}
		if ( $updater->is_vcs_checkout( ABSPATH ) ) {
			return 'vcs';
		}
		if ( ! self::can_write() ) {
			return 'files';
		}
		$parts = preg_split( '/[.-]/', get_bloginfo( 'version' ) );
		$next  = $parts[0] . '.' . $parts[1] . '.999';
		$offer = (object) array( // Like the one that WordPress gets for a real update.
			'response'        => 'autoupdate',
			'download'        => '',
			'locale'          => get_locale(),
			'packages'        => (object) array(),
			'current'         => $next,
			'version'         => $next,
			'php_version'     => PHP_VERSION,
			'mysql_version'   => '',
			'new_bundled'     => '',
			'partial_version' => '',
			'new_files'       => true,
		);
		if ( apply_filters( 'auto_update_core', \Core_Upgrader::should_update_to_version( $next ), $offer ) ) { // phpcs:ignore WordPress.NamingConventions.PrefixAllGlobals.NonPrefixedHooknameFound -- a filter of WordPress.
			return null;
		}
		return defined( 'WP_AUTO_UPDATE_CORE' ) && false === WP_AUTO_UPDATE_CORE ? 'WP_AUTO_UPDATE_CORE' : '';
	}

	/**
	 * Whether WordPress can change its own files without asking for an FTP login. It finds that out with an empty file that it makes and
	 * deletes again, as on its own page for updates.
	 *
	 * @return bool
	 */
	private static function can_write() {
		$keep = function ( $value, $old ) {
			return $old;
		};
		// WordPress stores the name of an FTP server from wp-config.php when it is asked. Nothing is to change here.
		add_filter( 'pre_update_option_ftp_credentials', $keep, PHP_INT_MAX, 2 );
		$skin = new \Automatic_Upgrader_Skin();
		$can  = (bool) $skin->request_filesystem_credentials( false, ABSPATH );
		remove_filter( 'pre_update_option_ftp_credentials', $keep, PHP_INT_MAX );
		return $can;
	}

	/**
	 * Whether an administrator has the user name that attackers try first.
	 *
	 * @return array See all().
	 */
	private static function admin() {
		$title = __( 'User name “admin”', 'towerhound' );
		$user  = get_user_by( 'login', 'admin' );
		if ( ! $user ) {
			return self::fine( $title, __( 'No account has this user name.', 'towerhound' ) );
		}
		if ( ! self::is_administrator( $user ) ) {
			return self::fine( $title, __( 'There is an account with this user name, but it is not an administrator.', 'towerhound' ) );
		}
		return self::item(
			'low',
			$title,
			__( 'An administrator of this site has the user name “admin”.', 'towerhound' ),
			__( 'Programs that guess passwords try this name first. With it they only have to find the password.', 'towerhound' ),
			Network::is_on()
				? __( 'WordPress cannot change a user name. Add a new user with another name and another email address, give it the same rights and log in with it. Then delete “admin” and hand its posts over to the new user. If “admin” is a network administrator, take that right away first.', 'towerhound' )
				: __( 'WordPress cannot change a user name. Add a new administrator with another name and another email address, and log in with it. Then delete “admin”. WordPress asks what to do with its posts: hand them over to the new user.', 'towerhound' ),
			array( __( 'Open the users', 'towerhound' ), Network::admin_url( 'users.php' ) )
		);
	}

	/**
	 * Whether a user can take over the site, or one of the sites of a network.
	 *
	 * @param \WP_User $user User.
	 * @return bool
	 */
	private static function is_administrator( $user ) {
		if ( ! Network::is_on() ) {
			return Rights::are_full( Rights::stored( $user->ID, get_current_blog_id() ) );
		}
		if ( in_array( $user->user_login, get_super_admins(), true ) ) {
			return true;
		}
		foreach ( array_keys( (array) get_user_meta( $user->ID ) ) as $key ) {
			foreach ( Rights::sites_of( $user->ID, $key ) as $site ) {
				if ( Rights::are_full( Rights::stored( $user->ID, $site ) ) ) {
					return true;
				}
			}
		}
		return false;
	}

	/**
	 * Whether code can be changed in WordPress.
	 *
	 * @return array See all().
	 */
	private static function file_editor() {
		$title = __( 'Plugin and theme file editor', 'towerhound' );
		if ( Tweaks::is_on( 'file_editor' ) ) {
			return self::fine( $title, __( 'Nobody can change the code of plugins and themes in WordPress.', 'towerhound' ) );
		}
		return self::item(
			'low',
			$title,
			__( 'Administrators can change the code of plugins and themes in WordPress.', 'towerhound' ),
			__( 'With a stolen administrator login this is the easiest way to put malicious code into your site.', 'towerhound' ),
			__( 'Switch on “Lock the file editor” among the tweaks. Updates and installations go on working.', 'towerhound' ),
			array( __( 'Go to the tweak', 'towerhound' ), AdminPage::url( 'tweaks' ) . '#th-tweak_file_editor' )
		);
	}

	/**
	 * Whether visitors can make an account that may do too much.
	 *
	 * @return array|null See all(), null on a network, where new users get no role on a site.
	 */
	private static function registration() {
		if ( Network::is_on() ) {
			return null;
		}
		$title = __( 'Registration', 'towerhound' );
		if ( ! get_option( 'users_can_register' ) ) {
			return self::fine( $title, __( 'Visitors cannot make an account with the registration form of WordPress.', 'towerhound' ) );
		}
		$name  = (string) get_option( 'default_role' );
		$role  = get_role( $name );
		$names = wp_roles()->get_names();
		$label = isset( $names[ $name ] ) ? translate_user_role( $names[ $name ] ) : $name;
		$full  = $role && Rights::are_full( array( $name => true ) );
		$own   = array( 'edit_posts', 'delete_posts' ); // Without other rights only for drafts of one's own.
		$may   = $role ? array_filter( Rights::WRITE, array( $role, 'has_cap' ) ) : array();
		if ( ! $full && ! array_diff( $may, $own ) ) {
			return self::fine(
				$title,
				$may
					/* translators: %s: name of a user role. */
					? sprintf( __( 'Visitors can make an account and get the role %s. They can write drafts with it, but not publish them. If you do not need that, Subscriber is the safer role.', 'towerhound' ), $label )
					/* translators: %s: name of a user role. */
					: sprintf( __( 'Visitors can make an account and get the role %s, which cannot do much.', 'towerhound' ), $label )
			);
		}
		return self::item(
			$full ? 'high' : 'medium',
			$title,
			/* translators: %s: name of a user role. */
			sprintf( __( 'Everybody can make an account on your site and gets the role %s.', 'towerhound' ), $label ),
			$full
				? __( 'Whoever registers can take over your site. Attackers look for sites with this setting, and some change it themselves to come back later.', 'towerhound' )
				: __( 'Whoever registers gets rights that only people you know should have, such as to publish, to upload files or to manage a part of the site. Many gaps in plugins are open only to users with such rights.', 'towerhound' ),
			$full
				? __( 'Under Settings, General, set “New User Default Role” to Subscriber. If you need no registration, also switch off “Anyone can register”. Then look through the list of users for administrators you do not know.', 'towerhound' )
				: __( 'Under Settings, General, set “New User Default Role” to Subscriber. If you need no registration, also switch off “Anyone can register”.', 'towerhound' ),
			array( __( 'Open the general settings', 'towerhound' ), admin_url( 'options-general.php' ) )
		);
	}
}
