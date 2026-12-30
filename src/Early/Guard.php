<?php
/**
 * Firewall for PHP files that do not load WordPress.
 *
 * @package TowerHound
 */

namespace TowerHound\Early;

use TowerHound\Firewall\BlockPage;
use TowerHound\Firewall\Blocks;
use TowerHound\Firewall\CountryList;
use TowerHound\Firewall\Exceptions;
use TowerHound\Firewall\Inspection;
use TowerHound\Firewall\IpList;
use TowerHound\Firewall\Request;
use TowerHound\Firewall\Rules;
use TowerHound\Support\Ip;

if ( ! defined( 'TOWERHOUND_EARLY' ) ) {
	defined( 'ABSPATH' ) || exit;
}

/**
 * Checks a request before the PHP file that it asks for runs.
 *
 * Requests to WordPress itself are left to Firewall\Firewall, which knows the user and has the database. So nothing here
 * can keep anybody out of WordPress, and with it out of the switch that turns this off.
 *
 * There is no WordPress and no database here. Everything it goes by was written to a file by Snapshot, and what it finds goes
 * to a file as well, see Spool. ABSPATH must not be defined: plugins look at it to refuse requests that go straight to their
 * files.
 */
final class Guard {

	/** Files in the WordPress folder that load all plugins. */
	const ENTRIES = array( 'index.php', 'wp-activate.php', 'wp-blog-header.php', 'wp-comments-post.php', 'wp-cron.php', 'wp-links-opml.php', 'wp-login.php', 'wp-mail.php', 'wp-signup.php', 'wp-trackback.php', 'xmlrpc.php' );

	/**
	 * The same in wp-admin, without the extension. A file that is missing here is checked twice, which does no harm. The ones for
	 * the setup and for scripts and styles are not here, because they do not load plugins.
	 */
	const ADMIN = array( 'about', 'admin', 'admin-ajax', 'admin-post', 'async-upload', 'authorize-application', 'comment', 'contribute', 'credits', 'customize', 'edit', 'edit-comments', 'edit-tags', 'erase-personal-data', 'export', 'export-personal-data', 'font-library', 'freedoms', 'import', 'index', 'link', 'link-add', 'link-manager', 'media', 'media-new', 'media-upload', 'ms-admin', 'ms-delete-site', 'ms-edit', 'ms-options', 'ms-sites', 'ms-themes', 'ms-upgrade-network', 'ms-users', 'my-sites', 'nav-menus', 'network', 'options', 'options-connectors', 'options-discussion', 'options-general', 'options-media', 'options-permalink', 'options-privacy', 'options-reading', 'options-writing', 'plugin-editor', 'plugin-install', 'plugins', 'post', 'post-new', 'press-this', 'privacy', 'privacy-policy-guide', 'profile', 'revision', 'site-editor', 'site-health', 'term', 'theme-editor', 'theme-install', 'themes', 'tools', 'update', 'update-core', 'upload', 'user-edit', 'user-new', 'users', 'widgets' );

	/** The same in wp-admin/network and wp-admin/user. The page that turns this off is one of them in a network. */
	const NETWORK_ADMIN = array( 'about', 'admin', 'contribute', 'credits', 'edit', 'freedoms', 'index', 'plugin-editor', 'plugin-install', 'plugins', 'privacy', 'profile', 'settings', 'setup', 'site-info', 'site-new', 'site-settings', 'site-themes', 'site-users', 'sites', 'theme-editor', 'theme-install', 'themes', 'update', 'update-core', 'upgrade', 'user-edit', 'user-new', 'users' );

	/**
	 * Whether the rules were compared with this request. Firewall\Firewall does not do it again then.
	 *
	 * @var bool
	 */
	private static $has_inspected = false;

	/**
	 * See $has_inspected.
	 *
	 * @return bool
	 */
	public static function has_inspected() {
		return self::$has_inspected;
	}

	/**
	 * Whether the request is for a PHP file of this site that WordPress does not check itself.
	 *
	 * @param string $root   The WordPress folder.
	 * @param array  $server Server variables.
	 * @return bool
	 */
	public static function is_needed( $root, array $server ) {
		$asked = isset( $server['SCRIPT_FILENAME'] ) && is_string( $server['SCRIPT_FILENAME'] ) ? $server['SCRIPT_FILENAME'] : '';
		$file  = '' === $asked ? false : realpath( $asked );
		$root  = rtrim( (string) realpath( $root ), '/' );
		if ( false === $file || '' === $root ) {
			return true;
		}
		$path = 0 === strpos( $file, $root . '/' ) ? substr( $file, strlen( $root ) + 1 ) : '';
		if ( in_array( $path, self::ENTRIES, true ) || ( preg_match( '~^wp-admin/(network/|user/)?([a-z-]+)\.php$~D', $path, $found ) && in_array( $found[2], '' === $found[1] ? self::ADMIN : self::NETWORK_ADMIN, true ) ) ) {
			return false;
		}
		// Up to the WordPress folder. A folder on the way can be a link to a place outside of it.
		$dir = dirname( '' === $path ? $asked : $file );
		for ( $i = 0; $i < 50; $i++ ) {
			if ( realpath( $dir ) === $root ) {
				return true;
			}
			if ( is_file( $dir . '/wp-load.php' ) ) {
				return false; // Another WordPress in a folder of this one has its own users and its own firewall.
			}
			$up = dirname( $dir );
			if ( $up === $dir ) {
				break;
			}
			$dir = $up;
		}
		return false; // Some servers keep a PHP setting for the next site that the same process works for.
	}

	/**
	 * Checks the request. Returns when it may go on.
	 *
	 * The order and the results are those of Firewall\Firewall. Requests are not counted for the request limit here.
	 *
	 * @param string $file File written by Snapshot.
	 */
	public static function check( $file ) {
		$data = Snapshot::read( $file );
		if ( ! $data ) {
			return;
		}
		Ip::use_network( $data['network'] );
		$ip = Ip::client( $data['ip_source'] );
		Ip::use_network( null ); // The file that runs next may load WordPress.
		if ( '' !== $ip && Ip::in_ranges( $ip, $data['allowed'] ) ) {
			return;
		}
		// phpcs:ignore WordPress.Security.ValidatedSanitizedInput, WordPress.Security.NonceVerification -- compared with the rules, which need the original; Log::sanitize() cleans what is stored.
		$request = new Request( $_SERVER, $_GET, $_POST );
		$pass    = Snapshot::pass( $data, $_COOKIE ); // phpcs:ignore WordPress.Security.ValidatedSanitizedInput -- only a checksum of it is compared.
		$range   = Blocks::match( $data['blocks'], $ip );
		if ( '' !== $range && Snapshot::ADMIN !== $pass ) {
			Spool::add( dirname( $file ), Spool::ONCE, $request->entry( $ip, 'ip.blocked', 'address', '', $range ) );
			self::refuse( 'address' );
		}
		// A copy that an older version of the plugin wrote does not have the list.
		if ( ! empty( $data['ip_list'] ) && Snapshot::ADMIN !== $pass && IpList::has( $data['ip_list'], $ip ) && ! Ip::in_ranges( $ip, $data['own'] ) ) {
			Spool::add( dirname( $file ), $data['log_only'] ? Spool::ONCE_LOG_ONLY : Spool::ONCE, $request->entry( $ip, 'ip.listed', 'list', '', '' ) );
			if ( ! $data['log_only'] ) {
				self::refuse( 'listed' );
			}
		}
		if ( ! empty( $data['countries'] ) && Snapshot::ADMIN !== $pass ) {
			$country = CountryList::code_of( $data['country_file'], $ip );
			if ( in_array( $country, $data['countries'], true ) && ! Ip::in_ranges( $ip, $data['own'] ) ) {
				Spool::add( dirname( $file ), $data['log_only'] ? Spool::ONCE_LOG_ONLY : Spool::ONCE, $request->entry( $ip, 'ip.country', 'country', '', $country ) );
				if ( ! $data['log_only'] ) {
					$head = CountryList::head( $data['country_file'] );
					self::refuse( 'country', $head ? $head['sources'][0] : null );
				}
			}
		}
		if ( ! $data['inspect'] || '' !== $pass ) {
			return;
		}

		$exceptions          = null;
		$inspection          = new Inspection(
			null === $data['rules'] ? Rules::built_in() : $data['rules'],
			function ( $rule, $location ) use ( $request, $data, &$exceptions ) {
				if ( null === $exceptions ) {
					$exceptions = Exceptions::select( $data['exceptions'], $request->path(), $request->server( 'REQUEST_URI' ), $request->target() );
				}
				return Exceptions::cover( $exceptions, $rule, $location );
			}
		);
		$matches             = $inspection->run( $request->parts() );
		self::$has_inspected = true;
		foreach ( $matches as $match ) {
			$entry = $request->entry( $ip, $match['id'], $match['category'], $match['location'], $match['excerpt'] );
			if ( Rules::BLOCK !== $match['action'] ) {
				Spool::add( dirname( $file ), Rules::RECORD === $match['action'] ? Spool::RECORDED : Spool::UNCHECKED, $entry );
				continue;
			}
			Spool::add( dirname( $file ), $data['log_only'] ? Spool::LOG_ONLY : Spool::REFUSED, $entry );
			if ( ! $data['log_only'] ) {
				self::refuse( 'attack' );
			}
		}
	}

	/**
	 * Sends the block response and ends the request. The page is that of Firewall\Firewall, without the name of the site,
	 * which only the database has.
	 *
	 * @param string     $why    "attack", "address", "listed" or "country".
	 * @param array|null $source See BlockPage::html().
	 */
	private static function refuse( $why, $source = null ) {
		if ( ! headers_sent() ) {
			http_response_code( 403 );
			header( 'Content-Type: text/html; charset=UTF-8' );
			header( 'Cache-Control: no-cache, must-revalidate, max-age=0, no-store, private' );
			header( 'Expires: Wed, 11 Jan 1984 05:00:00 GMT' );
			header( 'X-Robots-Tag: noindex' );
		}
		require_once dirname( __DIR__ ) . '/Firewall/BlockPage.php'; // Not needed for the requests that may go on.
		// phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- BlockPage escapes what it is given.
		echo BlockPage::html( $why, 403, BlockPage::texts( $why ), '', 'en', false, $source );
		exit;
	}
}
