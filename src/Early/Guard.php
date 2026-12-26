<?php
/**
 * Firewall for PHP files that do not load WordPress.
 *
 * @package TowerHound
 */

namespace TowerHound\Early;

use TowerHound\Firewall\Blocks;
use TowerHound\Firewall\Exceptions;
use TowerHound\Firewall\Inspection;
use TowerHound\Firewall\Request;
use TowerHound\Firewall\Rules;
use TowerHound\Support\Ip;

defined( 'ABSPATH' ) || defined( 'TOWERHOUND_EARLY' ) || exit;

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
	const ADMIN = array( 'about', 'admin', 'admin-ajax', 'admin-post', 'async-upload', 'authorize-application', 'comment', 'contribute', 'credits', 'customize', 'edit', 'edit-comments', 'edit-tags', 'erase-personal-data', 'export', 'export-personal-data', 'font-library', 'freedoms', 'import', 'index', 'link', 'link-add', 'link-manager', 'media', 'media-new', 'media-upload', 'my-sites', 'nav-menus', 'network', 'options', 'options-connectors', 'options-discussion', 'options-general', 'options-media', 'options-permalink', 'options-privacy', 'options-reading', 'options-writing', 'plugin-editor', 'plugin-install', 'plugins', 'post', 'post-new', 'press-this', 'privacy', 'privacy-policy-guide', 'profile', 'revision', 'site-editor', 'site-health', 'term', 'theme-editor', 'theme-install', 'themes', 'tools', 'update', 'update-core', 'upload', 'user-edit', 'user-new', 'users', 'widgets' );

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
		if ( in_array( $path, self::ENTRIES, true ) || ( preg_match( '~^wp-admin/([a-z-]+)\.php$~D', $path, $found ) && in_array( $found[1], self::ADMIN, true ) ) ) {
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
			self::refuse( $data, 'address' );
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
				self::refuse( $data, 'attack' );
			}
		}
	}

	/**
	 * Sends the block response and ends the request.
	 *
	 * @param array  $data Result of Snapshot::read().
	 * @param string $why  "attack" or "address".
	 */
	private static function refuse( array $data, $why ) {
		if ( ! headers_sent() ) {
			http_response_code( 403 );
			header( 'Content-Type: text/html; charset=UTF-8' );
			header( 'Cache-Control: no-cache, must-revalidate, max-age=0, no-store, private' );
			header( 'Expires: Wed, 11 Jan 1984 05:00:00 GMT' );
			header( 'X-Robots-Tag: noindex' );
		}
		$text = function ( $name ) use ( $data ) {
			return htmlspecialchars( $data['texts'][ $name ], ENT_QUOTES, 'UTF-8' );
		};
		// phpcs:disable WordPress.Security.EscapeOutput.OutputNotEscaped -- escaped above; WordPress is not there.
		echo '<!DOCTYPE html><html lang="' . $text( 'lang' ) . '" dir="' . $text( 'dir' ) . '"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><title>' . $text( 'title' ) . '</title>'
			. '<style>body{max-width:700px;margin:50px auto;padding:1em 2em;font:14px/1.5 -apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif;color:#3c434a;background:#fff}h1{font-size:24px;color:#1d2327}</style></head><body><main><h1>' . $text( 'title' ) . '</h1><p>' . $text( $why ) . '</p></main></body></html>';
		// phpcs:enable WordPress.Security.EscapeOutput.OutputNotEscaped
		exit;
	}
}
