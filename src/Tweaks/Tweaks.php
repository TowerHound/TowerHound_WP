<?php
/**
 * Security tweaks that work inside WordPress.
 *
 * @package TowerHound
 */

namespace TowerHound\Tweaks;

use TowerHound\Support\Settings;

defined( 'ABSPATH' ) || exit;

/**
 * Turns off parts of WordPress that attackers like and many sites do not need. All of it is off until an administrator
 * switches it on.
 *
 * Nothing here changes a file or a setting of WordPress. The tweaks are hooks, so they are gone as soon as they are switched
 * off or the plugin does not run, and they work in the same way on every web server. Uploads has the one that needs the server.
 */
final class Tweaks {

	/** Errors of a login that tell whether an account exists. */
	const TELLING_ERRORS = array( 'invalid_username', 'invalid_email', 'incorrect_password' );

	/**
	 * Registers the hooks of the tweaks that are switched on.
	 *
	 * @param string[] $names Names, see Settings::TWEAKS.
	 */
	public static function register( array $names ) {
		foreach ( $names as $name ) {
			switch ( $name ) {
				case 'xmlrpc':
					if ( defined( 'XMLRPC_REQUEST' ) && XMLRPC_REQUEST ) {
						self::refuse_xmlrpc();
					}
					remove_action( 'wp_head', 'rsd_link' );
					add_filter( 'pings_open', '__return_false', 99 ); // WordPress and themes name xmlrpc.php where pings are open.
					break;

				case 'file_editor':
					add_filter( 'map_meta_cap', array( __CLASS__, 'without_editor' ), 99, 2 );
					break;

				case 'user_names':
					add_action( 'parse_request', array( __CLASS__, 'without_author_number' ), 99 );
					add_filter( 'rest_request_before_callbacks', array( __CLASS__, 'without_user_list' ), 99, 3 );
					add_filter( 'wp_sitemaps_add_provider', array( __CLASS__, 'without_user_sitemap' ), 99, 2 );
					add_filter( 'oembed_response_data', array( __CLASS__, 'without_embed_author' ), 99 );
					add_filter( 'comment_class', array( __CLASS__, 'without_comment_author' ), 99 );
					break;

				case 'login_errors':
					// After LoginGuard, whose message about a lockout stays.
					add_filter( 'authenticate', array( __CLASS__, 'without_hint' ), 100 );
					add_filter( 'rest_authentication_errors', array( __CLASS__, 'without_hint' ), 100 );
					break;

				case 'app_passwords':
					add_filter( 'wp_is_application_passwords_available', '__return_false', 99 );
					break;
			}
		}
	}

	/**
	 * Whether something other than the setting decides about a tweak.
	 *
	 * @param string $name Name.
	 * @return string "on" or "off", empty when the setting decides.
	 */
	public static function fixed( $name ) {
		if ( 'file_editor' === $name && ( ( defined( 'DISALLOW_FILE_EDIT' ) && DISALLOW_FILE_EDIT ) || ( defined( 'DISALLOW_FILE_MODS' ) && DISALLOW_FILE_MODS ) ) ) {
			return 'on';
		}
		if ( 'app_passwords' === $name && ! class_exists( 'WP_Application_Passwords' ) ) {
			return 'off'; // WordPress before 5.6 has none.
		}
		return '';
	}

	/**
	 * Whether a tweak is in force.
	 *
	 * @param string $name Name, see Settings::TWEAKS.
	 * @return bool
	 */
	public static function is_on( $name ) {
		$fixed = self::fixed( $name );
		return '' === $fixed ? (bool) Settings::get( 'tweak_' . $name ) : 'on' === $fixed;
	}

	/**
	 * Answers a request to xmlrpc.php and ends it. The filter xmlrpc_enabled of WordPress would leave the methods that need no
	 * login, such as pingbacks.
	 */
	private static function refuse_xmlrpc() {
		status_header( 403 );
		nocache_headers();
		header( 'Content-Type: text/plain; charset=UTF-8' );
		echo 'XML-RPC is switched off on this site.';
		exit;
	}

	/**
	 * Takes the capabilities of the plugin and theme file editor from everybody. Updates and installations need others.
	 *
	 * @param string[] $caps Capabilities that are needed.
	 * @param string   $cap  Capability that is asked for.
	 * @return string[]
	 */
	public static function without_editor( $caps, $cap ) {
		if ( in_array( $cap, array( 'edit_files', 'edit_plugins', 'edit_themes' ), true ) ) {
			$caps[] = 'do_not_allow';
		}
		return $caps;
	}

	/**
	 * Answers visitors who ask for an author by number (?author=1) with "not found". WordPress would redirect them to an address
	 * with the user name.
	 *
	 * @param \WP $wp Request.
	 */
	public static function without_author_number( $wp ) {
		if ( ! empty( $wp->query_vars['author'] ) && ! is_admin() && ! is_user_logged_in() ) {
			$wp->query_vars = array( 'error' => '404' );
		}
	}

	/**
	 * Refuses the list of users in the REST API to visitors.
	 *
	 * @param mixed            $response Response so far.
	 * @param array            $handler  Route handler.
	 * @param \WP_REST_Request $request  Request.
	 * @return mixed
	 */
	public static function without_user_list( $response, $handler, $request ) {
		// WordPress does not tell upper and lower case apart in routes.
		if ( is_wp_error( $response ) || is_user_logged_in() || ! preg_match( '~^/wp/v2/users(?:/|$)~i', $request->get_route() ) ) {
			return $response;
		}
		return new \WP_Error( 'rest_user_cannot_view', __( 'You have to log in to see the users of this site.', 'towerhound' ), array( 'status' => 401 ) );
	}

	/**
	 * Leaves the users out of the sitemap of WordPress.
	 *
	 * @param mixed  $provider Provider of a part of the sitemap.
	 * @param string $name     Name of the part.
	 * @return mixed
	 */
	public static function without_user_sitemap( $provider, $name ) {
		return 'users' === $name ? false : $provider;
	}

	/**
	 * Names the site instead of the author when another site embeds a post.
	 *
	 * @param array $data Data for the other site.
	 * @return array
	 */
	public static function without_embed_author( $data ) {
		$data['author_name'] = get_bloginfo( 'name' );
		$data['author_url']  = home_url( '/' );
		return $data;
	}

	/**
	 * Removes the class with the user name that WordPress gives to comments of users.
	 *
	 * @param string[] $classes Classes of a comment.
	 * @return string[]
	 */
	public static function without_comment_author( $classes ) {
		return is_user_logged_in() ? $classes : array_values( preg_grep( '/^comment-author-/', (array) $classes, PREG_GREP_INVERT ) );
	}

	/**
	 * Replaces an error that tells whether an account exists. All of them get the same code too, because WordPress keeps the name
	 * in the login form only if the password was wrong.
	 *
	 * @param mixed $result User, error or something else.
	 * @return mixed
	 */
	public static function without_hint( $result ) {
		if ( ! is_wp_error( $result ) || ! in_array( $result->get_error_code(), self::TELLING_ERRORS, true ) ) {
			return $result;
		}
		return new \WP_Error( 'incorrect_password', __( '<strong>Error:</strong> The user name, the email address or the password is not correct.', 'towerhound' ), $result->get_error_data() );
	}
}
