<?php
/**
 * Changes for the activity log.
 *
 * @package TowerHound
 */

namespace TowerHound\Activity;

use TowerHound\Support\Network;

defined( 'ABSPATH' ) || exit;

/**
 * Notices changes to users, plugins, themes, WordPress and important settings.
 *
 * It sees what goes through the functions of WordPress, and looks at what they store rather than at what they report: a role that is
 * written as user meta and a plugin that is switched on silently are noticed as well. Who writes to the database or to the files
 * directly is not noticed here; changed files are up to the scanner.
 */
final class Recorder {

	/** Roles that an entry about changed roles names at most. A longer text might not fit into the table. */
	const MAX_ROLES = 10;

	/** Options whose changes are recorded => whether the value is shown. Email addresses are not stored. */
	const OPTIONS = array(
		'siteurl'            => true,
		'home'               => true,
		'users_can_register' => true,
		'default_role'       => true,
		'registration'       => true,
		'admin_email'        => false,
	);

	/**
	 * Users whose rights change in this request: "site:user" => {row: entry about that, event: its event, is_new: whether the user is new,
	 * is_full: whether they became an administrator, before and now: see Rights::stored()}.
	 *
	 * @var array[]
	 */
	private static $rights_of = array();

	/**
	 * Entries about passwords in this request: user => row.
	 *
	 * @var int[]
	 */
	private static $passwords = array();

	/**
	 * Users who are being deleted from the network: ID => true.
	 *
	 * @var bool[]
	 */
	private static $deleted = array();

	/**
	 * Users who are being taken off a site, or deleted where there is only one: "site:user" => true.
	 *
	 * @var bool[]
	 */
	private static $removed = array();

	/**
	 * Theme that the files of the current one build on, if that was changed: {before, now}.
	 *
	 * @var string[]
	 */
	private static $parent = array();

	/**
	 * Plugins and themes before they are replaced or deleted: "plugin:file" or "theme:folder" => {name, version}.
	 *
	 * @var array[]
	 */
	private static $software = array();

	/**
	 * Version of WordPress at the start of the request.
	 *
	 * @var string
	 */
	private static $core = '';

	/**
	 * Roles at the start of the request, if they were changed: site => {actor, before, after}.
	 *
	 * @var array[]
	 */
	private static $rights = array();

	/**
	 * Registers the hooks.
	 */
	public static function register() {
		self::$core = (string) $GLOBALS['wp_version'];
		$hooks      = array(
			'user_register'                  => array( 'user_created', 1 ),
			'add_user_meta'                  => array( 'before_adding', 2 ),
			'update_user_meta'               => array( 'before_rights', 3 ),
			'delete_user_meta'               => array( 'before_rights', 3 ),
			'added_user_meta'                => array( 'after_rights', 3 ),
			'updated_user_meta'              => array( 'after_rights', 3 ),
			'deleted_user_meta'              => array( 'after_deleting', 3 ),
			'delete_user'                    => array( 'user_deleted', 1 ),
			'wpmu_delete_user'               => array( 'network_user_deleted', 1 ),
			'remove_user_from_blog'          => array( 'user_removed', 2 ),
			'profile_update'                 => array( 'profile_updated', 2 ),
			'after_password_reset'           => array( 'password_reset', 1 ),
			'wp_set_password'                => array( 'password_set', 3 ),
			'wp_create_application_password' => array( 'app_password_added', 2 ),
			'wp_delete_application_password' => array( 'app_password_deleted', 2 ),
			'delete_plugin'                  => array( 'remember_plugin', 1 ),
			'deleted_plugin'                 => array( 'plugin_deleted', 2 ),
			'delete_theme'                   => array( 'remember_theme', 1 ),
			'deleted_theme'                  => array( 'theme_deleted', 2 ),
			'_core_updated_successfully'     => array( 'core_updated', 1 ),
			'added_option'                   => array( 'option_added', 2 ),
			'updated_option'                 => array( 'option_updated', 3 ),
			'shutdown'                       => array( 'finish', 0 ),
		);
		if ( Network::is_on() ) { // Elsewhere these are options like all others, and WordPress reports them twice.
			$hooks['add_site_option']    = array( 'site_option_added', 2 );
			$hooks['update_site_option'] = array( 'site_option_updated', 3 );
		}
		foreach ( $hooks as $hook => $handler ) {
			add_action( $hook, array( __CLASS__, $handler[0] ), 10, $handler[1] );
		}
		// Both only read. The first one runs before the files are replaced, the second one after that worked.
		add_filter( 'upgrader_package_options', array( __CLASS__, 'before_install' ), PHP_INT_MAX );
		add_filter( 'upgrader_post_install', array( __CLASS__, 'after_install' ), PHP_INT_MAX, 3 );
	}

	/* ---- Users ---- */

	/**
	 * Finds a user. A plugin can change one before WordPress has loaded the function for that.
	 *
	 * @param int $id User.
	 * @return \WP_User|false
	 */
	private static function user( $id ) {
		if ( function_exists( 'get_userdata' ) ) {
			return get_userdata( $id );
		}
		$user = new \WP_User( $id );
		return $user->exists() ? $user : false;
	}

	/**
	 * Adds an entry about a user. What somebody changes about their own account is limited, see Journal::add_own().
	 *
	 * @param string   $event  Key of Journal::EVENTS.
	 * @param int      $id     User that it is about.
	 * @param string[] $detail See Journal::add().
	 * @param bool     $is_own Whether the user did it. During a login nobody is logged in yet.
	 * @return int Row.
	 */
	public static function about_user( $event, $id, array $detail = array(), $is_own = false ) {
		$user  = self::user( $id );
		$entry = array(
			'subject' => $user ? $user->user_login : '#' . (int) $id,
			'detail'  => $detail,
			'pool'    => Rights::pool_of( $user ),
		);
		if ( $is_own ) {
			$entry['user'] = $user;
		}
		// Nobody is logged in while a password is reset.
		$is_own = $is_own || in_array( Journal::actor()['user_id'], array( 0, (int) $id ), true );
		return $user && $is_own ? Journal::add_own( $event, $user, $entry ) : Journal::add( $event, $entry );
	}

	/**
	 * A new user. WordPress gives the role first, so there is an entry about that already.
	 *
	 * @param int $id User.
	 */
	public static function user_created( $id ) {
		$site  = get_current_blog_id();
		$place = "$site:$id";
		if ( ! isset( self::$rights_of[ $place ] ) ) {
			self::$rights_of[ $place ] = self::unchanged( array() );
		}
		self::$rights_of[ $place ]['is_new'] = true;
		self::compare( $site, (int) $id );
	}

	/**
	 * Notes the rights of a user before they get new ones.
	 *
	 * @param int    $id  User.
	 * @param string $key Key of the user meta.
	 */
	public static function before_adding( $id, $key ) {
		self::before_rights( 0, $id, $key );
	}

	/**
	 * Notes the rights of a user before they change. This looks at what WordPress stores, and not at the hooks for roles: a plugin, or
	 * malicious code, can write the rights without these, and a single capability has no hook.
	 *
	 * @param int|int[] $row Unused.
	 * @param int       $id  User.
	 * @param string    $key Key of the user meta.
	 */
	public static function before_rights( $row, $id, $key ) {
		foreach ( $id > 0 ? Rights::sites_of( $id, $key ) : array() as $site ) {
			if ( ! isset( self::$rights_of[ "$site:$id" ] ) ) {
				self::$rights_of[ "$site:$id" ] = self::unchanged( Rights::stored( $id, $site ) );
			}
		}
	}

	/**
	 * Start of an entry about rights, see $rights_of.
	 *
	 * @param bool[] $now See Rights::stored().
	 * @return array
	 */
	private static function unchanged( array $now ) {
		return array(
			'row'     => 0,
			'event'   => '',
			'is_new'  => false,
			'is_full' => false,
			'before'  => $now,
			'now'     => $now,
		);
	}

	/**
	 * The rights of a user changed.
	 *
	 * @param int|int[] $row Unused.
	 * @param int       $id  User.
	 * @param string    $key Key of the user meta.
	 */
	public static function after_rights( $row, $id, $key ) {
		foreach ( self::noted_sites( $id, $key ) as $site ) {
			self::compare_on( $site, (int) $id );
		}
	}

	/**
	 * Sites for which before_rights() noted the rights of a user, and that a key may concern. After a deletion the key is gone.
	 *
	 * @param int    $id  User.
	 * @param string $key Key of the user meta.
	 * @return int[]
	 */
	private static function noted_sites( $id, $key ) {
		$sites = array();
		if ( Rights::is_plain( (string) $key ) ) {
			foreach ( Rights::sites_of( $id, $key ) as $site ) {
				if ( isset( self::$rights_of[ "$site:$id" ] ) ) {
					$sites[] = $site;
				}
			}
			return $sites;
		}
		foreach ( array_keys( self::$rights_of ) as $place ) {
			list( $site, $user ) = array_map( 'intval', explode( ':', $place ) );
			if ( (int) $id === $user ) {
				$sites[] = $site;
			}
		}
		return $sites;
	}

	/**
	 * Compares the rights of a user on a site, see compare().
	 *
	 * @param int $site Site.
	 * @param int $id   User.
	 */
	private static function compare_on( $site, $id ) {
		$is_other = get_current_blog_id() !== $site;
		if ( $is_other ) {
			switch_to_blog( $site ); // The roles of that site count.
		}
		self::compare( $site, $id );
		if ( $is_other ) {
			restore_current_blog();
		}
	}

	/**
	 * The rest of a user who was deleted or taken off a site goes. That is no change of their rights.
	 *
	 * @param int|int[] $row Unused.
	 * @param int       $id  User.
	 * @param string    $key Key of the user meta.
	 */
	public static function after_deleting( $row, $id, $key ) {
		foreach ( self::noted_sites( $id, $key ) as $site ) {
			$place = $site . ':' . $id;
			if ( isset( self::$deleted[ (int) $id ] ) || isset( self::$removed[ $place ] ) ) {
				unset( self::$rights_of[ $place ], self::$removed[ $place ] );
			} else {
				self::compare_on( $site, (int) $id );
			}
		}
	}

	/**
	 * Adds an entry about the rights of a user on the current site, or corrects the one of this request. WordPress and plugins often
	 * need several steps for one change.
	 *
	 * @param int $site Site.
	 * @param int $id   User.
	 */
	private static function compare( $site, $id ) {
		$entry = self::$rights_of[ "$site:$id" ];
		$now   = Rights::stored( $id, $site );
		if ( $entry['is_full'] && ! Rights::are_full( $now ) ) {
			$entry = self::unchanged( $entry['now'] ); // That somebody was an administrator stays in the log, however short it was.
		}
		$before           = $entry['before'];
		$entry['now']     = $now;
		$entry['is_full'] = Rights::are_full( $now ) && ! Rights::are_full( $before );

		$roles  = array(
			'from' => implode( ', ', Rights::roles( $before ) ),
			'to'   => implode( ', ', Rights::roles( $now ) ),
		);
		$single = Rights::diff( array_diff_key( $before, array_flip( Rights::roles( $before ) ) ), array_diff_key( $now, array_flip( Rights::roles( $now ) ) ) );
		$detail = $roles['from'] !== $roles['to'] ? $roles : array();
		$event  = $detail ? 'role_changed' : 'rights_changed';
		if ( $entry['is_new'] ) {
			$detail = array( 'to' => $roles['to'] );
			$event  = 'user_created';
		}
		if ( '' !== $single ) {
			$detail['rights'] = $single;
		}
		if ( $entry['is_full'] ) {
			$detail['is_full'] = '1';
		}
		if ( ! $detail ) {
			Journal::remove( $entry['row'], $entry['event'] );
			unset( self::$rights_of[ "$site:$id" ] );
			return;
		}
		$user = self::user( $id );
		$row  = array(
			'subject' => $user ? $user->user_login : '#' . $id,
			'detail'  => $detail,
			'pool'    => Rights::pool_on_site( self::more_important( Rights::pool( $before ), Rights::pool( $now ) ) ),
		);
		if ( 0 === $entry['row'] || ! Journal::change( $entry['row'], $event, $row ) ) {
			$entry['row'] = Journal::add( $event, $row );
		}
		$entry['event'] = $event;

		self::$rights_of[ "$site:$id" ] = $entry;
	}

	/**
	 * The pool of two that is pushed out later.
	 *
	 * @param int $one   Pool.
	 * @param int $other Pool.
	 * @return int
	 */
	private static function more_important( $one, $other ) {
		foreach ( array( Journal::IMPORTANT, Journal::STAFF ) as $pool ) {
			if ( $one === $pool || $other === $pool ) {
				return $pool;
			}
		}
		return Journal::VISITORS;
	}

	/**
	 * Roles that a user has on the current site.
	 *
	 * @param int $id User.
	 * @return string
	 */
	private static function roles_of( $id ) {
		return implode( ', ', Rights::roles( Rights::stored( $id, get_current_blog_id() ) ) );
	}

	/**
	 * A user is being deleted. On a network this only takes them off the site.
	 *
	 * @param int $id User.
	 */
	public static function user_deleted( $id ) {
		self::$removed[ get_current_blog_id() . ':' . $id ] = true;
		self::about_user( Network::is_on() ? 'user_removed' : 'user_deleted', $id, array( 'from' => self::roles_of( $id ) ) );
	}

	/**
	 * A user is being deleted from the network.
	 *
	 * @param int $id User.
	 */
	public static function network_user_deleted( $id ) {
		self::$deleted[ (int) $id ] = true;
		self::about_user( 'user_deleted', $id, array( 'from' => self::roles_of( $id ) ) );
	}

	/**
	 * A user is being taken off a site of the network.
	 *
	 * @param int $id   User.
	 * @param int $site Site.
	 */
	public static function user_removed( $id, $site ) {
		if ( isset( self::$deleted[ (int) $id ] ) || isset( self::$removed[ "$site:$id" ] ) ) {
			return; // From all of them, or by deleting them there, and there is an entry for that.
		}
		self::$removed[ "$site:$id" ] = true;
		switch_to_blog( $site );
		self::about_user( 'user_removed', $id, array( 'from' => self::roles_of( $id ) ) );
		restore_current_blog();
	}

	/**
	 * A profile was saved.
	 *
	 * @param int      $id  User.
	 * @param \WP_User $old User before.
	 */
	public static function profile_updated( $id, $old ) {
		$user = self::user( $id );
		if ( ! $user || ! is_object( $old ) ) {
			return;
		}
		if ( $user->user_pass !== $old->user_pass ) {
			self::password_changed( $id );
		}
		if ( $user->user_email !== $old->user_email ) {
			self::about_user( 'email_changed', $id );
		}
	}

	/**
	 * A password was set over the link in an email.
	 *
	 * @param \WP_User $user User.
	 */
	public static function password_reset( $user ) {
		self::password_changed( $user->ID, array( 'how' => 'reset' ) );
	}

	/**
	 * A password was set directly. Since 6.8 WordPress also does that during a login to store the same password in a better way, and
	 * only since 6.7 it says what was stored before.
	 *
	 * @param string        $password Password. It is only compared.
	 * @param int           $id       User.
	 * @param \WP_User|null $old      User before.
	 */
	public static function password_set( $password, $id, $old = null ) {
		if ( $old instanceof \WP_User && ! wp_check_password( $password, $old->user_pass ) ) {
			self::password_changed( $id );
		}
	}

	/**
	 * Adds an entry about a password, once per request.
	 *
	 * @param int      $id     User.
	 * @param string[] $detail See Journal::add().
	 */
	private static function password_changed( $id, array $detail = array() ) {
		if ( ! isset( self::$passwords[ $id ] ) ) {
			self::$passwords[ $id ] = self::about_user( 'password_changed', $id, $detail );
		} elseif ( $detail ) {
			Journal::change( self::$passwords[ $id ], 'password_changed', array( 'detail' => $detail ) );
		}
	}

	/**
	 * Somebody made an application password.
	 *
	 * @param int   $id   User.
	 * @param array $item Application password. Only its name is kept.
	 */
	public static function app_password_added( $id, $item ) {
		self::about_user( 'app_password_added', $id, array( 'name' => isset( $item['name'] ) ? $item['name'] : '' ) );
	}

	/**
	 * Somebody deleted one.
	 *
	 * @param int   $id   User.
	 * @param array $item Application password.
	 */
	public static function app_password_deleted( $id, $item ) {
		self::about_user( 'app_password_deleted', $id, array( 'name' => isset( $item['name'] ) ? $item['name'] : '' ) );
	}

	/* ---- Plugins, themes, WordPress ---- */

	/**
	 * Name and version in the head of a plugin or theme, read from the file and not from a cache.
	 *
	 * @param string $type "plugin" or "theme".
	 * @param string $id   File of the plugin below the folder of plugins, or folder of the theme.
	 * @return string[] {name, version}
	 */
	private static function read( $type, $id ) {
		$file = 'plugin' === $type ? WP_PLUGIN_DIR . '/' . $id : get_theme_root( $id ) . '/' . $id . '/style.css';
		$head = is_file( $file ) ? get_file_data(
			$file,
			array(
				'name'    => 'plugin' === $type ? 'Plugin Name' : 'Theme Name',
				'version' => 'Version',
			)
		) : array();
		return array( empty( $head['name'] ) ? $id : $head['name'], isset( $head['version'] ) ? $head['version'] : '' );
	}

	/**
	 * Plugin files in a folder below the folder of plugins.
	 *
	 * @param string $folder Folder.
	 * @return string[] Files as WordPress names plugins.
	 */
	private static function plugins_in( $folder ) {
		$found = array();
		foreach ( (array) glob( WP_PLUGIN_DIR . '/' . addcslashes( $folder, '*?[]{}\\' ) . '/*.php' ) as $file ) {
			if ( '' !== get_file_data( $file, array( 'name' => 'Plugin Name' ) )['name'] ) {
				$found[] = $folder . '/' . basename( $file );
			}
		}
		return $found;
	}

	/**
	 * Notes which versions are there before something is installed. For an upload it is only clear afterwards what it replaced.
	 *
	 * @param array $options Options of the installation.
	 * @return array The same.
	 */
	public static function before_install( $options ) {
		$extra = isset( $options['hook_extra'] ) && is_array( $options['hook_extra'] ) ? $options['hook_extra'] : array();
		if ( isset( $extra['plugin'] ) ) {
			self::remember_plugin( $extra['plugin'] );
		} elseif ( isset( $extra['theme'] ) ) {
			self::remember_theme( $extra['theme'] );
		} elseif ( isset( $extra['type'] ) && 'plugin' === $extra['type'] && function_exists( 'get_plugins' ) ) {
			array_map( array( __CLASS__, 'remember_plugin' ), array_keys( get_plugins() ) );
		} elseif ( isset( $extra['type'] ) && 'theme' === $extra['type'] ) {
			array_map( array( __CLASS__, 'remember_theme' ), array_map( 'strval', array_keys( wp_get_themes() ) ) );
		}
		return $options;
	}

	/**
	 * Something was installed or updated.
	 *
	 * @param bool|\WP_Error $response Whether it worked.
	 * @param array          $extra    What it is.
	 * @param array          $result   Where it went.
	 * @return bool|\WP_Error The same.
	 */
	public static function after_install( $response, $extra, $result = array() ) {
		if ( is_wp_error( $response ) || ! is_array( $extra ) ) {
			return $response;
		}
		$type   = isset( $extra['type'] ) ? $extra['type'] : '';
		$folder = isset( $result['destination_name'] ) ? (string) $result['destination_name'] : '';
		if ( isset( $extra['plugin'] ) ) {
			self::installed( 'plugin', $extra['plugin'] );
		} elseif ( isset( $extra['theme'] ) ) {
			self::installed( 'theme', $extra['theme'] );
		} elseif ( '' !== $folder && 'plugin' === $type ) {
			$files = self::plugins_in( $folder );
			foreach ( $files ? $files : array( $folder ) as $file ) {
				self::installed( 'plugin', $file );
			}
		} elseif ( '' !== $folder && 'theme' === $type ) {
			self::installed( 'theme', $folder );
		}
		return $response;
	}

	/**
	 * Adds an entry about a new version.
	 *
	 * @param string $type "plugin" or "theme".
	 * @param string $id   See read().
	 */
	private static function installed( $type, $id ) {
		list( $name, $version ) = self::read( $type, $id );
		$detail                 = array( 'to' => $version );
		if ( isset( self::$software[ "$type:$id" ] ) ) {
			$detail['from'] = self::$software[ "$type:$id" ][1];
		}
		self::about_software( $type . ( isset( $detail['from'] ) ? '_updated' : '_installed' ), $name, $detail );
		self::$software[ "$type:$id" ] = array( $name, $version );
	}

	/**
	 * Adds an entry about software.
	 *
	 * @param string   $event  Key of Journal::EVENTS.
	 * @param string   $name   Name of the plugin or theme.
	 * @param string[] $detail See Journal::add().
	 * @param int      $pool   Pool.
	 */
	private static function about_software( $event, $name, array $detail = array(), $pool = Journal::IMPORTANT ) {
		Journal::add(
			$event,
			array(
				'subject' => $name,
				'detail'  => $detail,
				'pool'    => $pool,
			)
		);
	}

	/**
	 * Notes the name and version of a plugin.
	 *
	 * @param string $file Plugin.
	 */
	public static function remember_plugin( $file ) {
		self::$software[ 'plugin:' . $file ] = self::read( 'plugin', $file );
	}

	/**
	 * Notes the name and version of a theme.
	 *
	 * @param string $folder Theme.
	 */
	public static function remember_theme( $folder ) {
		self::$software[ 'theme:' . $folder ] = self::read( 'theme', $folder );
	}

	/**
	 * The list of active plugins changed. This does not wait for the hooks of each plugin, because WordPress leaves them out when it is
	 * asked to be silent, and the list can be written directly.
	 *
	 * @param string[] $before     Plugins before.
	 * @param string[] $after      Plugins now.
	 * @param bool     $is_network Whether these are the plugins for all sites of the network.
	 */
	private static function plugins_changed( array $before, array $after, $is_network ) {
		$before = array_filter( $before, 'is_string' );
		$after  = array_filter( $after, 'is_string' );
		foreach ( array(
			'plugin_activated'   => array_diff( $after, $before ),
			'plugin_deactivated' => array_diff( $before, $after ),
		) as $event => $files ) {
			foreach ( array_unique( $files ) as $file ) {
				self::about_software( $event, self::read( 'plugin', $file )[0], $is_network ? array( 'where' => 'network' ) : array(), $is_network ? Journal::IMPORTANT : Rights::pool_on_site() );
			}
		}
	}

	/**
	 * A plugin was deleted.
	 *
	 * @param string $file       Plugin.
	 * @param bool   $is_deleted Whether that worked.
	 */
	public static function plugin_deleted( $file, $is_deleted ) {
		if ( $is_deleted ) {
			self::deleted( 'plugin', $file );
		}
	}

	/**
	 * A theme was deleted. WordPress tells since 5.8.
	 *
	 * @param string $folder     Theme.
	 * @param bool   $is_deleted Whether that worked.
	 */
	public static function theme_deleted( $folder, $is_deleted ) {
		if ( $is_deleted ) {
			self::deleted( 'theme', $folder );
		}
	}

	/**
	 * Adds an entry about deleted software.
	 *
	 * @param string $type "plugin" or "theme".
	 * @param string $id   See read().
	 */
	private static function deleted( $type, $id ) {
		$known = isset( self::$software[ "$type:$id" ] ) ? self::$software[ "$type:$id" ] : array( $id, '' );
		self::about_software( $type . '_deleted', $known[0], array( 'from' => $known[1] ) );
	}

	/**
	 * Another theme is used.
	 *
	 * @param string $from Folder of the theme before.
	 * @param string $to   Folder of the theme.
	 */
	private static function theme_switched( $from, $to ) {
		self::$parent = array();
		self::about_software( 'theme_switched', self::read( 'theme', $to )[0], array( 'from' => '' === $from ? '' : self::read( 'theme', $from )[0] ), Rights::pool_on_site() );
	}

	/**
	 * WordPress was updated.
	 *
	 * @param string $version New version.
	 */
	public static function core_updated( $version ) {
		$detail = array(
			'from' => self::$core,
			'to'   => $version,
		);
		self::about_software( 'core_updated', 'WordPress', $detail );
		self::$core = (string) $version;
	}

	/* ---- Settings ---- */

	/**
	 * An option was added.
	 *
	 * @param string $name  Option.
	 * @param mixed  $value Value.
	 */
	public static function option_added( $name, $value ) {
		self::option_updated( $name, null, $value );
	}

	/**
	 * A network option was added.
	 *
	 * @param string $name  Option.
	 * @param mixed  $value Value.
	 */
	public static function site_option_added( $name, $value ) {
		self::site_option_updated( $name, $value );
	}

	/**
	 * A network option was changed.
	 *
	 * @param string $name  Option.
	 * @param mixed  $value Value.
	 * @param mixed  $old   Value before.
	 */
	public static function site_option_updated( $name, $value, $old = null ) {
		if ( wp_installing() ) {
			return;
		}
		$name = self::option( (string) $name, true );
		if ( isset( self::OPTIONS[ $name ] ) ) {
			self::setting( $name, $old, $value, Journal::IMPORTANT );
			return;
		}
		$old   = is_array( $old ) ? $old : array();
		$value = is_array( $value ) ? $value : array();
		if ( 'active_sitewide_plugins' === $name ) {
			self::plugins_changed( array_map( 'strval', array_keys( $old ) ), array_map( 'strval', array_keys( $value ) ), true );
		} elseif ( 'site_admins' === $name ) {
			self::network_admins_changed( $old, $value );
		}
	}

	/**
	 * The list of network administrators changed.
	 *
	 * @param string[] $before User names before.
	 * @param string[] $after  User names now.
	 */
	private static function network_admins_changed( array $before, array $after ) {
		$before = array_filter( $before, 'is_string' );
		$after  = array_filter( $after, 'is_string' );
		foreach ( array(
			'super_admin_added'   => array_diff( $after, $before ),
			'super_admin_removed' => array_diff( $before, $after ),
		) as $event => $names ) {
			foreach ( $names as $name ) {
				Journal::add( $event, array( 'subject' => $name ) );
			}
		}
	}

	/**
	 * The option that the database changed for a name, see Rights::is_plain().
	 *
	 * @param string $name       Name that was used. There is a row for it now.
	 * @param bool   $is_network Whether it is an option of the network.
	 * @return string In lower case, as the database finds it in upper case as well. Empty for one that is not recorded, if it had to ask.
	 */
	private static function option( $name, $is_network = false ) {
		global $wpdb;
		if ( Rights::is_plain( $name ) ) {
			return strtolower( $name );
		}
		$names = array_keys( self::OPTIONS );
		$names = array_merge( $names, $is_network ? array( 'active_sitewide_plugins', 'site_admins' ) : array( 'active_plugins', 'stylesheet', 'template', strtolower( $wpdb->get_blog_prefix() ) . 'user_roles' ) );
		$cases = '';
		foreach ( $names as $known ) {
			$cases .= $wpdb->prepare( ' WHEN %s THEN %s', $known, $known );
		}
		$table  = $is_network ? $wpdb->sitemeta : $wpdb->options;
		$column = $is_network ? 'meta_key' : 'option_name';
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery, WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- the parts are prepared, and only the database knows which names are the same to it.
		return (string) $wpdb->get_var( "SELECT CASE {$column}{$cases} END FROM {$table} WHERE " . $wpdb->prepare( "{$column} = %s", $name ) . ' LIMIT 1' );
	}

	/**
	 * An option was changed.
	 *
	 * @param string $name  Option.
	 * @param mixed  $old   Value before, null for none.
	 * @param mixed  $value Value.
	 */
	public static function option_updated( $name, $old, $value ) {
		if ( wp_installing() || doing_action( 'wp_initialize_site' ) ) {
			return; // A new site of a network gets all of its options that way.
		}
		$name = self::option( (string) $name );
		if ( isset( self::OPTIONS[ $name ] ) ) {
			self::setting( $name, $old, $value, Rights::pool_on_site() );
		} elseif ( 'active_plugins' === $name ) {
			self::plugins_changed( is_array( $old ) ? $old : array(), is_array( $value ) ? $value : array(), false );
		} elseif ( 'stylesheet' === $name ) {
			self::theme_switched( self::in_words( $old ), self::in_words( $value ) );
		} elseif ( 'template' === $name ) {
			self::$parent = array( self::in_words( $old ), self::in_words( $value ) ); // Mostly the theme itself is next.
		} elseif ( 'user_roles' === substr( $name, -10 ) && is_array( $value ) && strtolower( $GLOBALS['wpdb']->get_blog_prefix() . 'user_roles' ) === $name ) {
			$site = get_current_blog_id();
			if ( ! isset( self::$rights[ $site ] ) ) {
				self::$rights[ $site ] = array( Journal::actor(), is_array( $old ) ? $old : array(), array() );
			}
			self::$rights[ $site ][2] = $value; // Plugins change one capability at a time, so there is one entry in the end.
		}
	}

	/**
	 * Adds an entry about a setting of WordPress.
	 *
	 * @param string $name  Option, a key of OPTIONS.
	 * @param mixed  $old   Value before.
	 * @param mixed  $value Value.
	 * @param int    $pool  Pool.
	 */
	private static function setting( $name, $old, $value, $pool ) {
		$detail = ! self::OPTIONS[ $name ] ? array() : array(
			'from' => is_scalar( $old ) ? $old : '',
			'to'   => is_scalar( $value ) ? $value : '',
		);
		if ( 'default_role' === $name && is_scalar( $value ) && Rights::are_full( array( (string) $value => true ) ) ) {
			$detail['is_full'] = '1'; // Whoever registers is an administrator then.
		}
		Journal::add(
			'setting_changed',
			array(
				'subject' => $name,
				'detail'  => $detail,
				'pool'    => $pool,
			)
		);
	}

	/**
	 * Adds entries about the settings of TowerHound.
	 *
	 * @param array $before Settings before.
	 * @param array $after  Settings now.
	 */
	public static function own_settings( array $before, array $after ) {
		foreach ( $after as $name => $value ) {
			$old = isset( $before[ $name ] ) ? $before[ $name ] : null;
			if ( $old !== $value ) {
				self::own_setting( $name, self::in_words( $old ), self::in_words( $value ) );
			}
		}
	}

	/**
	 * Adds an entry about a setting or a protection of TowerHound.
	 *
	 * @param string $name Name.
	 * @param string $from Value before.
	 * @param string $to   Value now.
	 */
	public static function own_setting( $name, $from = '', $to = '' ) {
		Journal::add(
			'towerhound_changed',
			array(
				'subject' => $name,
				'detail'  => array(
					'from' => $from,
					'to'   => $to,
				),
			)
		);
	}

	/**
	 * Value as it is stored here. Of a list only the number of its entries, because it can be long.
	 *
	 * @param mixed $value Value.
	 * @return string
	 */
	private static function in_words( $value ) {
		if ( is_bool( $value ) ) {
			return $value ? 'on' : 'off';
		}
		return is_array( $value ) ? '(' . count( $value ) . ')' : (string) $value;
	}

	/**
	 * Adds the entries about changed roles, and about a theme of which only the files it builds on were changed.
	 */
	public static function finish() {
		if ( self::$parent ) {
			self::theme_switched( ...self::$parent );
		}
		foreach ( self::$rights as $site => $change ) {
			$detail = self::compare_rights( $change[1], $change[2] );
			if ( $detail ) {
				Journal::add(
					'roles_edited',
					array(
						'actor'   => $change[0],
						'subject' => implode( ', ', array_diff( array_map( 'strval', array_keys( $detail ) ), array( '' ) ) ),
						'detail'  => $detail,
						'pool'    => Rights::pool_on_site(),
					)
				);
			}
		}
		self::$rights = array();
	}

	/**
	 * Says which capabilities the roles got and lost. Roles that got the rights of an administrator come first, because there can be more
	 * than are listed.
	 *
	 * @param array $before Roles before, as WordPress stores them.
	 * @param array $after  Roles now.
	 * @return string[] Role => "+edit_users, -read". The empty role has the number of those that are not listed, if there are any.
	 */
	public static function compare_rights( array $before, array $after ) {
		$full  = array();
		$other = array();
		foreach ( array_unique( array_merge( array_keys( $before ), array_keys( $after ) ) ) as $role ) {
			$old  = isset( $before[ $role ]['capabilities'] ) ? (array) $before[ $role ]['capabilities'] : array();
			$new  = isset( $after[ $role ]['capabilities'] ) ? (array) $after[ $role ]['capabilities'] : array();
			$text = Rights::diff( $old, $new );
			if ( '' !== $text || isset( $before[ $role ] ) !== isset( $after[ $role ] ) ) {
				$role = '' === $role ? '?' : $role;
				if ( Rights::diff_is_full( $text ) ) {
					$full[ $role ] = $text;
				} else {
					$other[ $role ] = $text;
				}
			}
		}
		$all   = $full + $other;
		$found = array_slice( $all, 0, self::MAX_ROLES, true );
		if ( count( $all ) > self::MAX_ROLES ) {
			$found[''] = (string) ( count( $all ) - self::MAX_ROLES );
		}
		return $found;
	}
}
