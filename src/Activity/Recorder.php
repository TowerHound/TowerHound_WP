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
 * It sees what goes through the functions of WordPress. Who writes to the database or to the files directly is not noticed here;
 * changed files are up to the scanner.
 */
final class Recorder {

	/** Options whose changes are recorded => whether the value is shown. Email addresses are not stored. */
	const OPTIONS = array(
		'siteurl'            => true,
		'home'               => true,
		'users_can_register' => true,
		'default_role'       => true,
		'registration'       => true,
		'admin_email'        => false,
	);

	/** Capabilities that an entry about changed roles names at most, for each role. */
	const MAX_CAPS = 10;

	/**
	 * Entries about roles in this request: "site:user" => {row, roles before}.
	 *
	 * @var array[]
	 */
	private static $roles = array();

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
			'set_user_role'                  => array( 'role_set', 3 ),
			'add_user_role'                  => array( 'role_added', 2 ),
			'remove_user_role'               => array( 'role_removed', 2 ),
			'delete_user'                    => array( 'user_deleted', 1 ),
			'wpmu_delete_user'               => array( 'network_user_deleted', 1 ),
			'remove_user_from_blog'          => array( 'user_removed', 2 ),
			'granted_super_admin'            => array( 'super_admin_added', 1 ),
			'revoked_super_admin'            => array( 'super_admin_removed', 1 ),
			'profile_update'                 => array( 'profile_updated', 2 ),
			'after_password_reset'           => array( 'password_reset', 1 ),
			'wp_set_password'                => array( 'password_set', 3 ),
			'wp_create_application_password' => array( 'app_password_added', 2 ),
			'wp_delete_application_password' => array( 'app_password_deleted', 2 ),
			'activated_plugin'               => array( 'plugin_activated', 2 ),
			'deactivated_plugin'             => array( 'plugin_deactivated', 2 ),
			'delete_plugin'                  => array( 'remember_plugin', 1 ),
			'deleted_plugin'                 => array( 'plugin_deleted', 2 ),
			'switch_theme'                   => array( 'theme_switched', 3 ),
			'delete_theme'                   => array( 'remember_theme', 1 ),
			'deleted_theme'                  => array( 'theme_deleted', 2 ),
			'_core_updated_successfully'     => array( 'core_updated', 1 ),
			'added_option'                   => array( 'option_added', 2 ),
			'updated_option'                 => array( 'option_updated', 3 ),
			'add_site_option'                => array( 'option_added', 2 ),
			'update_site_option'             => array( 'site_option_updated', 3 ),
			'shutdown'                       => array( 'finish', 0 ),
		);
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
	 * Adds an entry about a user.
	 *
	 * @param string   $event  Key of Journal::EVENTS.
	 * @param int      $id     User that it is about.
	 * @param string[] $detail See Journal::add().
	 * @param string[] $roles  More roles that count, see Journal::pool_of().
	 * @param bool     $is_own Whether the user did it. During a login nobody is logged in yet.
	 * @return int Row.
	 */
	public static function about_user( $event, $id, array $detail = array(), array $roles = array(), $is_own = false ) {
		$user  = self::user( $id );
		$entry = array(
			'subject' => $user ? $user->user_login : '#' . (int) $id,
			'detail'  => $detail,
			'pool'    => Journal::pool_of( $user, $roles ),
		);
		if ( $is_own ) {
			$entry['user'] = $user;
		}
		return Journal::add( $event, $entry );
	}

	/**
	 * A new user. WordPress gives the role first, so there is an entry about that already.
	 *
	 * @param int $id User.
	 */
	public static function user_created( $id ) {
		$user   = self::user( $id );
		$detail = array( 'to' => $user ? implode( ', ', $user->roles ) : '' );
		$key    = get_current_blog_id() . ':' . $id;
		if ( ! empty( self::$roles[ $key ][0] ) ) {
			Journal::change( self::$roles[ $key ][0], 'user_created', $detail );
		} else {
			self::about_user( 'user_created', $id, $detail );
		}
		unset( self::$roles[ $key ] ); // What comes later is a change.
	}

	/**
	 * All roles of a user were replaced.
	 *
	 * @param int      $id     User.
	 * @param string   $role   New role.
	 * @param string[] $before Roles before.
	 */
	public static function role_set( $id, $role, $before = array() ) {
		self::roles_changed( $id, (array) $before, true );
	}

	/**
	 * A user got another role.
	 *
	 * @param int    $id   User.
	 * @param string $role Role.
	 */
	public static function role_added( $id, $role ) {
		self::roles_changed( $id, array_diff( self::roles_of( $id ), array( $role ) ), false );
	}

	/**
	 * A user lost a role.
	 *
	 * @param int    $id   User.
	 * @param string $role Role.
	 */
	public static function role_removed( $id, $role ) {
		self::roles_changed( $id, array_merge( self::roles_of( $id ), array( $role ) ), false );
	}

	/**
	 * Roles that a user has now.
	 *
	 * @param int $id User.
	 * @return string[]
	 */
	private static function roles_of( $id ) {
		$user = self::user( $id );
		return $user ? array_values( $user->roles ) : array();
	}

	/**
	 * Adds an entry about the roles of a user, or corrects the one that is there. New versions of WordPress also report each single
	 * role when they replace all of them.
	 *
	 * @param int      $id       User.
	 * @param string[] $before   Roles before.
	 * @param bool     $is_exact Whether these are known from WordPress and not worked out.
	 */
	private static function roles_changed( $id, array $before, $is_exact ) {
		$key = get_current_blog_id() . ':' . $id;
		$row = 0;
		if ( isset( self::$roles[ $key ] ) ) {
			list( $row, $first ) = self::$roles[ $key ];
			$before              = $is_exact && $row > 0 ? $before : $first;
		}
		$before = array_values( array_unique( array_filter( $before ) ) );
		$after  = self::roles_of( $id );
		sort( $before );
		sort( $after );
		$detail = array(
			'from' => implode( ', ', $before ),
			'to'   => implode( ', ', $after ),
		);
		if ( $before === $after ) {
			if ( $row > 0 ) {
				Journal::remove( $row );
			}
			unset( self::$roles[ $key ] );
			return;
		}
		if ( $row > 0 ) {
			Journal::change( $row, 'role_changed', $detail );
		} else {
			$row = self::about_user( 'role_changed', $id, $detail, $before );
		}
		self::$roles[ $key ] = array( $row, $before );
	}

	/**
	 * A user is being deleted. On a network this only takes them off the site.
	 *
	 * @param int $id User.
	 */
	public static function user_deleted( $id ) {
		self::about_user( Network::is_on() ? 'user_removed' : 'user_deleted', $id, array( 'from' => implode( ', ', self::roles_of( $id ) ) ) );
	}

	/**
	 * A user is being deleted from the network.
	 *
	 * @param int $id User.
	 */
	public static function network_user_deleted( $id ) {
		self::$deleted[ (int) $id ] = true;
		self::about_user( 'user_deleted', $id, array( 'from' => implode( ', ', self::roles_of( $id ) ) ) );
	}

	/**
	 * A user is being taken off a site of the network.
	 *
	 * @param int $id   User.
	 * @param int $site Site.
	 */
	public static function user_removed( $id, $site ) {
		if ( isset( self::$deleted[ (int) $id ] ) ) {
			return; // From all of them, and there is an entry for that.
		}
		switch_to_blog( $site );
		self::about_user( 'user_removed', $id, array( 'from' => implode( ', ', self::roles_of( $id ) ) ) );
		restore_current_blog();
	}

	/**
	 * Somebody became a network administrator.
	 *
	 * @param int $id User.
	 */
	public static function super_admin_added( $id ) {
		self::about_user( 'super_admin_added', $id );
	}

	/**
	 * Somebody is no network administrator any more.
	 *
	 * @param int $id User.
	 */
	public static function super_admin_removed( $id ) {
		self::about_user( 'super_admin_removed', $id );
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
		if ( empty( self::$passwords[ $id ] ) ) {
			self::$passwords[ $id ] = self::about_user( 'password_changed', $id, $detail );
		} elseif ( $detail ) {
			Journal::change( self::$passwords[ $id ], 'password_changed', $detail );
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
	 */
	private static function about_software( $event, $name, array $detail = array() ) {
		Journal::add(
			$event,
			array(
				'subject' => $name,
				'detail'  => $detail,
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
	 * A plugin was activated.
	 *
	 * @param string $file       Plugin.
	 * @param bool   $is_network Whether for all sites of the network.
	 */
	public static function plugin_activated( $file, $is_network = false ) {
		self::about_software( 'plugin_activated', self::read( 'plugin', $file )[0], $is_network ? array( 'where' => 'network' ) : array() );
	}

	/**
	 * A plugin was deactivated.
	 *
	 * @param string $file       Plugin.
	 * @param bool   $is_network Whether for all sites of the network.
	 */
	public static function plugin_deactivated( $file, $is_network = false ) {
		self::about_software( 'plugin_deactivated', self::read( 'plugin', $file )[0], $is_network ? array( 'where' => 'network' ) : array() );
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
	 * @param string         $name  Name.
	 * @param \WP_Theme      $theme Theme.
	 * @param \WP_Theme|null $old   Theme before.
	 */
	public static function theme_switched( $name, $theme = null, $old = null ) {
		self::about_software( 'theme_switched', $name, array( 'from' => $old instanceof \WP_Theme ? $old->get( 'Name' ) : '' ) );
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
	 * A network option was changed.
	 *
	 * @param string $name  Option.
	 * @param mixed  $value Value.
	 * @param mixed  $old   Value before.
	 */
	public static function site_option_updated( $name, $value, $old = null ) {
		self::option_updated( $name, $old, $value );
	}

	/**
	 * An option was changed.
	 *
	 * @param string $name  Option. The database finds it in upper case as well.
	 * @param mixed  $old   Value before, null for none.
	 * @param mixed  $value Value.
	 */
	public static function option_updated( $name, $old, $value ) {
		if ( wp_installing() || doing_action( 'wp_initialize_site' ) ) {
			return; // A new site of a network gets all of its options that way.
		}
		$name = strtolower( (string) $name );
		if ( isset( self::OPTIONS[ $name ] ) ) {
			$detail = ! self::OPTIONS[ $name ] ? array() : array(
				'from' => is_scalar( $old ) ? $old : '',
				'to'   => is_scalar( $value ) ? $value : '',
			);
			self::setting( $name, $detail );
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
	 * @param string   $name   Option.
	 * @param string[] $detail See Journal::add().
	 */
	private static function setting( $name, array $detail ) {
		Journal::add(
			'setting_changed',
			array(
				'subject' => $name,
				'detail'  => $detail,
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
	 * Adds the entries about changed roles.
	 */
	public static function finish() {
		foreach ( self::$rights as $site => $change ) {
			$detail = self::compare_rights( $change[1], $change[2] );
			if ( $detail ) {
				Journal::add(
					'roles_edited',
					array(
						'actor'   => $change[0],
						'subject' => implode( ', ', array_keys( $detail ) ),
						'detail'  => $detail,
					)
				);
			}
		}
		self::$rights = array();
	}

	/**
	 * Says which capabilities the roles got and lost.
	 *
	 * @param array $before Roles before, as WordPress stores them.
	 * @param array $after  Roles now.
	 * @return string[] Role => "+edit_users, -read".
	 */
	public static function compare_rights( array $before, array $after ) {
		$found = array();
		foreach ( array_unique( array_merge( array_keys( $before ), array_keys( $after ) ) ) as $role ) {
			$old = isset( $before[ $role ]['capabilities'] ) ? array_keys( array_filter( (array) $before[ $role ]['capabilities'] ) ) : array();
			$new = isset( $after[ $role ]['capabilities'] ) ? array_keys( array_filter( (array) $after[ $role ]['capabilities'] ) ) : array();
			$all = array_merge( preg_replace( '/^/', '+', array_diff( $new, $old ) ), preg_replace( '/^/', '-', array_diff( $old, $new ) ) );
			if ( $all || isset( $before[ $role ] ) !== isset( $after[ $role ] ) ) {
				$found[ $role ] = implode( ', ', array_slice( $all, 0, self::MAX_CAPS ) ) . ( count( $all ) > self::MAX_CAPS ? ' …' : '' );
			}
		}
		return $found;
	}
}
