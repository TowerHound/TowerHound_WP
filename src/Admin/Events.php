<?php
/**
 * Words for the activity log.
 *
 * @package TowerHound
 */

namespace TowerHound\Admin;

use TowerHound\Activity\Journal;
use TowerHound\Activity\Rights;

defined( 'ABSPATH' ) || exit;

/**
 * Turns entries of the activity log into text. It is plain text: names come from users and plugins, so whoever prints it escapes it.
 */
final class Events {

	/**
	 * What happened.
	 *
	 * @param array $row Entry, see Journal.
	 * @return string
	 */
	public static function title( array $row ) {
		if ( 'more' === $row['event'] ) {
			$event = array(
				'event'   => $row['subject'],
				'subject' => 'user' === $row['kind'] ? $row['user_name'] : '',
			);
			/* translators: %s: what happened, for example "Logged in". */
			return sprintf( __( 'Only counted, because it happened so often: %s', 'towerhound' ), self::title( $event ) );
		}
		$texts = self::texts();
		if ( ! isset( $texts[ $row['event'] ] ) ) {
			return (string) $row['event'];
		}
		$text = $texts[ $row['event'] ];
		if ( is_array( $text ) ) {
			$text = $text[ '' === (string) $row['subject'] ? 0 : 1 ];
		}
		return sprintf( $text, self::subject( $row ) );
	}

	/**
	 * Texts of the events. Where there are two, the first one is for entries that do not say more.
	 *
	 * @return array
	 */
	private static function texts() {
		return array(
			'login'                => __( 'Logged in', 'towerhound' ),
			/* translators: %s: user name. */
			'login_other'          => array( __( 'Logged in without the login page', 'towerhound' ), __( 'Logged in from the account %s', 'towerhound' ) ),
			'login_program'        => __( 'A program used the password', 'towerhound' ),
			/* translators: %s: name of the application password. */
			'login_app'            => array( __( 'A program used an application password', 'towerhound' ), __( 'A program used the application password “%s”', 'towerhound' ) ),
			'login_waiting'        => __( 'Right password, but no code', 'towerhound' ),
			'login_failed'         => __( 'Failed login', 'towerhound' ),
			'login_refused'        => __( 'Right password, refused for lack of a code', 'towerhound' ),
			'code_failed'          => __( 'Right password, wrong code', 'towerhound' ),
			'app_failed'           => __( 'Wrong application password', 'towerhound' ),
			'failed_more'          => __( 'More failed logins from many addresses', 'towerhound' ),
			/* translators: %s: user name. */
			'user_created'         => __( 'Added the user %s', 'towerhound' ),
			/* translators: %s: user name. */
			'user_deleted'         => __( 'Deleted the user %s', 'towerhound' ),
			/* translators: %s: user name. */
			'user_removed'         => __( 'Removed the user %s from the site', 'towerhound' ),
			/* translators: %s: user name. */
			'role_changed'         => __( 'Changed the role of %s', 'towerhound' ),
			/* translators: %s: user name. */
			'rights_changed'       => __( 'Changed what %s may do', 'towerhound' ),
			/* translators: %s: user name. */
			'super_admin_added'    => __( 'Made %s a network administrator', 'towerhound' ),
			/* translators: %s: user name. */
			'super_admin_removed'  => __( 'Took the rights of a network administrator from %s', 'towerhound' ),
			/* translators: %s: user name. */
			'password_changed'     => __( 'Changed the password of %s', 'towerhound' ),
			/* translators: %s: user name. */
			'email_changed'        => __( 'Changed the email address of %s', 'towerhound' ),
			/* translators: %s: user name. */
			'app_password_added'   => __( 'Added an application password for %s', 'towerhound' ),
			/* translators: %s: user name. */
			'app_password_deleted' => __( 'Deleted an application password of %s', 'towerhound' ),
			'all_apps_deleted'     => __( 'Deleted all application passwords', 'towerhound' ),
			'sessions_ended'       => __( 'Logged everybody out', 'towerhound' ),
			/* translators: %s: user name. */
			'two_factor_on'        => __( 'Set up two-factor login for %s', 'towerhound' ),
			/* translators: %s: user name. */
			'two_factor_off'       => __( 'Turned off two-factor login for %s', 'towerhound' ),
			/* translators: %s: name of the plugin. */
			'plugin_installed'     => __( 'Installed the plugin %s', 'towerhound' ),
			/* translators: %s: name of the plugin. */
			'plugin_updated'       => __( 'Updated the plugin %s', 'towerhound' ),
			/* translators: %s: name of the plugin. */
			'plugin_activated'     => __( 'Activated the plugin %s', 'towerhound' ),
			/* translators: %s: name of the plugin. */
			'plugin_deactivated'   => __( 'Deactivated the plugin %s', 'towerhound' ),
			/* translators: %s: name of the plugin. */
			'plugin_deleted'       => __( 'Deleted the plugin %s', 'towerhound' ),
			/* translators: %s: name of the theme. */
			'theme_installed'      => __( 'Installed the theme %s', 'towerhound' ),
			/* translators: %s: name of the theme. */
			'theme_updated'        => __( 'Updated the theme %s', 'towerhound' ),
			/* translators: %s: name of the theme. */
			'theme_switched'       => __( 'Switched to the theme %s', 'towerhound' ),
			/* translators: %s: name of the theme. */
			'theme_deleted'        => __( 'Deleted the theme %s', 'towerhound' ),
			'core_updated'         => __( 'Updated WordPress', 'towerhound' ),
			/* translators: %s: name of the setting. */
			'setting_changed'      => __( 'Changed the setting “%s”', 'towerhound' ),
			'keys_renewed'         => __( 'Renewed the security keys', 'towerhound' ),
			/* translators: %s: names of roles. */
			'roles_edited'         => __( 'Changed what these roles may do: %s', 'towerhound' ),
			/* translators: %s: name of the setting. */
			'towerhound_changed'   => __( 'Changed in TowerHound: %s', 'towerhound' ),
		);
	}

	/**
	 * What it happened to.
	 *
	 * @param array $row Entry.
	 * @return string
	 */
	private static function subject( array $row ) {
		$subject = (string) $row['subject'];
		if ( 'setting_changed' === $row['event'] || 'towerhound_changed' === $row['event'] ) {
			$names = self::settings();
			return isset( $names[ $subject ] ) ? $names[ $subject ] : $subject;
		}
		return 'roles_edited' === $row['event'] ? self::roles( $subject ) : $subject;
	}

	/**
	 * Names of settings.
	 *
	 * @return string[]
	 */
	private static function settings() {
		return array(
			'siteurl'                => __( 'WordPress address', 'towerhound' ),
			'home'                   => __( 'Site address', 'towerhound' ),
			'users_can_register'     => __( 'Anyone can register', 'towerhound' ),
			'registration'           => __( 'Registration on the network', 'towerhound' ),
			'default_role'           => __( 'Role of new users', 'towerhound' ),
			'admin_email'            => __( 'Administration email address', 'towerhound' ),
			'scan_schedule'          => __( 'Automatic scan', 'towerhound' ),
			'scan_exclude'           => __( 'Skip these paths', 'towerhound' ),
			'scan_max_file_mb'       => __( 'Largest file to check', 'towerhound' ),
			'firewall_enabled'       => __( 'Request firewall', 'towerhound' ),
			'firewall_log_only'      => __( 'Log only', 'towerhound' ),
			'ip_list_enabled'        => __( 'Known bad addresses', 'towerhound' ),
			'country_scope'          => __( 'Country blocking', 'towerhound' ),
			'country_list'           => __( 'Blocked countries', 'towerhound' ),
			'rate_limit_enabled'     => __( 'Request limit', 'towerhound' ),
			'rate_limit_requests'    => __( 'Requests allowed per minute', 'towerhound' ),
			'rate_limit_minutes'     => __( 'Waiting time', 'towerhound' ),
			'login_guard_enabled'    => __( 'Login protection', 'towerhound' ),
			'login_max_attempts'     => __( 'Failed login attempts allowed', 'towerhound' ),
			'login_window_minutes'   => __( 'Minutes in which failed logins count', 'towerhound' ),
			'login_lockout_minutes'  => __( 'Lockout duration', 'towerhound' ),
			'two_factor_roles'       => __( 'Roles that need two-factor login', 'towerhound' ),
			'ip_source'              => __( 'Where to read the visitor’s IP', 'towerhound' ),
			'allowlist_ips'          => __( 'Always allowed addresses', 'towerhound' ),
			'log_retention_days'     => __( 'Keep log entries for', 'towerhound' ),
			'attack_statistics'      => __( 'Report blocked attacks', 'towerhound' ),
			'keep_data_on_uninstall' => __( 'Keep data after uninstalling', 'towerhound' ),
			'tweak_xmlrpc'           => __( 'Block XML-RPC', 'towerhound' ),
			'tweak_file_editor'      => __( 'Lock the file editor', 'towerhound' ),
			'tweak_user_names'       => __( 'Hide user names', 'towerhound' ),
			'tweak_login_errors'     => __( 'Same message for every failed login', 'towerhound' ),
			'tweak_app_passwords'    => __( 'Block application passwords', 'towerhound' ),
			'early'                  => __( 'Firewall for PHP files that do not load WordPress', 'towerhound' ),
			'uploads'                => __( 'Block PHP files in the uploads folder', 'towerhound' ),
			'exceptions'             => __( 'Exceptions from the firewall rules', 'towerhound' ),
			'firewall_log'           => __( 'Firewall log', 'towerhound' ),
			'connection'             => __( 'Connection to TowerHound', 'towerhound' ),
		);
	}

	/**
	 * Who did it. For logins that is the account.
	 *
	 * @param array $row Entry.
	 * @return string
	 */
	public static function actor( array $row ) {
		if ( '' !== (string) $row['user_name'] ) {
			return $row['user_name'];
		}
		if ( 'failed_more' === $row['event'] ) {
			return __( 'Several', 'towerhound' );
		}
		if ( 'failed' === $row['kind'] ) {
			return __( 'Unknown user name', 'towerhound' );
		}
		$names = array(
			'panel' => __( 'TowerHound panel', 'towerhound' ),
			'cli'   => __( 'Command line', 'towerhound' ),
			'cron'  => __( 'WordPress, on its own', 'towerhound' ),
		);
		return isset( $names[ $row['via'] ] ) ? $names[ $row['via'] ] : __( 'Not logged in', 'towerhound' );
	}

	/**
	 * Label for what deserves a second look.
	 *
	 * @param array $row Entry.
	 * @return string Empty for nothing.
	 */
	public static function warning( array $row ) {
		if ( in_array( 'more' === $row['event'] ? $row['subject'] : $row['event'], Journal::KNOWN, true ) ) {
			return __( 'Somebody knows the password', 'towerhound' );
		}
		$detail = Journal::detail( $row );
		if ( 'roles_edited' === $row['event'] ? array_filter( $detail, array( Rights::class, 'diff_is_full' ) ) : 'setting' === $row['kind'] && isset( $detail['is_full'] ) ) {
			return __( 'Gives the rights of an administrator', 'towerhound' );
		}
		return 'super_admin_added' === $row['event'] || ( 'user' === $row['kind'] && isset( $detail['is_full'] ) ) ? __( 'New administrator', 'towerhound' ) : '';
	}

	/**
	 * More about an entry.
	 *
	 * @param array $row Entry.
	 * @return string[] Name => text.
	 */
	public static function details( array $row ) {
		$detail = Journal::detail( $row );
		$found  = array();
		if ( 'roles_edited' === $row['event'] ) {
			foreach ( $detail as $role => $change ) {
				if ( '' === (string) $role && ctype_digit( $change ) ) {
					/* translators: %s: number of roles. */
					$found[ __( 'Not listed', 'towerhound' ) ] = sprintf( _n( '%s more role', '%s more roles', (int) $change, 'towerhound' ), Format::number( (int) $change ) );
					continue;
				}
				$found[ self::roles( $role ) ] = '' === $change ? __( 'Role added or removed', 'towerhound' ) : $change;
			}
			$detail = array();
		}
		$is_user = 'user' === $row['kind'] || 'default_role' === $row['subject'];
		foreach ( array(
			'from' => __( 'Before', 'towerhound' ),
			'to'   => __( 'After', 'towerhound' ),
		) as $key => $name ) {
			if ( isset( $detail[ $key ] ) && array( '', '' ) !== array( isset( $detail['from'] ) ? $detail['from'] : '', isset( $detail['to'] ) ? $detail['to'] : '' ) ) {
				$found[ $name ] = $is_user ? self::roles( $detail[ $key ] ) : self::value( $detail[ $key ], (string) $row['subject'] );
			}
		}
		if ( isset( $detail['rights'] ) ) {
			$found[ __( 'Single rights', 'towerhound' ) ] = $detail['rights'];
		}
		if ( isset( $detail['name'] ) ) {
			$found[ __( 'Name', 'towerhound' ) ] = $detail['name'];
		}
		if ( isset( $detail['how'] ) ) {
			$found[ __( 'How', 'towerhound' ) ] = 'recovery' === $detail['how'] ? __( 'On the page “After an attack”', 'towerhound' ) : __( 'With the link from an email', 'towerhound' );
		}
		if ( isset( $detail['where'] ) ) {
			$found[ __( 'Where', 'towerhound' ) ] = __( 'On all sites of the network', 'towerhound' );
		}
		$ways = array(
			'cli'    => __( 'Command line (WP-CLI)', 'towerhound' ),
			'cron'   => __( 'Scheduled task of WordPress', 'towerhound' ),
			'xmlrpc' => __( 'XML-RPC', 'towerhound' ),
			'rest'   => __( 'REST API', 'towerhound' ),
			'panel'  => __( 'TowerHound panel', 'towerhound' ),
		);
		if ( isset( $ways[ $row['via'] ] ) ) {
			$found[ __( 'Over', 'towerhound' ) ] = $ways[ $row['via'] ];
		}
		if ( $row['site'] > 0 ) {
			$site = get_site( (int) $row['site'] );

			$found[ __( 'Site', 'towerhound' ) ] = $site ? $site->domain . $site->path : '#' . $row['site'];
		}
		if ( '' !== (string) $row['user_agent'] ) {
			$found[ __( 'Browser', 'towerhound' ) ] = $row['user_agent'];
		}
		if ( $row['hits'] > 1 ) {
			$found[ __( 'First time', 'towerhound' ) ] = Format::when( (int) $row['created_at'] );
		}
		return $found;
	}

	/**
	 * Value of a setting.
	 *
	 * @param string $value   Value as it is stored.
	 * @param string $setting Setting.
	 * @return string
	 */
	private static function value( $value, $setting ) {
		if ( 'users_can_register' === $setting ) {
			$value = $value ? 'on' : 'off';
		}
		$words = array(
			''        => __( 'Nothing', 'towerhound' ),
			'on'      => __( 'On', 'towerhound' ),
			'off'     => __( 'Off', 'towerhound' ),
			'added'   => __( 'One more', 'towerhound' ),
			'removed' => __( 'One less', 'towerhound' ),
			'cleared' => __( 'Cleared', 'towerhound' ),
		);
		if ( isset( $words[ $value ] ) ) {
			return $words[ $value ];
		}
		if ( preg_match( '/^\((\d+)\)$/', $value, $match ) ) {
			/* translators: %s: number of entries in a list. */
			return sprintf( _n( '%s entry', '%s entries', (int) $match[1], 'towerhound' ), Format::number( (int) $match[1] ) );
		}
		return $value;
	}

	/**
	 * Names of roles.
	 *
	 * @param string $roles Roles as they are stored, separated by commas.
	 * @return string
	 */
	public static function roles( $roles ) {
		if ( '' === $roles ) {
			return __( 'No role', 'towerhound' );
		}
		$names = wp_roles()->role_names;
		$found = array();
		foreach ( explode( ', ', $roles ) as $role ) {
			$found[] = isset( $names[ $role ] ) ? translate_user_role( $names[ $role ] ) : $role;
		}
		return implode( ', ', $found );
	}
}
