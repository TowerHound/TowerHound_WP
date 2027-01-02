<?php
/**
 * Rights of users for the activity log.
 *
 * @package TowerHound
 */

namespace TowerHound\Activity;

use TowerHound\Support\Network;

defined( 'ABSPATH' ) || exit;

/**
 * Reads what WordPress stores about the rights of a user on a site: roles, and capabilities that only this user has or is denied.
 */
final class Rights {

	/** Capabilities with which somebody can take over the site, alone or through what they let in. */
	const FULL = array(
		'manage_options',
		'promote_users',
		'create_users',
		'activate_plugins',
		'install_plugins',
		'edit_plugins',
		'install_themes',
		'edit_themes',
		'edit_files',
		'unfiltered_upload',
	);

	/** The same, but shops give it to a role for everyday work and limit it on their own. So having it does not make an administrator. */
	const USERS = 'edit_users';

	/** Capabilities with which somebody can write or manage something: all others of WordPress, except that to read. */
	const WRITE = array(
		'edit_users',
		'list_users',
		'add_users',
		'remove_users',
		'delete_users',
		'edit_posts',
		'edit_others_posts',
		'edit_published_posts',
		'edit_private_posts',
		'publish_posts',
		'delete_posts',
		'delete_others_posts',
		'delete_published_posts',
		'delete_private_posts',
		'read_private_posts',
		'edit_pages',
		'edit_others_pages',
		'edit_published_pages',
		'edit_private_pages',
		'publish_pages',
		'delete_pages',
		'delete_others_pages',
		'delete_published_pages',
		'delete_private_pages',
		'read_private_pages',
		'upload_files',
		'unfiltered_html',
		'moderate_comments',
		'manage_categories',
		'manage_links',
		'import',
		'export',
		'edit_dashboard',
		'edit_theme_options',
		'switch_themes',
		'delete_themes',
		'delete_plugins',
		'update_core',
		'update_plugins',
		'update_themes',
		'manage_woocommerce',
		'manage_network',
		'manage_network_options',
		'manage_network_plugins',
		'manage_network_themes',
		'manage_network_users',
		'manage_sites',
		'create_sites',
		'delete_sites',
		'setup_network',
		'upgrade_network',
	);

	/** Capabilities that a text names at most. */
	const MAX_LISTED = 10;

	/**
	 * Whether a name of an option or of user meta can only mean itself. The database ignores accents, spaces at the end and some characters
	 * that nobody sees, so that it finds the row "wp_capabilities" for "wp_càpabilities" as well.
	 *
	 * @param string $name Name.
	 * @return bool False if the database has to be asked.
	 */
	public static function is_plain( $name ) {
		return 1 === preg_match( '/^[\x21-\x7E]+$/D', $name );
	}

	/**
	 * Sites whose rights may change with a key of the user meta. If the key is not plain, these are all sites on which the user has some.
	 *
	 * @param int    $id  User.
	 * @param string $key Key.
	 * @return int[]
	 */
	public static function sites_of( $id, $key ) {
		$keys = self::is_plain( (string) $key ) ? array( $key ) : array_keys( (array) get_user_meta( $id ) );
		return array_values( array_filter( array_map( array( __CLASS__, 'site_of' ), $keys ) ) );
	}

	/**
	 * Site whose rights a key of the user meta has.
	 *
	 * @param string $key Plain key. The database finds it in upper case as well.
	 * @return int Site, 0 for another key.
	 */
	private static function site_of( $key ) {
		global $wpdb;
		$key = strtolower( (string) $key );
		if ( 'capabilities' !== substr( $key, -12 ) ) {
			return 0;
		}
		if ( ! Network::is_on() ) {
			return strtolower( $wpdb->get_blog_prefix() . 'capabilities' ) === $key ? get_current_blog_id() : 0;
		}
		if ( ! preg_match( '/^' . preg_quote( strtolower( $wpdb->base_prefix ), '/' ) . '(?:(\d+)_)?capabilities$/', $key, $match ) ) {
			return 0;
		}
		return isset( $match[1] ) ? (int) $match[1] : 1;
	}

	/**
	 * What is stored about a user.
	 *
	 * @param int $id   User.
	 * @param int $site Site.
	 * @return bool[] Role or capability => whether the user has it.
	 */
	public static function stored( $id, $site ) {
		$stored = get_user_meta( $id, $GLOBALS['wpdb']->get_blog_prefix( $site ) . 'capabilities', true );
		return array_map( 'boolval', is_array( $stored ) ? $stored : array() );
	}

	/**
	 * Roles among that. WordPress takes a role for given even if the value next to it says no.
	 *
	 * @param bool[] $stored See stored(), of the current site.
	 * @return string[]
	 */
	public static function roles( array $stored ) {
		$roles = array_values( array_filter( array_map( 'strval', array_keys( $stored ) ), 'get_role' ) );
		sort( $roles );
		return $roles;
	}

	/**
	 * Whether somebody can take over the site with that.
	 *
	 * @param bool[] $stored See stored(), of the current site.
	 * @return bool
	 */
	public static function are_full( array $stored ) {
		$single = array_diff_key( array_filter( $stored ), array_flip( self::roles( $stored ) ) );
		return isset( $stored['administrator'] ) || isset( $single[ self::USERS ] ) || self::have( $stored, self::FULL );
	}

	/**
	 * Whether one of some capabilities is among that, given directly or by a role.
	 *
	 * @param bool[]   $stored See stored(), of the current site.
	 * @param string[] $rights Capabilities.
	 * @return bool
	 */
	private static function have( array $stored, array $rights ) {
		$all = array_filter( $stored );
		foreach ( self::roles( $stored ) as $role ) {
			$all += array_filter( (array) get_role( $role )->capabilities );
		}
		return (bool) array_intersect_key( array_flip( $rights ), $all );
	}

	/**
	 * Pool of the log for what concerns somebody with these rights.
	 *
	 * @param bool[] $stored See stored(), of the current site.
	 * @return int
	 */
	public static function pool( array $stored ) {
		if ( self::are_full( $stored ) ) {
			return Journal::IMPORTANT;
		}
		return self::have( $stored, array( 'edit_posts' ) ) ? Journal::STAFF : Journal::VISITORS;
	}

	/**
	 * Place of somebody with these rights in lists of users. Not the same as pool(): that one only knows who writes posts, and everybody
	 * with another right would take space in the log from them.
	 *
	 * @param bool[] $stored See stored(), of the current site.
	 * @return int 2 for who can take over the site, 1 for others who can write or manage something, otherwise 0.
	 */
	private static function level( array $stored ) {
		if ( self::are_full( $stored ) ) {
			return 2;
		}
		return self::have( $stored, self::WRITE ) ? 1 : 0;
	}

	/**
	 * SQL that puts users in the order of their rights: first who can take over the site, then others who can write or manage something.
	 *
	 * @return string[] {statement with the columns user_id and level (2 or 1) for users who have such rights, condition for the
	 *                  administrators of the network on the table of users with the name "u"}
	 */
	public static function ranking() {
		global $wpdb;
		$full   = array_merge( array( 'administrator', self::USERS ), self::FULL );
		$write  = self::WRITE;
		$others = array();
		foreach ( array_map( 'strval', array_keys( wp_roles()->roles ) ) as $role ) {
			$level = self::level( array( $role => true ) );
			if ( 2 === $level ) {
				$full[] = $role;
			} elseif ( 1 === $level ) {
				$write[] = $role;
			} elseif ( self::is_plain( $role ) ) {
				$others[] = $wpdb->prepare( '%s', serialize( array( $role => true ) ) ); // phpcs:ignore WordPress.PHP.DiscouragedPHPFunctions -- to compare it with what WordPress stores.
			}
		}
		$has = function ( array $names ) use ( $wpdb ) {
			$tests = array();
			foreach ( array_unique( $names ) as $name ) {
				$tests[] = $wpdb->prepare( 'c.meta_value LIKE %s', '%"' . $wpdb->esc_like( $name ) . '"%' );
			}
			return implode( ' OR ', $tests );
		};
		$key = $wpdb->prepare( 'c.meta_key = %s', $wpdb->get_blog_prefix() . 'capabilities' );
		$top = 'u.ID = 0';
		if ( Network::is_on() ) { // Rights on any of the sites count.
			$admins = array_map( 'strval', get_super_admins() );
			$key    = $wpdb->prepare( 'c.meta_key LIKE %s', $wpdb->esc_like( $wpdb->base_prefix ) . '%capabilities' );
			$top    = $admins ? $wpdb->prepare( 'u.user_login IN (' . implode( ', ', array_fill( 0, count( $admins ), '%s' ) ) . ')', $admins ) : $top; // phpcs:ignore WordPress.DB.PreparedSQL.NotPrepared -- only placeholders.
		}
		if ( $others ) { // Saves the long comparison for the customers of a shop. To the byte, because "Customer" can be another role.
			$key .= ' AND CAST(c.meta_value AS BINARY) NOT IN (' . implode( ', ', $others ) . ')';
		}

		$test = array( $has( $full ), $has( $write ) );
		foreach ( self::unusual( $key, $full, $write ) as $i => $rows ) {
			$test[ $i ] .= $rows ? ' OR c.umeta_id IN (' . implode( ', ', $rows ) . ')' : '';
		}
		// Made once and then joined, which takes half as long on a large shop as looking up the rights of each user.
		$rights = "SELECT c.user_id, MAX(CASE WHEN {$test[0]} THEN 2 WHEN {$test[1]} THEN 1 ELSE 0 END) AS level FROM {$wpdb->usermeta} c WHERE {$key} GROUP BY c.user_id HAVING level > 0";
		return array( $rights, '(' . $top . ')' );
	}

	/**
	 * Finds rights that are stored in a way in which the database does not find their names. PHP also reads names with characters that are
	 * written as numbers (S:5:"\61dmin"). WordPress never writes that, but somebody who wants to hide an account can. And a role with a
	 * number for a name has no quotes around it. The value is only searched and not unserialized, because it may come from an attacker.
	 *
	 * @param string   $where Condition for the rows, prepared, on the table of user meta with the name "c".
	 * @param string[] $full  Roles and capabilities with which somebody can take over the site.
	 * @param string[] $write Roles and capabilities with which somebody can write or manage something.
	 * @return array[] {rows with one of the first, rows with one of the others}
	 */
	private static function unusual( $where, array $full, array $write ) {
		global $wpdb;
		$tests = array();
		$ids   = array();
		foreach ( array( $full, $write ) as $i => $names ) {
			$parts = array();
			foreach ( array_unique( $names ) as $name ) {
				$parts[] = '"' . preg_quote( $name, '/' ) . '"';
				if ( (string) (int) $name === $name ) {
					$parts[] = preg_quote( '-' === $name[0] ? 'i:-' : 'i:', '/' ) . '\\+?0*' . ltrim( $name, '-' ) . ';';
					$ids[]   = $name;
				}
			}
			$tests[ $i ] = '/' . implode( '|', $parts ) . '/';
		}
		$found = array( array(), array() );
		$odd   = $wpdb->prepare( 'CAST(c.meta_value AS BINARY) LIKE %s', '%S:%' ) . ( $ids ? $wpdb->prepare( ' OR c.meta_value LIKE %s', '%i:%' ) : '' );
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery, WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- both parts are prepared.
		foreach ( (array) $wpdb->get_results( "SELECT c.umeta_id, c.meta_value FROM {$wpdb->usermeta} c WHERE {$where} AND ({$odd})", ARRAY_A ) as $row ) {
			$text = preg_replace_callback(
				'/\\\\([0-9a-f]{2})/i',
				function ( $code ) {
					return chr( hexdec( $code[1] ) );
				},
				$row['meta_value']
			);
			foreach ( $tests as $i => $test ) {
				if ( preg_match( $test, $text ) ) {
					$found[ $i ][] = (int) $row['umeta_id'];
					break;
				}
			}
		}
		return $found;
	}

	/**
	 * Pool of the log for what concerns a user. On a network only its administrators count as such: who administrates one of its sites
	 * must not be able to push out what happened to the network.
	 *
	 * @param \WP_User|false|null $user User.
	 * @return int
	 */
	public static function pool_of( $user ) {
		if ( ! $user ) {
			return Journal::VISITORS;
		}
		if ( self::is_network_admin( $user->user_login ) ) {
			return Journal::IMPORTANT;
		}
		$pool = self::pool( self::stored( $user->ID, get_current_blog_id() ) );
		return Journal::IMPORTANT === $pool && Network::is_on() ? Journal::STAFF : $pool;
	}

	/**
	 * Pool of the log for a change that belongs to one site. Of a network it is not as important as others if it was made by somebody
	 * who administrates only that site.
	 *
	 * @param int $pool Pool otherwise.
	 * @return int
	 */
	public static function pool_on_site( $pool = Journal::IMPORTANT ) {
		$name = Journal::actor()['user_name'];
		return Journal::IMPORTANT === $pool && Network::is_on() && '' !== $name && ! self::is_network_admin( $name ) ? Journal::STAFF : $pool;
	}

	/**
	 * Whether a user administrates the network. Not is_super_admin(): in old versions such as WordPress 4.7 it asks who the current user is.
	 *
	 * @param string $name User name.
	 * @return bool
	 */
	private static function is_network_admin( $name ) {
		return Network::is_on() && in_array( $name, get_super_admins(), true );
	}

	/**
	 * Says which capabilities somebody got and lost. Those that matter most come first, because the text can be cut.
	 *
	 * @param array $before Capability => whether it is given; what is not there is neither given nor denied.
	 * @param array $after  The same now.
	 * @return string For example "+edit_users, -read", empty for no change.
	 */
	public static function diff( array $before, array $after ) {
		$lists = array( array(), array(), array() );
		foreach ( array_keys( $before + $after ) as $name ) {
			$old = isset( $before[ $name ] ) ? (bool) $before[ $name ] : null;
			$new = isset( $after[ $name ] ) ? (bool) $after[ $name ] : null;
			if ( $old === $new ) {
				continue;
			}
			$is_more = true === $new || ( null === $new && false === $old );
			if ( $is_more ) {
				$lists[ self::USERS === $name || in_array( $name, self::FULL, true ) ? 0 : 1 ][] = '+' . $name;
			} else {
				$lists[2][] = '-' . $name;
			}
		}
		$all = array_merge( ...$lists );
		return implode( ', ', array_slice( $all, 0, self::MAX_LISTED ) ) . ( count( $all ) > self::MAX_LISTED ? ' …' : '' );
	}

	/**
	 * Whether a text of diff() names a capability with which somebody can take over the site.
	 *
	 * @param string $diff Text.
	 * @return bool
	 */
	public static function diff_is_full( $diff ) {
		return (bool) array_intersect( explode( ', ', $diff ), preg_replace( '/^/', '+', array_merge( self::FULL, array( self::USERS ) ) ) );
	}
}
