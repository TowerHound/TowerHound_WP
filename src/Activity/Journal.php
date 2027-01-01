<?php
/**
 * Activity log storage.
 *
 * @package TowerHound
 */

namespace TowerHound\Activity;

use TowerHound\Firewall\Log;
use TowerHound\Support\Ip;
use TowerHound\Support\Network;
use TowerHound\Support\Schema;
use TowerHound\Support\Settings;

defined( 'ABSPATH' ) || exit;

// phpcs:disable WordPress.DB.DirectDatabaseQuery -- own tables, no WordPress API exists for them.
// phpcs:disable WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- table names come from Schema::table().

/**
 * Keeps who did what on this site: logins, changes to users, plugins, themes, WordPress and important settings.
 *
 * It stays in the database of the site. Nothing in Connect reads this table, so it is never sent to TowerHound.
 *
 * Whoever calls add() must not pass passwords, keys, codes or session tokens, nor what somebody typed as their user name: people
 * type their password there by mistake. Email addresses are not stored either.
 *
 * The table cannot grow without a limit. Entries are deleted after the time that the settings name for logs, and each pool has a
 * highest number of rows. There are three pools, so that a wave of failed logins or registrations does not push out what matters.
 */
final class Journal {

	/** What people with rights did, and what happened to them, to the software and to the settings. */
	const IMPORTANT = 0;

	/** Logins and accounts of people who can only read, such as customers of a shop. */
	const VISITORS = 1;

	/** Failed logins. */
	const FAILED = 2;

	/** Most rows per pool. */
	const MAX_ROWS = array(
		self::IMPORTANT => 10000,
		self::VISITORS  => 5000,
		self::FAILED    => 5000,
	);

	/** New rows after which a pool is checked. Until the next check it can have that many more. */
	const CHECK_EVERY = 50;

	/** New rows for failed logins per hour. What comes on top of that is only counted, see add_failed(). */
	const MAX_FAILED_PER_HOUR = 200;

	/** Kinds of events that can be listed on their own. */
	const KINDS = array( 'login', 'failed', 'user', 'software', 'setting' );

	/** Event => kind. */
	const EVENTS = array(
		'login'                => 'login',
		'login_other'          => 'login',
		'login_program'        => 'login',
		'login_app'            => 'login',
		'login_waiting'        => 'failed',
		'login_failed'         => 'failed',
		'login_refused'        => 'failed',
		'code_failed'          => 'failed',
		'app_failed'           => 'failed',
		'failed_more'          => 'failed',
		'user_created'         => 'user',
		'user_deleted'         => 'user',
		'user_removed'         => 'user',
		'role_changed'         => 'user',
		'super_admin_added'    => 'user',
		'super_admin_removed'  => 'user',
		'password_changed'     => 'user',
		'email_changed'        => 'user',
		'app_password_added'   => 'user',
		'app_password_deleted' => 'user',
		'two_factor_on'        => 'user',
		'two_factor_off'       => 'user',
		'plugin_installed'     => 'software',
		'plugin_updated'       => 'software',
		'plugin_activated'     => 'software',
		'plugin_deactivated'   => 'software',
		'plugin_deleted'       => 'software',
		'theme_installed'      => 'software',
		'theme_updated'        => 'software',
		'theme_switched'       => 'software',
		'theme_deleted'        => 'software',
		'core_updated'         => 'software',
		'setting_changed'      => 'setting',
		'roles_edited'         => 'setting',
		'towerhound_changed'   => 'setting',
	);

	/**
	 * Whether the panel of TowerHound is acting right now, and not a visitor.
	 *
	 * @var bool
	 */
	private static $is_panel = false;

	/**
	 * Adds an entry.
	 *
	 * @param string $event Key of EVENTS.
	 * @param array  $entry What is known about it, all of it optional: subject (what it happened to), detail (name => text), pool,
	 *                      user (WP_User who did it, or whose login it is; null for nobody; the current user by default).
	 * @return int ID of the row, 0 if it could not be stored.
	 */
	public static function add( $event, array $entry = array() ) {
		global $wpdb;
		$now   = time();
		$kind  = self::EVENTS[ $event ];
		$actor = isset( $entry['actor'] ) ? $entry['actor'] : self::actor();
		if ( array_key_exists( 'user', $entry ) ) {
			$actor = self::name( $entry['user'] ) + $actor;
		}
		$pool = isset( $entry['pool'] ) ? $entry['pool'] : self::IMPORTANT;
		$row  = $actor + array(
			'created_at' => $now,
			'last_at'    => $now,
			'pool'       => $pool,
			'kind'       => $kind,
			'event'      => $event,
			'site'       => Network::is_on() ? get_current_blog_id() : 0,
			'subject'    => Log::text( isset( $entry['subject'] ) ? $entry['subject'] : '', 191 ),
			'detail'     => self::pack( isset( $entry['detail'] ) ? $entry['detail'] : array() ),
			'user_agent' => 'login' === $kind || 'failed' === $kind ? self::browser() : '',
		);
		if ( ! $wpdb->insert( Schema::table( 'activity' ), $row ) ) {
			return 0;
		}
		$id = (int) $wpdb->insert_id;
		if ( 0 === $id % self::CHECK_EVERY ) {
			self::trim( $pool );
		}
		return $id;
	}

	/**
	 * Counts a failed login. Attempts on the same account from the same address within an hour share a row.
	 *
	 * @param string        $event Key of EVENTS.
	 * @param \WP_User|null $user  Account, null when there is none with the name that was typed.
	 * @param string        $subject More about it.
	 */
	public static function add_failed( $event, $user, $subject = '' ) {
		global $wpdb;
		$table = esc_sql( Schema::table( 'activity' ) );
		if ( self::count_again( $event, $user, $subject ) ) {
			return;
		}
		$new = (int) $wpdb->get_var( $wpdb->prepare( "SELECT COUNT(*) FROM {$table} WHERE pool = %d AND created_at > %d", self::FAILED, time() - HOUR_IN_SECONDS ) );
		if ( $new < self::MAX_FAILED_PER_HOUR ) {
			$entry = array(
				'user'    => $user,
				'subject' => $subject,
				'pool'    => self::FAILED,
			);
			self::add( $event, $entry );
			return;
		}
		// From many addresses at once. One row stands for all of them.
		$last = (int) $wpdb->get_var( $wpdb->prepare( "SELECT id FROM {$table} WHERE event = 'failed_more' AND created_at > %d ORDER BY id DESC LIMIT 1", time() - HOUR_IN_SECONDS ) );
		if ( ! self::raise( $last ) ) {
			$entry = array(
				'actor' => array_fill_keys( array( 'user_name', 'via', 'ip' ), '' ) + array( 'user_id' => 0 ),
				'pool'  => self::FAILED,
			);
			self::add( 'failed_more', $entry );
		}
	}

	/**
	 * Adds one to the entry for the same event, account, subject and address of the last hour.
	 *
	 * @param string        $event   Key of EVENTS.
	 * @param \WP_User|null $user    Account.
	 * @param string        $subject Subject.
	 * @return bool False when there is none.
	 */
	public static function count_again( $event, $user, $subject = '' ) {
		return self::raise( self::find( $event, $user, $subject, HOUR_IN_SECONDS ) );
	}

	/**
	 * Finds the last entry for an event, account, subject and the address of this request.
	 *
	 * @param string        $event   Key of EVENTS.
	 * @param \WP_User|null $user    Account.
	 * @param string        $subject Subject.
	 * @param int           $seconds How far to look back.
	 * @return int ID, 0 for none.
	 */
	public static function find( $event, $user, $subject, $seconds ) {
		global $wpdb;
		$table = esc_sql( Schema::table( 'activity' ) );
		return (int) $wpdb->get_var( $wpdb->prepare( "SELECT id FROM {$table} WHERE ip = %s AND created_at > %d AND event = %s AND user_id = %d AND subject = %s ORDER BY id DESC LIMIT 1", self::ip(), time() - $seconds, $event, $user ? $user->ID : 0, Log::text( $subject, 191 ) ) );
	}

	/**
	 * Adds one to the number of times that something happened.
	 *
	 * @param int $id Row.
	 * @return bool
	 */
	private static function raise( $id ) {
		global $wpdb;
		$table = esc_sql( Schema::table( 'activity' ) );
		return $id > 0 && (bool) $wpdb->query( $wpdb->prepare( "UPDATE {$table} SET hits = hits + 1, last_at = %d WHERE id = %d", time(), $id ) );
	}

	/**
	 * Turns an entry into another event, when what follows in the same request or login says more about it.
	 *
	 * @param int        $id     Row.
	 * @param string     $event  Key of EVENTS.
	 * @param array|null $detail New detail, null to keep it.
	 */
	public static function change( $id, $event, $detail = null ) {
		global $wpdb;
		$row = array(
			'event'   => $event,
			'kind'    => self::EVENTS[ $event ],
			'last_at' => time(),
		);
		if ( null !== $detail ) {
			$row['detail'] = self::pack( $detail );
		}
		$wpdb->update( Schema::table( 'activity' ), $row, array( 'id' => $id ) );
	}

	/**
	 * Takes back an entry when it turned out that nothing changed.
	 *
	 * @param int $id Row.
	 */
	public static function remove( $id ) {
		global $wpdb;
		$wpdb->delete( Schema::table( 'activity' ), array( 'id' => $id ) );
	}

	/**
	 * Does something for the panel of TowerHound. Entries that it causes name the panel.
	 *
	 * @param callable $work Work.
	 * @return mixed What it returns.
	 */
	public static function for_panel( callable $work ) {
		self::$is_panel = true;
		try {
			return $work();
		} finally {
			self::$is_panel = false;
		}
	}

	/**
	 * Who is doing something right now, and how.
	 *
	 * @return array {user_id, user_name, via, ip}
	 */
	public static function actor() {
		if ( self::$is_panel ) {
			return array(
				'via' => 'panel',
				'ip'  => '',
			) + self::name( null );
		}
		$via = self::via();
		if ( 'cli' === $via ) { // WP-CLI can take any user, and picks an administrator itself for some commands.
			return array(
				'via' => $via,
				'ip'  => '',
			) + self::name( null );
		}
		return array(
			'via' => $via,
			'ip'  => 'cron' === $via ? '' : self::ip(),
		) + self::name( function_exists( 'wp_get_current_user' ) ? wp_get_current_user() : null ); // Plugins may change something before WordPress has it.
	}

	/**
	 * User as it is stored. The name stays readable when the user is deleted later.
	 *
	 * @param \WP_User|null $user User.
	 * @return array {user_id, user_name}
	 */
	private static function name( $user ) {
		$is_user = $user instanceof \WP_User && $user->ID > 0;
		return array(
			'user_id'   => $is_user ? (int) $user->ID : 0,
			'user_name' => $is_user ? Log::text( $user->user_login, 60 ) : '',
		);
	}

	/**
	 * The way a request came.
	 *
	 * @return string cli, cron, xmlrpc, rest or web.
	 */
	public static function via() {
		foreach ( array(
			'WP_CLI'         => 'cli',
			'DOING_CRON'     => 'cron',
			'XMLRPC_REQUEST' => 'xmlrpc',
			'REST_REQUEST'   => 'rest',
		) as $constant => $via ) {
			if ( defined( $constant ) && constant( $constant ) ) {
				return $via;
			}
		}
		return 'web';
	}

	/**
	 * Address of the visitor.
	 *
	 * @return string
	 */
	public static function ip() {
		return Log::text( Ip::client( (string) Settings::get( 'ip_source' ) ), 45 );
	}

	/**
	 * What the browser or program says about itself.
	 *
	 * @return string
	 */
	private static function browser() {
		return isset( $_SERVER['HTTP_USER_AGENT'] ) ? Log::text( wp_unslash( $_SERVER['HTTP_USER_AGENT'] ), 255 ) : ''; // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- sanitized by Log::text().
	}

	/**
	 * Detail as it is stored.
	 *
	 * @param string[] $detail Name => text.
	 * @return string
	 */
	private static function pack( array $detail ) {
		$clean = array();
		foreach ( $detail as $name => $text ) {
			$clean[ $name ] = Log::text( $text, 300 );
		}
		return $clean ? (string) wp_json_encode( $clean ) : '';
	}

	/**
	 * Reads the detail of an entry.
	 *
	 * @param array $row Entry.
	 * @return string[] Name => text.
	 */
	public static function detail( array $row ) {
		$detail = json_decode( (string) $row['detail'], true );
		return is_array( $detail ) ? array_map( 'strval', array_filter( $detail, 'is_scalar' ) ) : array();
	}

	/**
	 * Pool for what concerns a user.
	 *
	 * @param \WP_User|null $user  User.
	 * @param string[]      $roles More roles that count, for example those they had before.
	 * @return int
	 */
	public static function pool_of( $user, array $roles = array() ) {
		foreach ( $roles as $role ) {
			$role = get_role( $role );
			if ( $role && $role->has_cap( 'edit_posts' ) ) {
				return self::IMPORTANT;
			}
		}
		$is_staff = $user && ( user_can( $user, 'edit_posts' ) || ( Network::is_on() && in_array( $user->user_login, get_super_admins(), true ) ) );
		return $is_staff ? self::IMPORTANT : self::VISITORS;
	}

	/**
	 * Lists entries, newest first.
	 *
	 * @param int    $limit  Most rows.
	 * @param string $kind   One of KINDS, empty for all.
	 * @param string $search Part of a user name, an address or of what it happened to, empty for all.
	 * @return array[]
	 */
	public static function entries( $limit, $kind = '', $search = '' ) {
		global $wpdb;
		$table = esc_sql( Schema::table( 'activity' ) );
		$like  = '%' . $wpdb->esc_like( $search ) . '%';
		return (array) $wpdb->get_results( $wpdb->prepare( "SELECT * FROM {$table} WHERE (kind = %s OR %s = '') AND (user_name LIKE %s OR ip LIKE %s OR subject LIKE %s) ORDER BY last_at DESC, id DESC LIMIT %d", $kind, $kind, $like, $like, $like, $limit ), ARRAY_A );
	}

	/**
	 * Number of entries of each kind, see entries().
	 *
	 * @param string $search Search.
	 * @return int[] Kind => number; the empty one stands for all.
	 */
	public static function counts( $search = '' ) {
		global $wpdb;
		$table  = esc_sql( Schema::table( 'activity' ) );
		$like   = '%' . $wpdb->esc_like( $search ) . '%';
		$counts = array_fill_keys( array_merge( array( '' ), self::KINDS ), 0 );
		foreach ( (array) $wpdb->get_results( $wpdb->prepare( "SELECT kind, COUNT(*) AS n FROM {$table} WHERE user_name LIKE %s OR ip LIKE %s OR subject LIKE %s GROUP BY kind", $like, $like, $like ), ARRAY_A ) as $row ) {
			$counts[ $row['kind'] ] = (int) $row['n'];
			$counts['']            += (int) $row['n'];
		}
		return $counts;
	}

	/**
	 * Deletes entries older than the given time, and what is too much in each pool.
	 *
	 * @param int $before Unix time.
	 */
	public static function prune( $before ) {
		global $wpdb;
		$table = esc_sql( Schema::table( 'activity' ) );
		$wpdb->query( $wpdb->prepare( "DELETE FROM {$table} WHERE last_at < %d", $before ) );
		foreach ( array_keys( self::MAX_ROWS ) as $pool ) {
			self::trim( $pool );
		}
	}

	/**
	 * Deletes the oldest rows of a pool that has too many.
	 *
	 * @param int $pool Pool.
	 */
	private static function trim( $pool ) {
		global $wpdb;
		$table = esc_sql( Schema::table( 'activity' ) );
		$last  = (int) $wpdb->get_var( $wpdb->prepare( "SELECT id FROM {$table} WHERE pool = %d ORDER BY id DESC LIMIT 1 OFFSET %d", $pool, self::MAX_ROWS[ $pool ] ) );
		if ( $last > 0 ) {
			$wpdb->query( $wpdb->prepare( "DELETE FROM {$table} WHERE pool = %d AND id <= %d", $pool, $last ) );
		}
	}
}
