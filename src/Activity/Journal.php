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
 * type their password there by mistake. Email addresses are not stored either, unless one is the user name of an account.
 *
 * The table cannot grow without a limit. Entries are deleted after the time that the settings name for logs, and each pool has a
 * highest number of rows. There are four pools, so that neither a wave of failed logins or registrations nor somebody with few rights
 * can push out what matters. What a single account can add in an hour is limited as well, see add_own().
 */
final class Journal {

	/** What administrators did, and what happened to them, to the software and to the settings. */
	const IMPORTANT = 0;

	/** Logins and accounts of people who can only read, such as customers of a shop. */
	const VISITORS = 1;

	/** Failed logins. */
	const FAILED = 2;

	/** Logins and accounts of people who can write, but not administrate. */
	const STAFF = 3;

	/** Most rows per pool. */
	const MAX_ROWS = array(
		self::IMPORTANT => 10000,
		self::VISITORS  => 5000,
		self::FAILED    => 5000,
		self::STAFF     => 5000,
	);

	/** New rows after which a pool is checked, on average. Until the next check it can have some more than its limit. */
	const CHECK_EVERY = 50;

	/** New rows for failed logins per hour. What comes on top of that is only counted, see add_failed(). */
	const MAX_FAILED_PER_HOUR = 200;

	/** The same for each account: logins and what its user changes about it. */
	const MAX_OWN_PER_HOUR = 30;

	/** The same for each account: somebody had the right password and did not get in. */
	const MAX_KNOWN_PER_HOUR = 10;

	/** Events of that kind. They do not count for MAX_FAILED_PER_HOUR, so that a wave of wrong passwords does not hide them. */
	const KNOWN = array( 'login_waiting', 'login_refused', 'code_failed' );

	/** Actor of an entry that stands for many requests. */
	const NOWHERE = array(
		'user_id'   => 0,
		'user_name' => '',
		'via'       => '',
		'ip'        => '',
	);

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
		'more'                 => 'login', // Or the kind of the event that it stands for, see add_own().
		'user_created'         => 'user',
		'user_deleted'         => 'user',
		'user_removed'         => 'user',
		'role_changed'         => 'user',
		'rights_changed'       => 'user',
		'super_admin_added'    => 'user',
		'super_admin_removed'  => 'user',
		'password_changed'     => 'user',
		'email_changed'        => 'user',
		'app_password_added'   => 'user',
		'app_password_deleted' => 'user',
		'all_apps_deleted'     => 'user',
		'sessions_ended'       => 'user',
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
		'keys_renewed'         => 'setting',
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
	 * @param array  $entry What is known about it, all of it optional: subject (what it happened to), detail (name => text), pool, kind,
	 *                      user (WP_User who did it, or whose login it is; null for nobody; the current user by default).
	 * @return int ID of the row, 0 if it could not be stored.
	 */
	public static function add( $event, array $entry = array() ) {
		global $wpdb;
		$now      = time();
		$kind     = isset( $entry['kind'] ) ? $entry['kind'] : self::EVENTS[ $event ];
		$is_known = array_key_exists( 'user', $entry );
		$actor    = isset( $entry['actor'] ) ? $entry['actor'] : self::actor( $is_known );
		if ( $is_known ) {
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
			'user_agent' => ( 'login' === $kind || 'failed' === $kind ) && 'more' !== $event && 'failed_more' !== $event ? self::browser() : '',
		);
		if ( ! self::insert( $row ) ) {
			return 0;
		}
		$id = (int) $wpdb->insert_id;
		// Not simply every 50th number: some databases count in steps, and then there may be none that can be divided by 50.
		if ( 0 === crc32( (string) $id ) % self::CHECK_EVERY ) {
			self::trim( $pool );
		}
		return $id;
	}

	/**
	 * Stores a row. WordPress refuses one with characters that the table cannot hold, such as an emoji in the name of a browser where the
	 * database still uses three bytes per character. So these are replaced, and nobody can stay out of the log that way.
	 *
	 * @param array $row Row.
	 * @return bool
	 */
	private static function insert( array $row ) {
		global $wpdb;
		$table = Schema::table( 'activity' );
		if ( $wpdb->insert( $table, $row ) ) {
			return true;
		}
		foreach ( array( '/[\x{10000}-\x{10FFFF}]/u', '/[^\x20-\x7E]/' ) as $pattern ) {
			$clean = preg_replace( $pattern, '?', $row );
			if ( array_map( 'strval', $row ) !== $clean && $wpdb->insert( $table, $clean ) ) {
				return true;
			}
		}
		return false;
	}

	/**
	 * Adds an entry that the user of an account, or somebody with its password, can cause as often as they like. After a number of them
	 * in an hour, one row per event counts the rest.
	 *
	 * @param string   $event Key of EVENTS.
	 * @param \WP_User $user  Account.
	 * @param array    $entry See add().
	 * @return int ID of the row, 0 if it was only counted or could not be stored.
	 */
	public static function add_own( $event, $user, array $entry ) {
		if ( ! self::is_too_much( $event, $user ) ) {
			return self::add( $event, $entry );
		}
		if ( ! self::raise( self::find( 'more', $user, $event, HOUR_IN_SECONDS, '' ) ) ) {
			$more = array(
				'actor'   => self::NOWHERE,
				'user'    => $user,
				'subject' => $event,
				'kind'    => self::EVENTS[ $event ],
				'detail'  => array(), // That of the first one would say nothing about the others.
			);
			self::add( 'more', $more + $entry );
		}
		return 0;
	}

	/**
	 * Whether an account has as many entries of the last hour as it can get.
	 *
	 * @param string   $event Event that comes next.
	 * @param \WP_User $user  Account.
	 * @return bool
	 */
	public static function is_too_much( $event, $user ) {
		global $wpdb;
		$table = esc_sql( Schema::table( 'activity' ) );
		$since = time() - HOUR_IN_SECONDS;
		if ( in_array( $event, self::KNOWN, true ) ) {
			return (int) $wpdb->get_var( $wpdb->prepare( "SELECT COUNT(*) FROM {$table} WHERE user_id = %d AND created_at > %d AND event IN ('login_waiting', 'login_refused', 'code_failed')", $user->ID, $since ) ) >= self::MAX_KNOWN_PER_HOUR;
		}
		// What was changed about the account by somebody who is not logged in counts too: that is how a password is reset.
		return (int) $wpdb->get_var( $wpdb->prepare( "SELECT COUNT(*) FROM {$table} WHERE user_id IN (0, %d) AND created_at > %d AND event <> 'more' AND ((kind = 'login' AND user_id = %d) OR (kind = 'user' AND subject = %s))", $user->ID, $since, $user->ID, Log::text( $user->user_login, 191 ) ) ) >= self::MAX_OWN_PER_HOUR;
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
		if ( self::raise( self::find( $event, $user, $subject, HOUR_IN_SECONDS ) ) ) {
			return;
		}
		if ( $user && in_array( $event, self::KNOWN, true ) ) {
			$entry = array(
				'user'    => $user,
				'subject' => $subject,
				'pool'    => Rights::pool_of( $user ),
			);
			self::add_own( $event, $user, $entry );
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
		if ( ! self::raise( self::find( 'failed_more', null, '', HOUR_IN_SECONDS, '' ) ) ) {
			$entry = array(
				'actor' => self::NOWHERE,
				'pool'  => self::FAILED,
			);
			self::add( 'failed_more', $entry );
		}
	}

	/**
	 * Finds the last entry for an event, account, subject and address.
	 *
	 * @param string        $event   Key of EVENTS.
	 * @param \WP_User|null $user    Account.
	 * @param string        $subject Subject.
	 * @param int           $seconds How far to look back.
	 * @param string|null   $ip      Address, null for that of this request.
	 * @return int ID, 0 for none.
	 */
	public static function find( $event, $user, $subject, $seconds, $ip = null ) {
		global $wpdb;
		$table = esc_sql( Schema::table( 'activity' ) );
		return (int) $wpdb->get_var( $wpdb->prepare( "SELECT id FROM {$table} WHERE ip = %s AND created_at > %d AND event = %s AND user_id = %d AND subject = %s ORDER BY id DESC LIMIT 1", null === $ip ? self::ip() : $ip, time() - $seconds, $event, $user ? $user->ID : 0, Log::text( $subject, 191 ) ) );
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
	 * @param int    $id    Row.
	 * @param string $event Key of EVENTS.
	 * @param array  $entry What else changes: detail, pool.
	 * @param string $from  Event that the entry must have so far, empty for any.
	 * @return bool Whether there was such an entry.
	 */
	public static function change( $id, $event, array $entry = array(), $from = '' ) {
		global $wpdb;
		$row = array(
			'event'   => $event,
			'kind'    => self::EVENTS[ $event ],
			'last_at' => time(),
		);
		if ( isset( $entry['detail'] ) ) {
			$row['detail'] = self::pack( $entry['detail'] );
		}
		if ( isset( $entry['pool'] ) ) {
			$row['pool'] = $entry['pool'];
		}
		return (bool) $wpdb->update( Schema::table( 'activity' ), $row, array( 'id' => $id ) + ( '' === $from ? array() : array( 'event' => $from ) ) );
	}

	/**
	 * Takes back an entry when it turned out that nothing changed.
	 *
	 * @param int    $id    Row.
	 * @param string $event Event that it must have.
	 */
	public static function remove( $id, $event ) {
		global $wpdb;
		$row = array(
			'id'    => $id,
			'event' => $event,
		);
		$wpdb->delete( Schema::table( 'activity' ), $row );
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
	 * @param bool $is_known Whether the caller knows the user. Then nobody is looked up, and the entry names nobody.
	 * @return array {user_id, user_name, via, ip}
	 */
	public static function actor( $is_known = false ) {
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
			'ip'  => self::ip(), // Also of who calls wp-cron.php. Mostly that is the server itself.
		) + self::name( $is_known ? null : self::current_user() );
	}

	/**
	 * User who is logged in, as far as WordPress can tell right now.
	 *
	 * Plugins may change something before WordPress has the function for that, or while it finds out who the user is: some check a
	 * password then, or make the account of somebody who comes from a single sign-on. Asking again at that moment would call the same
	 * plugin again, without an end.
	 *
	 * @return \WP_User|null
	 */
	private static function current_user() {
		if ( ! function_exists( 'wp_get_current_user' ) ) {
			return null;
		}
		if ( doing_filter( 'determine_current_user' ) ) {
			return isset( $GLOBALS['current_user'] ) && $GLOBALS['current_user'] instanceof \WP_User ? $GLOBALS['current_user'] : null;
		}
		return wp_get_current_user();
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
	 * Detail as it is stored. Names can come from a plugin as well. The column holds 64 KB, which is enough for 14 long texts even if each
	 * character needs 12 bytes.
	 *
	 * @param string[] $detail Name => text.
	 * @return string
	 */
	private static function pack( array $detail ) {
		$clean = array();
		foreach ( $detail as $name => $text ) {
			$name = Log::text( $name, 60 );
			if ( ! isset( $clean[ $name ] ) ) { // The first ones matter most.
				$clean[ $name ] = Log::text( $text, 300 );
			}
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
