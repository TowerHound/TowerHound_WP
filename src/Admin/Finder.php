<?php
/**
 * Search across settings, findings, files and addresses.
 *
 * @package TowerHound
 */

namespace TowerHound\Admin;

use TowerHound\Firewall\Blocks;
use TowerHound\Firewall\Exceptions;
use TowerHound\Firewall\Log;
use TowerHound\Login\LoginGuard;
use TowerHound\Scanner\ChangeGroups;
use TowerHound\Scanner\Findings;
use TowerHound\Scanner\Scans;

defined( 'ABSPATH' ) || exit;

/**
 * Finds what the search dialog offers. Results are plain text; admin.js puts them on the page as text nodes.
 */
final class Finder {

	const LIMIT = 5; // Results per group.
	const ICONS = array( 'gear', 'login', 'wall', 'shield', 'file', 'high', 'medium', 'low', 'info', 'ok', 'close' ); // The page has these ready for the results.

	/**
	 * Searches everything.
	 *
	 * @param string $query Text; empty lists the settings.
	 * @return array[] Groups: {title, items: {title, text, url, icon, mono}[]}. Empty groups are left out.
	 */
	public static function search( $query ) {
		$query  = trim( $query );
		$groups = array(
			array(
				'title' => __( 'Settings', 'towerhound' ),
				'items' => self::pick( self::settings(), $query ),
			),
		);
		if ( '' !== $query ) {
			$groups[] = array(
				'title' => __( 'Activity', 'towerhound' ),
				'items' => array_merge( self::pick( self::activity(), $query ), self::addresses( $query ) ),
			);
			$groups[] = array(
				'title' => __( 'Findings', 'towerhound' ),
				'items' => self::findings( $query ),
			);
			$groups[] = array(
				'title' => __( 'Changed files', 'towerhound' ),
				'items' => self::changes( $query ),
			);
		}
		return array_values(
			array_filter(
				$groups,
				function ( $group ) {
					return ! empty( $group['items'] );
				}
			)
		);
	}

	/**
	 * Entries that contain every word of the query. Matches in the title come first.
	 *
	 * @param array[] $entries Entries with an extra "words" key.
	 * @param string  $query   Query.
	 * @return array[]
	 */
	public static function pick( array $entries, $query ) {
		$words = preg_split( '/\s+/', $query, -1, PREG_SPLIT_NO_EMPTY );
		$first = array();
		$rest  = array();
		foreach ( $entries as $entry ) {
			$text     = $entry['title'] . ' ' . $entry['text'] . ' ' . $entry['words'];
			$in_title = true;
			foreach ( $words as $word ) {
				if ( false === stripos( $text, $word ) ) {
					continue 2;
				}
				$in_title = $in_title && false !== stripos( $entry['title'], $word );
			}
			unset( $entry['words'] );
			if ( $in_title ) {
				$first[] = $entry;
			} else {
				$rest[] = $entry;
			}
		}
		return array_slice( array_merge( $first, $rest ), 0, self::LIMIT );
	}

	/**
	 * Settings with the place where they are.
	 *
	 * @return array[]
	 */
	private static function settings() {
		$logins    = __( 'Firewall, Firewall settings, Logins', 'towerhound' );
		$requests  = __( 'Firewall, Firewall settings, Requests', 'towerhound' );
		$addresses = __( 'Firewall, Firewall settings, Visitor addresses', 'towerhound' );
		$scanning  = __( 'Settings, Scanning', 'towerhound' );
		$data      = __( 'Settings, Your data', 'towerhound' );
		$tweaks    = __( 'Security tweaks', 'towerhound' );

		return array(
			self::setting( 'firewall', 'login_guard_enabled', __( 'Login protection', 'towerhound' ), $logins, __( 'brute force password xml-rpc', 'towerhound' ) ),
			self::setting( 'firewall', 'login_max_attempts', __( 'Failed login attempts allowed', 'towerhound' ), $logins, __( 'limit password tries', 'towerhound' ) ),
			self::setting( 'firewall', 'login_lockout_minutes', __( 'Lockout duration', 'towerhound' ), $logins, __( 'login block time minutes', 'towerhound' ) ),
			self::setting( 'firewall', 'firewall_enabled', __( 'Request firewall', 'towerhound' ), $requests, __( 'block attack sql injection xss', 'towerhound' ) ),
			self::setting( 'firewall', 'firewall_log_only', __( 'Log only', 'towerhound' ), $requests, __( 'test mode learning monitor observe firewall', 'towerhound' ) ),
			self::setting( 'firewall', 'ip_list_enabled', __( 'Known bad addresses', 'towerhound' ), $requests, __( 'ip blocklist blacklist reputation attackers', 'towerhound' ) ),
			self::setting( 'firewall', 'country_scope', __( 'Country blocking', 'towerhound' ), $requests, __( 'countries geo geoip geoblocking region login', 'towerhound' ) ),
			self::setting( 'firewall', 'rate_limit_enabled', __( 'Request limit', 'towerhound' ), $requests, __( 'rate limiting throttle flood too many requests', 'towerhound' ) ),
			self::setting( 'firewall', 'rate_limit_requests', __( 'Requests allowed per minute', 'towerhound' ), $requests, __( 'rate limit threshold', 'towerhound' ) ),
			self::setting( 'firewall', 'rate_limit_minutes', __( 'Waiting time', 'towerhound' ), $requests, __( 'rate limit duration minutes', 'towerhound' ) ),
			self::setting( 'firewall', 'ip_source', __( 'Where to read the visitor’s IP', 'towerhound' ), $addresses, __( 'proxy cloudflare header address', 'towerhound' ) ),
			self::setting( 'firewall', 'allowlist_ips', __( 'Always allowed addresses', 'towerhound' ), $addresses, __( 'allowlist whitelist ip cidr', 'towerhound' ) ),
			self::setting( 'firewall', 'log_retention_days', __( 'Keep log entries for', 'towerhound' ), $addresses, __( 'retention days delete', 'towerhound' ) ),
			self::setting( 'tweaks', 'tweak_xmlrpc', __( 'Block XML-RPC', 'towerhound' ), $tweaks, __( 'xmlrpc.php pingback trackback jetpack hardening disable', 'towerhound' ) ),
			self::setting( 'tweaks', 'tweak_file_editor', __( 'Lock the file editor', 'towerhound' ), $tweaks, __( 'plugin theme code editor DISALLOW_FILE_EDIT hardening disable', 'towerhound' ) ),
			self::setting( 'tweaks', 'tweak_app_passwords', __( 'Block application passwords', 'towerhound' ), $tweaks, __( 'rest api apps hardening disable', 'towerhound' ) ),
			self::setting( 'tweaks', 'tweak_user_names', __( 'Hide user names', 'towerhound' ), $tweaks, __( 'user enumeration author username rest api sitemap hardening', 'towerhound' ) ),
			self::setting( 'tweaks', 'tweak_login_errors', __( 'Same message for every failed login', 'towerhound' ), $tweaks, __( 'login error username password hint hardening', 'towerhound' ) ),
			self::setting( 'tweaks', 'uploads', __( 'PHP files in the uploads folder', 'towerhound' ), $tweaks, __( 'block php execution htaccess nginx hardening disable', 'towerhound' ) ),
			self::setting( 'settings', 'scan_daily', __( 'Automatic scan', 'towerhound' ), $scanning, __( 'daily schedule cron', 'towerhound' ) ),
			self::setting( 'settings', 'scan_exclude', __( 'Skip these paths', 'towerhound' ), $scanning, __( 'exclude ignore folder', 'towerhound' ) ),
			self::setting( 'settings', 'scan_max_file_mb', __( 'Largest file to check', 'towerhound' ), $scanning, __( 'maximum size limit mb', 'towerhound' ) ),
			self::setting( 'settings', 'keep_data_on_uninstall', __( 'Keep data after uninstalling', 'towerhound' ), $data, __( 'delete remove history', 'towerhound' ) ),
			self::setting( 'settings', 'attack_statistics', __( 'Report blocked attacks', 'towerhound' ), $data, __( 'statistics share privacy opt out', 'towerhound' ) ),
		);
	}

	/**
	 * One settings entry.
	 *
	 * @param string $tab   Tab.
	 * @param string $field Field name.
	 * @param string $title Title.
	 * @param string $place Where the setting is.
	 * @param string $words Other words people may type.
	 * @return array
	 */
	private static function setting( $tab, $field, $title, $place, $words ) {
		return array(
			'title' => $title,
			'text'  => $place,
			'words' => $words,
			'url'   => AdminPage::url( $tab, 'firewall' === $tab ? array( 'view' => 'settings' ) : array() ) . '#th-' . $field,
			'icon'  => 'gear',
			'mono'  => false,
		);
	}

	/**
	 * Parts of the activity page.
	 *
	 * @return array[]
	 */
	private static function activity() {
		$locked  = count( LoginGuard::active_lockouts() );
		$logged  = Log::count_requests();
		$banned  = count( Blocks::active() );
		$excepts = count( Exceptions::all() );
		$none    = __( 'Firewall, Activity. None right now', 'towerhound' );
		return array(
			array(
				'title' => __( 'Login lockouts', 'towerhound' ),
				/* translators: %s: number of addresses. */
				'text'  => $locked > 0 ? sprintf( _n( 'Firewall, Activity. %s address right now', 'Firewall, Activity. %s addresses right now', $locked, 'towerhound' ), Format::number( $locked ) ) : $none,
				'words' => __( 'locked out unlock', 'towerhound' ),
				'url'   => AdminPage::url( 'firewall' ) . '#th-lockouts',
				'icon'  => 'login',
				'mono'  => false,
			),
			array(
				'title' => __( 'Two-factor login', 'towerhound' ),
				'text'  => __( 'Firewall, Two-factor login', 'towerhound' ),
				'words' => __( '2fa mfa totp authenticator app code backup codes second factor phone role required reset', 'towerhound' ),
				'url'   => AdminPage::url( 'firewall', array( 'view' => Screens\TwoFactorScreen::VIEW ) ),
				'icon'  => 'login',
				'mono'  => false,
			),
			array(
				'title' => __( 'Firewall log', 'towerhound' ),
				/* translators: %s: number of requests. */
				'text'  => $logged > 0 ? sprintf( _n( 'Firewall, Activity. %s request', 'Firewall, Activity. %s requests', $logged, 'towerhound' ), Format::number( $logged ) ) : $none,
				'words' => __( 'blocked requests attacks', 'towerhound' ),
				'url'   => AdminPage::url( 'firewall' ) . '#th-requests',
				'icon'  => 'wall',
				'mono'  => false,
			),
			array(
				'title' => __( 'Blocked addresses', 'towerhound' ),
				/* translators: %s: number of addresses. */
				'text'  => $banned > 0 ? sprintf( _n( 'Firewall. %s address or range', 'Firewall. %s addresses and ranges', $banned, 'towerhound' ), Format::number( $banned ) ) : __( 'Firewall. None right now', 'towerhound' ),
				'words' => __( 'ip block unblock ban blacklist blocklist cidr', 'towerhound' ),
				'url'   => AdminPage::url( 'firewall', array( 'view' => 'blocked' ) ),
				'icon'  => 'wall',
				'mono'  => false,
			),
			array(
				'title' => __( 'Exceptions', 'towerhound' ),
				/* translators: %s: number of exceptions. */
				'text'  => $excepts > 0 ? sprintf( _n( 'Firewall. %s exception from the rules', 'Firewall. %s exceptions from the rules', $excepts, 'towerhound' ), Format::number( $excepts ) ) : __( 'Firewall. None right now', 'towerhound' ),
				'words' => __( 'false positive harmless request blocked by mistake whitelist rule', 'towerhound' ),
				'url'   => AdminPage::url( 'firewall', array( 'view' => 'exceptions' ) ),
				'icon'  => 'wall',
				'mono'  => false,
			),
			array(
				'title' => __( 'Activity log', 'towerhound' ),
				'text'  => __( 'Logins and changes that matter for security', 'towerhound' ),
				'words' => __( 'audit trail history last logins failed who changed user role plugin theme settings', 'towerhound' ),
				'url'   => AdminPage::url( 'activity' ),
				'icon'  => 'info',
				'mono'  => false,
			),
			array(
				'title' => __( 'Logged in now', 'towerhound' ),
				'text'  => __( 'Activity log. Users with an open session', 'towerhound' ),
				'words' => __( 'sessions online users', 'towerhound' ),
				'url'   => AdminPage::url( 'activity', array( 'view' => Screens\ActivityScreen::SESSIONS ) ),
				'icon'  => 'login',
				'mono'  => false,
			),
			array(
				'title' => __( 'After an attack', 'towerhound' ),
				'text'  => __( 'Scan results. Log everybody out, reset passwords, renew the security keys', 'towerhound' ),
				'words' => __( 'hacked recovery end sessions force password reset application passwords salts secret keys wp-config', 'towerhound' ),
				'url'   => Screens\RecoveryScreen::url(),
				'icon'  => 'shield',
				'mono'  => false,
			),
			array(
				'title' => __( 'Recommendations', 'towerhound' ),
				'text'  => __( 'Security tweaks. Risky settings that are easy to correct', 'towerhound' ),
				'words' => __( 'hardening php version https ssl certificate debug log display errors admin user name registration default role automatic updates permissions site health', 'towerhound' ),
				'url'   => Screens\RecommendationsScreen::url(),
				'icon'  => 'shield',
				'mono'  => false,
			),
			array(
				'title' => __( 'Live traffic', 'towerhound' ),
				'text'  => __( 'Firewall. Requests as they arrive', 'towerhound' ),
				'words' => __( 'visitors realtime requests', 'towerhound' ),
				'url'   => AdminPage::url( 'firewall', array( 'view' => 'live' ) ),
				'icon'  => 'wall',
				'mono'  => false,
			),
		);
	}

	/**
	 * Addresses in the lockouts, in the list of blocked addresses and in the firewall log.
	 *
	 * @param string $query Query.
	 * @return array[]
	 */
	private static function addresses( $query ) {
		if ( ! preg_match( '/^[0-9a-f:.]{2,45}$/i', $query ) ) {
			return array();
		}
		$items = array();
		foreach ( LoginGuard::active_lockouts() as $row ) {
			if ( 0 === stripos( $row['ip'], $query ) && count( $items ) < self::LIMIT ) {
				$items[] = array(
					'title' => $row['ip'],
					/* translators: %s: date and time. */
					'text'  => sprintf( __( 'Locked out until %s', 'towerhound' ), Format::when( (int) $row['locked_until'] ) ),
					'url'   => AdminPage::url( 'firewall' ) . '#th-lockouts',
					'icon'  => 'login',
					'mono'  => true,
				);
			}
		}
		foreach ( array_slice( Blocks::search( $query ), 0, self::LIMIT, true ) as $range => $block ) {
			$items[] = array(
				'title' => $range,
				/* translators: %s: date and time. */
				'text'  => $block[1] > 0 ? sprintf( __( 'Blocked until %s', 'towerhound' ), Format::when( (int) $block[1] ) ) : __( 'Blocked permanently', 'towerhound' ),
				'url'   => AdminPage::url(
					'firewall',
					array(
						'view' => 'blocked',
						's'    => $range,
					)
				),
				'icon'  => 'wall',
				'mono'  => true,
			);
		}
		foreach ( Log::find_ips( $query, self::LIMIT ) as $row ) {
			$items[] = array(
				'title' => $row['ip'],
				/* translators: %s: number of requests. */
				'text'  => sprintf( _n( 'Firewall, Activity. %s blocked request', 'Firewall, Activity. %s blocked requests', (int) $row['n'], 'towerhound' ), Format::number( (int) $row['n'] ) ),
				'url'   => AdminPage::url( 'firewall', array( 's' => $row['ip'] ) ) . '#th-requests',
				'icon'  => 'wall',
				'mono'  => true,
			);
		}
		return $items;
	}

	/**
	 * Open and ignored findings.
	 *
	 * @param string $query Query.
	 * @return array[]
	 */
	private static function findings( $query ) {
		$rules = Labels::findings_like( $query );
		$items = array();
		foreach ( array( 'open', 'ignored' ) as $status ) {
			$ids = array_slice( Findings::ids( $status, array(), $query, $rules ), 0, self::LIMIT - count( $items ) );
			foreach ( Findings::by_ids( $ids ) as $row ) {
				$items[] = array(
					'title' => Labels::finding( $row['rule_id'] ),
					/* translators: %s: file path. */
					'text'  => 'ignored' === $status ? sprintf( __( 'Ignored, %s', 'towerhound' ), $row['path'] ) : $row['path'],
					'url'   => AdminPage::url(
						'findings',
						array(
							'view'    => 'list',
							'status'  => 'ignored' === $status ? $status : '',
							'finding' => $row['id'],
						)
					),
					'icon'  => Ui::severity_group( $row['severity'] ),
					'mono'  => false,
				);
			}
		}
		return $items;
	}

	/**
	 * Files that were added, modified or deleted.
	 *
	 * @param string $query Query.
	 * @return array[]
	 */
	private static function changes( $query ) {
		$items = array();
		foreach ( Scans::find_changes( $query, 50 ) as $row ) {
			if ( isset( $items[ $row['path'] ] ) || count( $items ) >= self::LIMIT ) {
				continue;
			}
			$folder                = ChangeGroups::folder( $row['path'] );
			$items[ $row['path'] ] = array(
				'title' => (string) substr( $row['path'], strlen( $folder ) ),
				/* translators: %s: folder. */
				'text'  => sprintf( __( 'File changes, %s', 'towerhound' ), '' === $folder ? __( 'Site root', 'towerhound' ) : $folder ),
				'url'   => AdminPage::url(
					'changes',
					array(
						'scan' => $row['scan_id'],
						's'    => $row['path'],
					)
				),
				'icon'  => 'file',
				'mono'  => true,
			);
		}
		return array_values( $items );
	}
}
