<?php
/**
 * Commands from the panel.
 *
 * @package TowerHound
 */

namespace TowerHound\Connect;

use TowerHound\Activity\Journal;
use TowerHound\Admin\Actions;
use TowerHound\Firewall\Blocks;
use TowerHound\Login\LoginGuard;
use TowerHound\Repair\Repairs;
use TowerHound\Repair\SafeFile;
use TowerHound\Scanner\Findings;
use TowerHound\Scanner\ScanRunner;
use TowerHound\Support\Cloudflare;
use TowerHound\Support\Ip;
use TowerHound\Support\Paths;
use TowerHound\Support\Schema;
use TowerHound\Support\Settings;

defined( 'ABSPATH' ) || exit;

// phpcs:disable WordPress.DB.DirectDatabaseQuery -- own table, no WordPress API exists for it.
// phpcs:disable WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- table names come from Schema::table().

/**
 * Checks and carries out signed commands.
 *
 * A command counts only when it is signed by a key that is built into the plugin, names this site, is not too old and
 * was not carried out before, and only while the site is at its registered address. The list of actions is closed: none
 * runs code, writes content that the panel sends, installs anything or changes a setting other than the lists of
 * addresses. Actions on files are limited to files that the site itself reported, with the content it reported.
 */
final class Commands {

	/** Start of the signed text. It keeps apart what else the same key may sign. */
	const PREFIX = "towerhound-site-command-v1\n";

	/** Longest time in seconds between the signature and the end of a command. */
	const MAX_WINDOW = 21600;

	/** Seconds that the clock of this server may be behind. */
	const MAX_SKEW = 300;

	/** Seconds after which a command that was started but has no result counts as interrupted. */
	const INTERRUPTED = 600;

	/** Largest networks that can be blocked. */
	const MIN_BITS_IPV4 = 16;
	const MIN_BITS_IPV6 = 32;

	/**
	 * Actions with their arguments and whether they change the site.
	 */
	const ACTIONS = array(
		'scan.start'         => array( array(), false ),
		'scan.stop'          => array( array(), false ),
		'finding.recheck'    => array( self::FINDING, false ),
		'finding.ignore'     => array( self::FINDING, true ),
		'finding.reopen'     => array( self::FINDING, true ),
		'finding.quarantine' => array( self::FINDING, true ),
		'finding.restore'    => array( self::FINDING, true ),
		'finding.replace'    => array( self::FINDING, true ),
		'ip.block'           => array( array( 'ip', 'seconds' ), true ),
		'ip.unblock'         => array( array( 'ip' ), true ),
		'ip.allow'           => array( array( 'ip' ), true ),
		'login.unlock'       => array( array( 'ip' ), true ),
	);
	const FINDING = array( 'finding_id', 'path', 'rule_id', 'sha256' );

	/**
	 * English explanations of the codes that are not notice codes of the admin page.
	 */
	const REASONS = array(
		'unknown_key'        => 'The command is signed with a key this plugin version does not know.',
		'bad_signature'      => 'The signature of the command is not valid.',
		'invalid_envelope'   => 'The command cannot be read.',
		'wrong_site'         => 'The command is for another site.',
		'not_yet_valid'      => 'The command is not valid yet. The clock of the server may be wrong.',
		'expired'            => 'The command has expired.',
		'unknown_action'     => 'This plugin version does not know the action.',
		'invalid_args'       => 'The arguments of the command are not valid.',
		'monitor_only'       => 'TOWERHOUND_MONITOR_ONLY is set in wp-config.php, so nothing can be changed from the panel.',
		'unknown_finding'    => 'The site has no such finding.',
		'file_changed'       => 'The file is not the one that was reported. Nothing was changed.',
		'finding_closed'     => 'The finding is closed already.',
		'finding_not_stored' => 'The database did not accept the change.',
		'interrupted'        => 'The command was started, but the server stopped before it was finished.',
		'command_failed'     => 'The command stopped with an error.',
		'not_connected'      => 'The scan could not be started.',
	);

	/**
	 * Whether the owner of the site turned off changes from the panel.
	 *
	 * @return bool
	 */
	public static function is_monitor_only() {
		return defined( 'TOWERHOUND_MONITOR_ONLY' ) && TOWERHOUND_MONITOR_ONLY;
	}

	/**
	 * Checks a command, carries it out and reports the result.
	 *
	 * @param mixed    $envelope {id, key_id, payload, sig} as it came from TowerHound.
	 * @param string[] $keys     Public keys that may sign commands.
	 */
	public static function handle( $envelope, array $keys = Trust::COMMAND_KEYS ) {
		$site_id = Connection::get()['site_id'];
		if ( ! is_array( $envelope ) || ! isset( $envelope['id'] ) || ! is_string( $envelope['id'] ) || ! preg_match( Registration::ID, $envelope['id'] ) || ! Connection::is_home( $site_id ) ) {
			return;
		}
		$id                     = $envelope['id'];
		list( $command, $code ) = self::verify( $envelope, $site_id, $keys, time() );
		if ( '' !== $code ) {
			self::deliver( $site_id, $id, self::refused( 'rejected', $code ) );
			return;
		}
		if ( ! self::claim( $id, $command['expires_at'] ) ) {
			self::repeat( $site_id, $id );
			return;
		}
		try {
			$result = Journal::for_panel(
				function () use ( $command ) {
					return self::carry_out( $command );
				}
			);
		} catch ( \Throwable $e ) {
			$result = self::refused( 'failed', 'command_failed' );
		}
		self::store( $id, $result );
		self::deliver( $site_id, $id, $result );
	}

	/**
	 * Checks who signed a command, for whom it is and whether it is still valid. The first thing that is wrong counts.
	 *
	 * @param array    $envelope {id, key_id, payload, sig}.
	 * @param string   $site_id  ID of this site.
	 * @param string[] $keys     Public keys, see Trust::COMMAND_KEYS.
	 * @param int      $now      Unix time.
	 * @return array {payload, error code}. The payload is empty unless the code is.
	 */
	public static function verify( array $envelope, $site_id, array $keys, $now ) {
		$key = isset( $envelope['key_id'] ) && is_string( $envelope['key_id'] ) ? $envelope['key_id'] : '';
		if ( ! isset( $keys[ $key ] ) ) {
			return array( array(), 'unknown_key' );
		}
		$payload = isset( $envelope['payload'] ) && is_string( $envelope['payload'] ) ? base64_decode( $envelope['payload'], true ) : false; // phpcs:ignore WordPress.PHP.DiscouragedPHPFunctions.obfuscation_base64_decode -- JSON, checked below.
		if ( ! is_string( $payload ) || ! isset( $envelope['sig'] ) || ! is_string( $envelope['sig'] ) || ! KeyPair::verify( $envelope['sig'], self::PREFIX . $payload, $keys[ $key ] ) ) {
			return array( array(), 'bad_signature' );
		}
		$command = json_decode( $payload, true );
		if ( ! is_array( $command )
			|| ! isset( $command['v'], $command['id'], $command['site_id'], $command['action'], $command['args'], $command['issued_at'], $command['expires_at'] )
			|| 1 !== $command['v'] || $envelope['id'] !== $command['id'] || ! is_array( $command['args'] ) || ! is_string( $command['action'] )
			|| ! is_int( $command['issued_at'] ) || ! is_int( $command['expires_at'] )
		) {
			return array( array(), 'invalid_envelope' );
		}
		if ( $site_id !== $command['site_id'] || '' === $site_id ) {
			return array( array(), 'wrong_site' );
		}
		if ( $command['issued_at'] - self::MAX_SKEW > $now ) {
			return array( array(), 'not_yet_valid' );
		}
		if ( $command['expires_at'] < $now || $command['expires_at'] - $command['issued_at'] > self::MAX_WINDOW ) {
			return array( array(), 'expired' );
		}
		return array( $command, '' );
	}

	/**
	 * Whether the arguments of an action are what the protocol says, no more and no less.
	 *
	 * @param string $action Action.
	 * @param array  $args   Arguments.
	 * @return bool
	 */
	public static function has_valid_args( $action, array $args ) {
		$expected = self::ACTIONS[ $action ][0];
		$given    = array_map( 'strval', array_keys( $args ) );
		sort( $given );
		sort( $expected );
		if ( $given !== $expected ) {
			return false;
		}
		if ( self::FINDING === self::ACTIONS[ $action ][0] ) {
			$needs_hash = in_array( $action, array( 'finding.quarantine', 'finding.restore' ), true );
			return is_string( $args['path'] ) && '' !== $args['path']
				&& is_string( $args['rule_id'] ) && '' !== $args['rule_id']
				&& is_string( $args['finding_id'] )
				&& ( null === $args['sha256'] ? ! $needs_hash : is_string( $args['sha256'] ) && 1 === preg_match( '/^[0-9a-f]{64}$/D', $args['sha256'] ) );
		}
		if ( ! $expected ) {
			return true;
		}
		$ip = $args['ip'];
		if ( ! is_string( $ip ) || '' === $ip || Ip::normalize_range( $ip ) !== $ip ) {
			return false;
		}
		$is_range = false !== strpos( $ip, '/' );
		switch ( $action ) {
			case 'ip.block':
				$parts = explode( '/', $ip );
				$least = false !== strpos( $ip, ':' ) ? self::MIN_BITS_IPV6 : self::MIN_BITS_IPV4;
				return in_array( $args['seconds'], array_values( Blocks::DURATIONS ), true )
					&& ( ! $is_range || (int) $parts[1] >= $least )
					&& Ip::is_public( $parts[0] ) && ! Ip::overlaps( $ip, Cloudflare::RANGES );
			case 'ip.allow':
				return ! $is_range && Ip::is_public( $ip ) && ! Ip::overlaps( $ip, Cloudflare::RANGES );
			case 'login.unlock':
				return ! $is_range;
			default:
				return true;
		}
	}

	/**
	 * Carries out a command whose origin was checked.
	 *
	 * @param array $command Payload.
	 * @return array Result for TowerHound.
	 */
	private static function carry_out( array $command ) {
		$action = $command['action'];
		$args   = $command['args'];
		if ( ! isset( self::ACTIONS[ $action ] ) ) {
			return self::refused( 'rejected', 'unknown_action' );
		}
		if ( ! self::has_valid_args( $action, $args ) ) {
			return self::refused( 'rejected', 'invalid_args' );
		}
		if ( self::ACTIONS[ $action ][1] && self::is_monitor_only() ) {
			return self::refused( 'rejected', 'monitor_only' );
		}
		if ( self::FINDING === self::ACTIONS[ $action ][0] ) {
			return self::on_finding( $action, $args );
		}
		switch ( $action ) {
			case 'scan.start':
				$code = ScanRunner::start( 'panel' ) ? '' : 'not_connected';
				break;
			case 'scan.stop':
				ScanRunner::cancel(); // When none is running, that is what was asked for.
				$code = '';
				break;
			case 'ip.block':
				$code = self::block( $args['ip'], $args['seconds'] );
				break;
			case 'ip.unblock':
				$code = Blocks::remove( $args['ip'] );
				$code = in_array( $code, array( 'ip_unblocked', 'block_missing' ), true ) ? '' : $code;
				break;
			case 'ip.allow':
				$code = Settings::allow_ip( $args['ip'] ) ? '' : 'ip_failed';
				break;
			default:
				LoginGuard::unlock_ip( $args['ip'] );
				$code = '';
		}
		return '' === $code ? self::done() : self::refused( 'failed', $code );
	}

	/**
	 * Blocks an address or network.
	 *
	 * @param string $range   Address or network.
	 * @param int    $seconds Duration.
	 * @return string Error code, empty when it worked.
	 */
	private static function block( $range, $seconds ) {
		$code = Blocks::refusal( $range, '', Ip::own(), (array) Settings::get( 'allowlist_ips' ) );
		$code = '' === $code ? Blocks::add( $range, (string) array_search( $seconds, Blocks::DURATIONS, true ) ) : $code;
		return 'ip_blocked' === $code ? '' : $code;
	}

	/**
	 * Carries out a command about a finding.
	 *
	 * @param string $action Action.
	 * @param array  $args   {finding_id, path, rule_id, sha256}.
	 * @return array Result.
	 */
	private static function on_finding( $action, array $args ) {
		$row = Findings::find( $args['path'], $args['rule_id'] );
		if ( ! $row ) {
			return self::refused( 'rejected', 'unknown_finding' );
		}
		$id = (int) $row['id'];
		if ( 'finding.restore' === $action ) {
			$copy = Repairs::latest_of( $row['path'] );
			if ( ! $copy ) {
				return self::refused( 'failed', 'restore_missing', $id );
			}
			if ( $copy['sha256'] !== $args['sha256'] ) {
				return self::refused( 'rejected', 'file_changed', $id );
			}
			return self::repaired( Repairs::restore( (int) $copy['id'], false ), $id );
		}

		if ( ! self::is_same_file( $row, $args['sha256'] ) ) {
			if ( 'finding.recheck' === $action ) {
				ScanRunner::recheck( $row ); // The next report brings the new state of the file.
			}
			return self::refused( 'rejected', 'file_changed', $id );
		}
		switch ( $action ) {
			case 'finding.recheck':
				return 'unknown' === ScanRunner::recheck( $row ) ? self::refused( 'failed', 'recheck_unknown', $id ) : self::done( $id );
			case 'finding.quarantine':
				return self::repaired( Repairs::fix( $id, Repairs::QUARANTINE, 0, (string) $args['sha256'] ), $id );
			case 'finding.replace':
				return self::repaired( Repairs::fix( $id, Repairs::REPLACE, 0, (string) $args['sha256'] ), $id );
			default:
				if ( 'resolved' === $row['status'] ) {
					return self::refused( 'failed', 'finding_closed', $id );
				}
				return Findings::set_status( $id, 'finding.ignore' === $action ? 'ignored' : 'open' ) ? self::done( $id ) : self::refused( 'failed', 'finding_not_stored', $id );
		}
	}

	/**
	 * Whether the file of a finding still has the content that the user of the panel saw.
	 *
	 * @param array       $row    Finding.
	 * @param string|null $sha256 Hash in the command, null for a file that was not there or too large to be hashed.
	 * @return bool
	 */
	private static function is_same_file( array $row, $sha256 ) {
		clearstatcache();
		$abs = Paths::abs( $row['path'] );
		if ( null === $sha256 ) {
			return '' === $row['sha256'] && ( 'core.missing' !== $row['rule_id'] || ! file_exists( $abs ) );
		}
		$now = SafeFile::sha256( $abs );
		return '' !== $now && hash_equals( $sha256, $now );
	}

	/**
	 * Result of a change of a file.
	 *
	 * @param string $code Notice code of Repairs.
	 * @param int    $id   Finding ID.
	 * @return array
	 */
	private static function repaired( $code, $id ) {
		if ( in_array( $code, array( 'file_quarantined', 'file_replaced', 'file_restored', 'restored_unchecked' ), true ) ) {
			return self::done( $id );
		}
		if ( 'file_changed' === $code ) {
			return self::refused( 'rejected', $code, $id );
		}
		$names = array(
			'finding_missing' => 'finding_closed',
			'file_readonly'   => 'not_writable',
		);
		return self::refused( 'failed', isset( $names[ $code ] ) ? $names[ $code ] : $code, $id, $code );
	}

	/**
	 * Result of a command that worked.
	 *
	 * @param int $id Finding ID, 0 for none.
	 * @return array
	 */
	private static function done( $id = 0 ) {
		return self::with_finding(
			array(
				'v'      => 1,
				'status' => 'succeeded',
			),
			$id
		);
	}

	/**
	 * Result of a command that did not work.
	 *
	 * @param string $status rejected when it was not tried, otherwise failed.
	 * @param string $code   Error code.
	 * @param int    $id     Finding ID, 0 for none.
	 * @param string $notice Notice code with the explanation, if it is not the error code.
	 * @return array
	 */
	private static function refused( $status, $code, $id = 0, $notice = '' ) {
		return self::with_finding(
			array(
				'v'      => 1,
				'status' => $status,
				'error'  => array(
					'code'    => substr( $code, 0, 32 ),
					'message' => self::explain( $code, '' === $notice ? $code : $notice ),
				),
			),
			$id
		);
	}

	/**
	 * Adds the state of a finding to a result.
	 *
	 * @param array $result Result.
	 * @param int   $id     Finding ID, 0 for none.
	 * @return array
	 */
	private static function with_finding( array $result, $id ) {
		$finding = $id > 0 ? Report::finding( $id ) : null;
		return $finding ? $result + array( 'result' => array( 'finding' => $finding ) ) : $result;
	}

	/**
	 * Explains an error code in English, whatever the language of the site is.
	 *
	 * @param string $code   Error code.
	 * @param string $notice Notice code of the admin page.
	 * @return string
	 */
	private static function explain( $code, $notice ) {
		if ( isset( self::REASONS[ $code ] ) ) {
			return self::REASONS[ $code ];
		}
		$original = function ( $translation, $text, $domain ) {
			return 'towerhound' === $domain ? $text : $translation;
		};
		add_filter( 'gettext', $original, 99, 3 );
		$messages = Actions::messages();
		remove_filter( 'gettext', $original, 99 );
		return isset( $messages[ $notice ] ) ? substr( $messages[ $notice ][1], 0, 1024 ) : self::REASONS['command_failed'];
	}

	/**
	 * Notes that a command is being carried out. The database decides who does it when two requests have the same one.
	 *
	 * @param string $id         Command ID.
	 * @param int    $expires_at End of the command.
	 * @return bool False when it was started before.
	 */
	private static function claim( $id, $expires_at ) {
		global $wpdb;
		$table = esc_sql( Schema::table( 'commands' ) );
		return 1 === (int) $wpdb->query( $wpdb->prepare( "INSERT IGNORE INTO {$table} (id, created_at, expires_at, result, sent) VALUES (%s, %d, %d, '', 0)", $id, time(), $expires_at ) );
	}

	/**
	 * Keeps the result of a command until TowerHound has it, and as long as the command could come back.
	 *
	 * @param string $id     Command ID.
	 * @param array  $result Result.
	 */
	private static function store( $id, array $result ) {
		global $wpdb;
		$wpdb->update( Schema::table( 'commands' ), array( 'result' => (string) wp_json_encode( $result ) ), array( 'id' => $id ), array( '%s' ), array( '%s' ) );
	}

	/**
	 * Answers a command that was started before: with the stored result, or as interrupted when there is none.
	 *
	 * @param string $site_id ID of this site.
	 * @param string $id      Command ID.
	 */
	private static function repeat( $site_id, $id ) {
		global $wpdb;
		$table = esc_sql( Schema::table( 'commands' ) );
		$row   = $wpdb->get_row( $wpdb->prepare( "SELECT * FROM {$table} WHERE id = %s", $id ), ARRAY_A );
		if ( ! $row || ( '' === $row['result'] && time() - (int) $row['created_at'] < self::INTERRUPTED ) ) {
			return; // Not stored at all, or another request is working on it.
		}
		$result = '' === $row['result'] ? null : json_decode( $row['result'], true );
		if ( ! is_array( $result ) ) {
			$result = self::refused( 'failed', 'interrupted' );
			self::store( $id, $result );
		}
		self::deliver( $site_id, $id, $result );
	}

	/**
	 * Sends results that did not get through before.
	 *
	 * @param string $site_id ID of this site.
	 */
	public static function send_results( $site_id ) {
		global $wpdb;
		$table = esc_sql( Schema::table( 'commands' ) );
		$rows  = (array) $wpdb->get_results( $wpdb->prepare( "SELECT id, result FROM {$table} WHERE sent = 0 AND result <> '' AND expires_at >= %d ORDER BY created_at LIMIT 20", time() ), ARRAY_A );
		foreach ( $rows as $row ) {
			$result = json_decode( $row['result'], true );
			if ( is_array( $result ) && ! self::deliver( $site_id, $row['id'], $result ) ) {
				return;
			}
		}
	}

	/**
	 * Sends the result of a command, if this is still the registered site. A copy of the site must not report in its name.
	 *
	 * @param string $site_id ID of the site that the command was for.
	 * @param string $id      Command ID.
	 * @param array  $result  Result.
	 * @return bool Whether TowerHound was reached.
	 */
	private static function deliver( $site_id, $id, array $result ) {
		$client = Connection::is_home( $site_id ) ? Connection::client() : null;
		if ( ! $client ) {
			return false;
		}
		$answer = $client->send( 'POST', '/commands/' . $id . '/result', $result );
		if ( ! $answer['ok'] && ( $answer['status'] < 400 || $answer['status'] >= 500 || in_array( $answer['status'], array( 401, 403, 429 ), true ) ) ) {
			Connection::hold( $site_id, $answer['wait'] );
			return false; // Later. Any other answer is final: the command is unknown, or TowerHound no longer waits for it.
		}
		global $wpdb;
		$wpdb->update( Schema::table( 'commands' ), array( 'sent' => 1 ), array( 'id' => $id ), array( '%d' ), array( '%s' ) );
		return true;
	}

	/**
	 * Deletes commands that can no longer come back: a day after their end, in case the clock of the server is changed.
	 */
	public static function prune() {
		global $wpdb;
		$table = esc_sql( Schema::table( 'commands' ) );
		$wpdb->query( $wpdb->prepare( "DELETE FROM {$table} WHERE expires_at < %d", time() - DAY_IN_SECONDS ) );
	}

	/**
	 * Deletes all commands, because the identity they were for is gone.
	 */
	public static function forget_all() {
		global $wpdb;
		$table = esc_sql( Schema::table( 'commands' ) );
		$wpdb->query( "DELETE FROM {$table}" );
	}
}
