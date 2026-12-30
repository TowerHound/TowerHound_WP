<?php
/**
 * What the site tells TowerHound.
 *
 * @package TowerHound
 */

namespace TowerHound\Connect;

use TowerHound\Repair\Originals;
use TowerHound\Repair\Repairs;
use TowerHound\Scanner\Findings;
use TowerHound\Scanner\Scans;
use TowerHound\Vulnerabilities\Warnings;

defined( 'ABSPATH' ) || exit;

/**
 * Puts together the parts of a sync request. Everything that leaves the site is in this class, except the requests that
 * PanelTraffic sends while somebody watches them in the panel, and the numbers of AttackReports if an administrator agreed.
 *
 * Never in a report: the content of files, the code that matched, anything from the database or wp-config.php, users of the
 * site, addresses of visitors, and which plugins and themes are installed, except those in a version with a known vulnerability.
 */
final class Report {

	/** Findings in one request. */
	const PAGE_ITEMS = 500;

	/** Bytes of findings in one request; the whole request may have 512 KB. */
	const PAGE_BYTES = 400000;

	/** Vulnerable versions in one report, records of each, and bytes of all of them. */
	const VULNERABLE_ITEMS   = 100;
	const VULNERABLE_RECORDS = 20;
	const VULNERABLE_BYTES   = 90000;

	/** Seconds that one sync may spend on looking for originals. */
	const LOOKUP_SECONDS = 15;

	/**
	 * Time at which this request stops looking for originals.
	 *
	 * @var float
	 */
	private static $lookup_until = 0.0;

	/**
	 * Quarantined files by path, read once per list.
	 *
	 * @var array[]
	 */
	private static $quarantined = array();

	/**
	 * Versions that TowerHound accepts.
	 *
	 * @return string[]
	 */
	public static function versions() {
		$versions = array(
			'platform_version' => (string) get_bloginfo( 'version' ),
			'php_version'      => PHP_VERSION,
			'plugin_version'   => TOWERHOUND_VERSION,
		);
		return array_map(
			function ( $version ) {
				return substr( (string) preg_replace( '/[^0-9A-Za-z.+_~-]/', '', $version ), 0, 32 );
			},
			$versions
		);
	}

	/**
	 * The part of the request that every site sends.
	 *
	 * @param string $url Address the site has now.
	 * @return array
	 */
	public static function base( $url ) {
		$scan   = Scans::latest();
		$report = array(
			'v'              => 1,
			'site'           => array( 'url' => $url ) + self::versions(),
			'remote_actions' => Commands::is_monitor_only() ? 'monitor_only' : 'allowed',
			'live_traffic'   => PanelTraffic::is_off() ? 'off' : 'available',
			'counts'         => Findings::by_severity() + array(
				'ignored'     => Findings::count( 'ignored' ),
				'quarantined' => self::count_quarantined(),
			),
		);
		if ( $scan ) {
			$report['scan'] = array(
				'status'        => in_array( $scan['status'], array( 'running', 'completed', 'cancelled' ), true ) ? $scan['status'] : 'failed',
				'started_at'    => (int) $scan['started_at'],
				'finished_at'   => $scan['finished_at'] ? (int) $scan['finished_at'] : null,
				'files_scanned' => (int) $scan['files_indexed'],
			);
		}
		return $report;
	}

	/**
	 * What is installed in a version with a known vulnerability, for the panel. Warnings that an administrator set aside are
	 * left out.
	 *
	 * @return array|null {total, items}. Null when the site has no list to compare with.
	 */
	public static function vulnerable() {
		Warnings::refresh(); // Plugins can also be updated without WordPress, for example over SFTP.
		if ( ! Warnings::checked_at() ) {
			return null;
		}
		$all   = Warnings::all();
		$items = array();
		$bytes = 0;
		foreach ( array_slice( $all, 0, self::VULNERABLE_ITEMS ) as $warning ) {
			$item = self::vulnerable_item( $warning );
			$size = strlen( (string) wp_json_encode( $item ) );
			if ( $bytes + $size > self::VULNERABLE_BYTES ) {
				break;
			}
			$items[] = $item;
			$bytes  += $size + 1;
		}
		return array(
			'total' => count( $all ),
			'items' => $items,
		);
	}

	/**
	 * Describes one vulnerable version.
	 *
	 * @param array $warning See Warnings::compare().
	 * @return array
	 */
	private static function vulnerable_item( array $warning ) {
		$records = array();
		foreach ( array_slice( $warning['records'], 0, self::VULNERABLE_RECORDS ) as $record ) {
			$records[] = array(
				'id'    => $record['id'],
				'title' => $record['title'],
				'fix'   => '' === $record['fix'] ? null : $record['fix'],
			);
		}
		return array(
			'type'          => $warning['type'],
			'slug'          => $warning['slug'],
			'name'          => $warning['name'],
			'version'       => $warning['version'],
			'active'        => $warning['active'],
			'fix'           => '' === $warning['fix'] ? null : $warning['fix'],
			'records_total' => count( $warning['records'] ),
			'records'       => $records,
		);
	}

	/**
	 * Findings in portions that fit into one request each.
	 *
	 * @param bool $complete Whether to list all findings that are not resolved. Otherwise only those that changed since
	 *                       they were sent.
	 * @return \Generator At least one portion: {items, sent: finding ID => fingerprint, last: bool}.
	 */
	public static function pages( $complete ) {
		self::$quarantined  = self::load_quarantined();
		self::$lookup_until = microtime( true ) + self::LOOKUP_SECONDS;

		$page  = array(
			'items' => array(),
			'sent'  => array(),
			'last'  => false,
		);
		$empty = $page;
		$bytes = 0;
		$after = 0;
		do {
			$rows = Findings::after( $after, self::PAGE_ITEMS );
			foreach ( $rows as $row ) {
				$after  = (int) $row['id'];
				$status = self::status( $row );
				if ( 'resolved' === $status && ( $complete || '' === $row['sent'] ) ) {
					continue; // Not in the complete list, or gone before TowerHound heard of it.
				}
				$item  = self::item( $row, $status );
				$print = self::fingerprint( $item );
				$size  = strlen( (string) json_encode( $item ) ); // phpcs:ignore WordPress.WP.AlternativeFunctions.json_encode_json_encode -- wp_json_encode() would change a path that is not UTF-8 instead of refusing it.
				if ( 0 === $size || ( ! $complete && $print === $row['sent'] ) ) {
					continue; // A path that is not UTF-8 cannot be named in JSON.
				}
				if ( $page['items'] && ( count( $page['items'] ) >= self::PAGE_ITEMS || $bytes + $size > self::PAGE_BYTES ) ) {
					yield $page;
					$page  = $empty;
					$bytes = 0;
				}
				$page['items'][] = $item;
				$bytes          += $size + 1;
				if ( $print !== $row['sent'] ) {
					$page['sent'][ $after ] = $print;
				}
			}
		} while ( $rows );
		$page['last'] = true;
		yield $page;
	}

	/**
	 * Describes one finding.
	 *
	 * @param array  $row    Row of Findings::after().
	 * @param string $status See status().
	 * @return array
	 */
	private static function item( array $row, $status ) {
		$copy = 'quarantined' === $status ? self::$quarantined[ $row['path'] ] : null;
		$size = $copy ? $copy['size'] : $row['size'];
		$time = $copy ? $copy['mtime'] : $row['mtime'];
		return array(
			'path'        => $row['path'],
			'rule_id'     => $row['rule_id'],
			'category'    => $row['category'],
			'severity'    => $row['severity'],
			'line'        => (int) $row['line'],
			'sha256'      => '' === $row['sha256'] ? null : $row['sha256'],
			'size'        => null === $size ? null : (int) $size,
			'modified_at' => null === $time ? null : (int) $time,
			'replaceable' => in_array( $status, array( 'open', 'ignored' ), true ) && self::has_original( $row ),
			'status'      => $status,
			'first_seen'  => (int) $row['first_seen'],
			'last_seen'   => (int) $row['last_seen'],
		);
	}

	/**
	 * Recognizes a finding that TowerHound has in the same form already. The time it was last seen changes with every
	 * scan and is brought up to date by the daily complete list.
	 *
	 * @param array $item See item().
	 * @return string
	 */
	private static function fingerprint( array $item ) {
		unset( $item['last_seen'] );
		return md5( (string) json_encode( $item ) ); // phpcs:ignore WordPress.WP.AlternativeFunctions.json_encode_json_encode -- not sent.
	}

	/**
	 * Status of a finding as TowerHound knows it. The site closes the findings of a file that it quarantines; as long as
	 * the file can be put back, they are "quarantined".
	 *
	 * @param array $row Finding.
	 * @return string open, ignored, quarantined or resolved.
	 */
	private static function status( array $row ) {
		if ( 'resolved' !== $row['status'] || ! isset( self::$quarantined[ $row['path'] ] ) ) {
			return $row['status'];
		}
		$copy = self::$quarantined[ $row['path'] ];
		return (int) $copy['finding_id'] === (int) $row['id'] || ( '' !== $row['sha256'] && $copy['sha256'] === $row['sha256'] ) ? 'quarantined' : 'resolved';
	}

	/**
	 * State of one finding for the result of a command.
	 *
	 * @param int $id Finding ID.
	 * @return array|null {status, sha256}
	 */
	public static function finding( $id ) {
		$row = Findings::get( $id );
		if ( ! $row ) {
			return null;
		}
		self::$quarantined = self::load_quarantined();
		return array(
			'status' => self::status( $row ),
			'sha256' => '' === $row['sha256'] ? null : $row['sha256'],
		);
	}

	/**
	 * Files in quarantine by path. When there are several versions of a file, the latest counts.
	 *
	 * @return array[]
	 */
	private static function load_quarantined() {
		$files = array();
		foreach ( Repairs::quarantined() as $row ) {
			$files[ $row['path'] ] = $row;
		}
		return $files;
	}

	/**
	 * Number of findings whose file is in quarantine.
	 *
	 * @return int
	 */
	private static function count_quarantined() {
		self::$quarantined = self::load_quarantined();
		$count             = 0;
		foreach ( Findings::of_paths( array_keys( self::$quarantined ) ) as $row ) {
			$count += 'quarantined' === self::status( $row ) ? 1 : 0;
		}
		return $count;
	}

	/**
	 * Whether WordPress.org has the original of the file. The answer is kept with the finding until the content of the
	 * file changes. What there is no time for is reported as "no" and corrected by a later sync.
	 *
	 * @param array $row Finding.
	 * @return bool
	 */
	private static function has_original( array $row ) {
		if ( Findings::ORIGINAL_UNKNOWN !== (int) $row['original'] ) {
			return Findings::ORIGINAL_EXISTS === (int) $row['original'];
		}
		if ( 'core.missing' === $row['rule_id'] || microtime( true ) > self::$lookup_until ) {
			return false; // A missing file cannot be replaced from the panel.
		}
		$original = Originals::find( $row['path'] );
		if ( Originals::FAILED === $original ) {
			self::$lookup_until = 0.0; // WordPress.org does not answer. Do not wait for it once per finding.
			return false;
		}
		Findings::set_original( $row['path_hash'], is_array( $original ) ? Findings::ORIGINAL_EXISTS : Findings::ORIGINAL_NONE );
		return is_array( $original );
	}
}
