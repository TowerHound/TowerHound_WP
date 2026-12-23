<?php
/**
 * Groups file changes by folder.
 *
 * @package TowerHound
 */

namespace TowerHound\Scanner;

use TowerHound\Support\Paths;

defined( 'ABSPATH' ) || exit;

/**
 * Collects change rows into folders. Only the rows that will be displayed are kept, so the size of the report does
 * not matter.
 */
final class ChangeGroups {

	/**
	 * Groups by folder: {folder, code, total, added, modified, deleted, rows}. "rows" maps row IDs to sort keys.
	 *
	 * @var array[]
	 */
	private $groups = array();

	/**
	 * Rows kept per folder.
	 *
	 * @var int
	 */
	private $limit;

	/**
	 * Rows kept for single folders.
	 *
	 * @var int[]
	 */
	private $limits;

	/**
	 * Constructor.
	 *
	 * @param int   $limit  Rows kept per folder.
	 * @param int[] $limits Folder => rows kept, where it differs.
	 */
	public function __construct( $limit, array $limits = array() ) {
		$this->limit  = max( 1, (int) $limit );
		$this->limits = $limits;
	}

	/**
	 * Adds a change.
	 *
	 * @param int    $id   Row ID.
	 * @param string $path Stored path.
	 * @param string $type added, modified or deleted.
	 */
	public function add( $id, $path, $type ) {
		$folder = self::folder( $path );
		if ( ! isset( $this->groups[ $folder ] ) ) {
			$this->groups[ $folder ] = array(
				'folder'   => $folder,
				'code'     => 0,
				'total'    => 0,
				'added'    => 0,
				'modified' => 0,
				'deleted'  => 0,
				'rows'     => array(),
			);
		}
		$group   = &$this->groups[ $folder ];
		$is_code = self::is_code( $path );
		++$group['total'];
		$group['code'] += $is_code ? 1 : 0;
		if ( isset( $group[ $type ] ) ) {
			++$group[ $type ];
		}
		$group['rows'][ (int) $id ] = ( $is_code ? '0' : '1' ) . $path;

		$limit = isset( $this->limits[ $folder ] ) ? (int) $this->limits[ $folder ] : $this->limit;
		if ( count( $group['rows'] ) > 2 * $limit + 50 ) {
			$group['rows'] = self::first( $group['rows'], $limit );
		}
	}

	/**
	 * Groups in display order: folders with code files first, then the ones with more changes.
	 *
	 * @return array[] "rows" is a list of row IDs.
	 */
	public function all() {
		$groups = array_values( $this->groups );
		usort(
			$groups,
			function ( $a, $b ) {
				$code = ( $b['code'] > 0 ? 1 : 0 ) - ( $a['code'] > 0 ? 1 : 0 );
				if ( 0 !== $code ) {
					return $code;
				}
				return $a['total'] !== $b['total'] ? $b['total'] - $a['total'] : strcmp( $a['folder'], $b['folder'] );
			}
		);
		foreach ( $groups as &$group ) {
			$limit         = isset( $this->limits[ $group['folder'] ] ) ? (int) $this->limits[ $group['folder'] ] : $this->limit;
			$group['rows'] = array_keys( self::first( $group['rows'], $limit ) );
		}
		return $groups;
	}

	/**
	 * Folder a path is listed under, with a trailing slash; empty for the site root. Plugins and themes are kept
	 * together, wp-admin and wp-includes as well, other files are grouped by their first two folders.
	 *
	 * @param string $path Stored path.
	 * @return string
	 */
	public static function folder( $path ) {
		$parts = explode( '/', $path );
		array_pop( $parts );
		$depth = 2;
		if ( isset( $parts[0] ) && in_array( $parts[0], array( 'wp-admin', 'wp-includes' ), true ) ) {
			$depth = 1;
		} elseif ( isset( $parts[1] ) && 'wp-content' === $parts[0] ) {
			$depth = 3;
		} elseif ( Paths::is_absolute( $path ) ) {
			$depth = max( 2, count( $parts ) ); // Content directory outside the WordPress root.
		}
		$parts = array_slice( $parts, 0, $depth );
		return empty( $parts ) ? '' : implode( '/', $parts ) . '/';
	}

	/**
	 * Whether a changed file can run code or change how code runs.
	 *
	 * @param string $path Stored path.
	 * @return bool
	 */
	public static function is_code( $path ) {
		return in_array( FileTypes::classify( $path, '' ), array( FileTypes::PHP, FileTypes::JS, FileTypes::SERVER, FileTypes::HTML ), true );
	}

	/**
	 * First rows in display order.
	 *
	 * @param string[] $rows  Row ID => sort key.
	 * @param int      $limit Limit.
	 * @return string[]
	 */
	private static function first( array $rows, $limit ) {
		asort( $rows, SORT_STRING );
		return array_slice( $rows, 0, $limit, true );
	}
}
