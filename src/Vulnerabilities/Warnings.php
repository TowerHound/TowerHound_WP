<?php
/**
 * Known vulnerabilities in what is installed.
 *
 * @package TowerHound
 */

namespace TowerHound\Vulnerabilities;

use TowerHound\Connect\Sync;
use TowerHound\Support\Network;
use TowerHound\Support\Options;

defined( 'ABSPATH' ) || exit;

/**
 * Compares the installed versions with the list and keeps the result, so that the admin menu can show a number without
 * reading the list on every page.
 */
final class Warnings {

	/** Result of the last comparison: {state, checked_at, items}. */
	const OPTION = 'towerhound_vulnerabilities';

	/** What an administrator set aside: key => {version, ids}. */
	const IGNORED = 'towerhound_vulnerabilities_ignored';

	/**
	 * Registers the hooks after which other versions may be installed.
	 */
	public static function register() {
		foreach ( array( 'upgrader_process_complete', 'activated_plugin', 'deactivated_plugin', 'deleted_plugin', 'switch_theme', 'deleted_theme' ) as $hook ) {
			add_action( $hook, array( __CLASS__, 'expire' ), 20, 0 );
		}
	}

	/**
	 * Notes that the result may be out of date. After an update the old version of WordPress is still loaded, so the
	 * comparison waits for the next request, which is the next report to TowerHound at the latest.
	 */
	public static function expire() {
		if ( Network::is_on() ) {
			Options::delete_cached( Installed::IN_USE );
		}
		$stored = self::stored();
		if ( '' !== $stored['state'] ) {
			$stored['state'] = '';
			Options::update( self::OPTION, $stored, false );
			Sync::soon();
		}
	}

	/**
	 * Compares again if the result was marked as out of date. For every page of the admin area.
	 */
	public static function catch_up() {
		$stored = self::stored();
		if ( '' === $stored['state'] && $stored['checked_at'] > 0 ) {
			self::refresh();
		}
	}

	/**
	 * Compares what is installed with the list, unless both are the same as the last time.
	 */
	public static function refresh() {
		$head = KnownList::head();
		if ( ! $head ) {
			Options::delete( self::OPTION );
			return;
		}
		$installed = Installed::all();
		$state     = md5( $head['version'] . "\n" . wp_json_encode( $installed ) );
		if ( self::stored()['state'] === $state ) {
			return;
		}
		$result = array(
			'state'      => $state,
			'checked_at' => time(),
			'items'      => self::compare( $installed, KnownList::find( $installed ) ),
		);
		Options::update( self::OPTION, $result, false );
	}

	/**
	 * Compares versions with the entries of the list. This has no WordPress dependency.
	 *
	 * @param array[] $installed See Installed::all().
	 * @param array[] $known     See KnownList::find().
	 * @return array[] Key => {type, slug, name, version, active, fix, records: list of {id, title, affected, fix}}.
	 */
	public static function compare( array $installed, array $known ) {
		$items = array();
		foreach ( $installed as $key => $item ) {
			$records = array();
			foreach ( isset( $known[ $key ] ) ? $known[ $key ] : array() as $entry ) {
				list( $id, $title, $ranges, $fixed ) = $entry;
				$affected                            = Versions::affected( $item['version'], $ranges );
				if ( '' !== $affected ) {
					$records[] = array(
						'id'       => $id,
						'title'    => $title,
						'affected' => $affected,
						'fix'      => Versions::fix_for( $item['version'], $fixed ),
					);
				}
			}
			if ( $records ) {
				$items[ $key ] = $item + array(
					'fix'     => Versions::fix_for_all( array_column( $records, 'fix' ) ),
					'records' => $records,
				);
			}
		}
		return $items;
	}

	/**
	 * Vulnerable software.
	 *
	 * @param bool $ignored Whether to list what was set aside instead.
	 * @return array[] See compare(). What is in use comes first.
	 */
	public static function all( $ignored = false ) {
		$aside = Options::get( self::IGNORED, array() );
		$aside = is_array( $aside ) ? $aside : array();
		$items = array_filter(
			self::stored()['items'],
			function ( $item, $key ) use ( $aside, $ignored ) {
				return self::is_ignored( $item, isset( $aside[ $key ] ) ? $aside[ $key ] : null ) === $ignored;
			},
			ARRAY_FILTER_USE_BOTH
		);
		uasort(
			$items,
			function ( $a, $b ) {
				return $a['active'] === $b['active'] ? strcasecmp( $a['name'], $b['name'] ) : ( $a['active'] ? -1 : 1 );
			}
		);
		return $items;
	}

	/**
	 * Time of the last comparison.
	 *
	 * @return int 0 for never.
	 */
	public static function checked_at() {
		return self::stored()['checked_at'];
	}

	/**
	 * Sets a warning aside, or brings it back.
	 *
	 * @param string $key    Key of the item.
	 * @param bool   $ignore Whether to set it aside.
	 * @return string Notice code.
	 */
	public static function set_ignored( $key, $ignore ) {
		$items = self::stored()['items'];
		if ( ! isset( $items[ $key ] ) ) {
			return 'vulnerability_missing';
		}
		$aside = Options::get( self::IGNORED, array() );
		$aside = array_intersect_key( is_array( $aside ) ? $aside : array(), $items ); // What is no longer vulnerable needs no entry.
		unset( $aside[ $key ] );
		if ( $ignore ) {
			$aside[ $key ] = array(
				'version' => $items[ $key ]['version'],
				'ids'     => array_column( $items[ $key ]['records'], 'id' ),
			);
		}
		Options::update( self::IGNORED, $aside, false );
		return $ignore ? 'vulnerability_ignored' : 'vulnerability_restored';
	}

	/**
	 * Whether a decision to ignore still covers an item: the same version, and nothing new became known about it.
	 *
	 * @param array $item     See compare().
	 * @param mixed $decision {version, ids}, null for none.
	 * @return bool
	 */
	public static function is_ignored( array $item, $decision ) {
		return is_array( $decision ) && isset( $decision['version'], $decision['ids'] ) && is_array( $decision['ids'] ) && $decision['version'] === $item['version']
			&& ! array_diff( array_column( $item['records'], 'id' ), $decision['ids'] );
	}

	/**
	 * The stored result.
	 *
	 * @return array {state, checked_at, items}
	 */
	private static function stored() {
		$stored = Options::get( self::OPTION, array() );
		if ( ! is_array( $stored ) || ! isset( $stored['state'], $stored['checked_at'], $stored['items'] ) || ! is_array( $stored['items'] ) ) {
			return array(
				'state'      => '',
				'checked_at' => 0,
				'items'      => array(),
			);
		}
		return $stored;
	}
}
