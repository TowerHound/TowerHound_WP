<?php
/**
 * New lists of known bad addresses from TowerHound.
 *
 * @package TowerHound
 */

namespace TowerHound\Connect;

use TowerHound\Firewall\IpList;
use TowerHound\Support\Settings;

defined( 'ABSPATH' ) || exit;

/**
 * See SignedListUpdates.
 */
final class IpUpdates extends SignedListUpdates {

	const SOURCE     = IpList::class;
	const NAME       = 'ip_list_state';
	const LOCK       = 'ip_list';
	const PATH       = '/ip-list';
	const MAX_ANSWER = 5000000;

	/**
	 * Whether the owner of the site uses the list.
	 *
	 * @return bool
	 */
	protected static function is_wanted() {
		return (bool) Settings::get( 'ip_list_enabled' );
	}
}
