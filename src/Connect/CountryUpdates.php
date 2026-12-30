<?php
/**
 * New country data from TowerHound.
 *
 * @package TowerHound
 */

namespace TowerHound\Connect;

use TowerHound\Firewall\CountryList;
use TowerHound\Support\Settings;

defined( 'ABSPATH' ) || exit;

/**
 * See SignedListUpdates. The site gets the data for all countries and does not say which ones it blocks.
 */
final class CountryUpdates extends SignedListUpdates {

	const SOURCE     = CountryList::class;
	const NAME       = 'countries_state';
	const LOCK       = 'countries';
	const PATH       = '/countries';
	const MAX_ANSWER = 9000000;
	const TIMEOUT    = 30;

	/**
	 * Whether the owner of the site uses the list.
	 *
	 * @return bool
	 */
	protected static function is_wanted() {
		return '' !== Settings::get( 'country_scope' );
	}
}
