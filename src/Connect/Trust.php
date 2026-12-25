<?php
/**
 * Where the plugin connects to and whose commands it accepts.
 *
 * @package TowerHound
 */

namespace TowerHound\Connect;

defined( 'ABSPATH' ) || exit;

/**
 * Fixed values. They are part of the plugin on purpose: a setting or an option could be changed by whoever can write
 * to the database, and the site would then obey someone else.
 */
final class Trust {

	const API = 'https://api.towerhound.com/site/v1';

	/** Panel with all sites of an account. */
	const PANEL = 'https://app.towerhound.com/app';

	const TERMS   = 'https://towerhound.com/terms';
	const PRIVACY = 'https://towerhound.com/privacy';

	/** Date of the terms that the registration screen links to. Sent with a registration by email. */
	const TERMS_VERSION = '2026-12-22';

	/**
	 * Ed25519 public keys that sign commands: key ID => base64.
	 */
	const COMMAND_KEYS = array(
		'cmd-2026-a' => 'gQg+Z2MPsHRkLTItjbwy8H9hdi94PSmdRbkyssutY1w=',
	);
}
