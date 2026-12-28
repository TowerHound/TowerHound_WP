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

	/** Page about the plugin, and the part of it that compares the plans. It also says whether paid plans can be bought. */
	const PLUGIN = 'https://towerhound.com/wordpress-plugin';
	const PLANS  = 'https://towerhound.com/wordpress-plugin#plans';

	const TERMS   = 'https://towerhound.com/terms';
	const PRIVACY = 'https://towerhound.com/privacy';

	/** Date of the terms that the registration screen links to. Sent with a registration by email. */
	const TERMS_VERSION = '2026-12-28';

	/**
	 * Ed25519 public keys that sign commands: key ID => base64.
	 */
	const COMMAND_KEYS = array(
		'cmd-2026-a' => 'gQg+Z2MPsHRkLTItjbwy8H9hdi94PSmdRbkyssutY1w=',
	);

	/**
	 * Ed25519 public keys that sign signature packages: key ID => base64. The current key and the next one, with IDs that
	 * start with "rules-". Without a key the site does not ask for packages and uses the built-in signatures.
	 */
	const RULE_KEYS = array(
		'rules-2026-a' => 'IyqZy0JCowQcr/6WMdt4BxfTrFH1qfHrN134wV3gg74=',
		'rules-2026-b' => 'wwtOQs+JSrNZxBo0bBcAiPUzcDWwyh8RMzdF7L7uUKU=',
	);

	/** Newest signature package when this version of the plugin was released. The plugin accepts none that is older. */
	const RULES_LOWEST = 2026122602;
}
