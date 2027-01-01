<?php
/**
 * Database tables.
 *
 * @package TowerHound
 */

namespace TowerHound\Support;

use TowerHound\Early\Setup;
use TowerHound\Firewall\Blocks;
use TowerHound\Firewall\RuleSet;
use TowerHound\Firewall\Traffic;

defined( 'ABSPATH' ) || exit;

/**
 * Creates, upgrades and drops the plugin tables.
 */
final class Schema {

	const VERSION        = '14';
	const VERSION_OPTION = 'towerhound_db_version';

	/**
	 * Short table names, without the WordPress prefix.
	 */
	const TABLES = array( 'files', 'scans', 'changes', 'findings', 'firewall_log', 'login_failures', 'lockouts', 'traffic', 'quarantine', 'commands', 'store', 'rates', 'activity' );

	/**
	 * Returns the full table name.
	 *
	 * @param string $name Short name, see TABLES.
	 * @return string
	 */
	public static function table( $name ) {
		return Network::prefix() . 'th_' . $name;
	}

	/**
	 * Runs the installer when the stored schema version differs.
	 */
	public static function maybe_upgrade() {
		if ( Options::get( self::VERSION_OPTION ) !== self::VERSION ) {
			self::install();
		}
	}

	/**
	 * Creates or updates all tables with dbDelta.
	 */
	public static function install() {
		global $wpdb;
		require_once ABSPATH . 'wp-admin/includes/upgrade.php';

		$charset = $wpdb->get_charset_collate();
		$t       = array();
		foreach ( self::TABLES as $name ) {
			$t[ $name ] = self::table( $name );
		}

		// dbDelta needs two spaces after PRIMARY KEY and one column definition per line.
		$sql = array();

		$sql[] = "CREATE TABLE {$t['files']} (
  id bigint(20) unsigned NOT NULL AUTO_INCREMENT,
  path_hash char(32) NOT NULL,
  path text NOT NULL,
  size bigint(20) unsigned NOT NULL DEFAULT 0,
  mtime bigint(20) unsigned NOT NULL DEFAULT 0,
  sha256 char(64) NOT NULL DEFAULT '',
  seen_scan bigint(20) unsigned NOT NULL DEFAULT 0,
  needs_scan tinyint(1) NOT NULL DEFAULT 0,
  scanned_rules varchar(32) NOT NULL DEFAULT '',
  PRIMARY KEY  (id),
  UNIQUE KEY path_hash (path_hash),
  KEY needs_scan (needs_scan),
  KEY seen_scan (seen_scan)
) $charset;";

		$sql[] = "CREATE TABLE {$t['scans']} (
  id bigint(20) unsigned NOT NULL AUTO_INCREMENT,
  status varchar(20) NOT NULL DEFAULT 'running',
  trigger_type varchar(20) NOT NULL DEFAULT 'manual',
  stage varchar(20) NOT NULL DEFAULT 'inventory',
  is_baseline tinyint(1) NOT NULL DEFAULT 0,
  started_at bigint(20) unsigned NOT NULL DEFAULT 0,
  updated_at bigint(20) unsigned NOT NULL DEFAULT 0,
  finished_at bigint(20) unsigned NOT NULL DEFAULT 0,
  files_indexed int(10) unsigned NOT NULL DEFAULT 0,
  files_scanned int(10) unsigned NOT NULL DEFAULT 0,
  files_added int(10) unsigned NOT NULL DEFAULT 0,
  files_modified int(10) unsigned NOT NULL DEFAULT 0,
  files_deleted int(10) unsigned NOT NULL DEFAULT 0,
  findings_new int(10) unsigned NOT NULL DEFAULT 0,
  notes text NULL,
  state longtext NULL,
  progress text NULL,
  background tinyint(1) NOT NULL DEFAULT 0,
  PRIMARY KEY  (id),
  KEY status (status)
) $charset;";

		$sql[] = "CREATE TABLE {$t['changes']} (
  id bigint(20) unsigned NOT NULL AUTO_INCREMENT,
  scan_id bigint(20) unsigned NOT NULL,
  path_hash char(32) NOT NULL,
  path text NOT NULL,
  change_type varchar(10) NOT NULL,
  size bigint(20) unsigned NOT NULL DEFAULT 0,
  old_size bigint(20) unsigned NOT NULL DEFAULT 0,
  sha256 char(64) NOT NULL DEFAULT '',
  old_sha256 char(64) NOT NULL DEFAULT '',
  mtime bigint(20) unsigned NOT NULL DEFAULT 0,
  PRIMARY KEY  (id),
  KEY scan_id (scan_id)
) $charset;";

		$sql[] = "CREATE TABLE {$t['findings']} (
  id bigint(20) unsigned NOT NULL AUTO_INCREMENT,
  path_hash char(32) NOT NULL,
  path text NOT NULL,
  category varchar(20) NOT NULL,
  rule_id varchar(64) NOT NULL,
  severity varchar(10) NOT NULL,
  line int(10) unsigned NOT NULL DEFAULT 0,
  excerpt text NULL,
  sha256 char(64) NOT NULL DEFAULT '',
  status varchar(10) NOT NULL DEFAULT 'open',
  first_seen bigint(20) unsigned NOT NULL DEFAULT 0,
  last_seen bigint(20) unsigned NOT NULL DEFAULT 0,
  first_scan_id bigint(20) unsigned NOT NULL DEFAULT 0,
  last_scan_id bigint(20) unsigned NOT NULL DEFAULT 0,
  sent char(32) NOT NULL DEFAULT '',
  original tinyint(1) NOT NULL DEFAULT 0,
  known tinyint(1) NOT NULL DEFAULT 0,
  channel varchar(10) NOT NULL DEFAULT '',
  signature char(32) NOT NULL DEFAULT '',
  PRIMARY KEY  (id),
  KEY path_rule (path_hash,rule_id),
  KEY status (status)
) $charset;";

		$sql[] = "CREATE TABLE {$t['firewall_log']} (
  id bigint(20) unsigned NOT NULL AUTO_INCREMENT,
  created_at bigint(20) unsigned NOT NULL,
  ip varchar(45) NOT NULL DEFAULT '',
  rule_id varchar(64) NOT NULL,
  category varchar(20) NOT NULL,
  method varchar(10) NOT NULL DEFAULT '',
  uri text NULL,
  location varchar(191) NOT NULL DEFAULT '',
  excerpt text NULL,
  user_agent varchar(255) NOT NULL DEFAULT '',
  log_only tinyint(1) NOT NULL DEFAULT 0,
  target varchar(255) NULL,
  PRIMARY KEY  (id),
  KEY created_at (created_at),
  KEY ip (ip)
) $charset;";

		$sql[] = "CREATE TABLE {$t['login_failures']} (
  id bigint(20) unsigned NOT NULL AUTO_INCREMENT,
  ip varchar(45) NOT NULL,
  username varchar(191) NOT NULL DEFAULT '',
  created_at bigint(20) unsigned NOT NULL,
  PRIMARY KEY  (id),
  KEY ip_time (ip,created_at)
) $charset;";

		$sql[] = "CREATE TABLE {$t['lockouts']} (
  id bigint(20) unsigned NOT NULL AUTO_INCREMENT,
  ip varchar(45) NOT NULL,
  created_at bigint(20) unsigned NOT NULL,
  locked_until bigint(20) unsigned NOT NULL,
  attempts int(10) unsigned NOT NULL DEFAULT 0,
  PRIMARY KEY  (id),
  KEY ip_until (ip,locked_until)
) $charset;";

		$sql[] = "CREATE TABLE {$t['traffic']} (
  id bigint(20) unsigned NOT NULL AUTO_INCREMENT,
  created_at bigint(20) unsigned NOT NULL,
  ip varchar(45) NOT NULL DEFAULT '',
  method varchar(10) NOT NULL DEFAULT '',
  path varchar(255) NOT NULL DEFAULT '',
  status smallint(5) unsigned NOT NULL DEFAULT 0,
  blocked tinyint(1) NOT NULL DEFAULT 0,
  user_agent varchar(255) NOT NULL DEFAULT '',
  PRIMARY KEY  (id),
  KEY created_at (created_at)
) $charset;";

		$sql[] = "CREATE TABLE {$t['quarantine']} (
  id bigint(20) unsigned NOT NULL AUTO_INCREMENT,
  kind varchar(20) NOT NULL,
  path text NOT NULL,
  vault_file varchar(64) NOT NULL,
  sha256 char(64) NOT NULL,
  new_sha256 char(64) NOT NULL DEFAULT '',
  size bigint(20) unsigned NOT NULL DEFAULT 0,
  mode int(10) unsigned NOT NULL DEFAULT 0,
  mtime bigint(20) unsigned NOT NULL DEFAULT 0,
  rule_id varchar(64) NOT NULL DEFAULT '',
  finding_id bigint(20) unsigned NOT NULL DEFAULT 0,
  user_id bigint(20) unsigned NOT NULL DEFAULT 0,
  created_at bigint(20) unsigned NOT NULL,
  aside varchar(64) NOT NULL DEFAULT '',
  PRIMARY KEY  (id)
) $charset;";

		$sql[] = "CREATE TABLE {$t['commands']} (
  id char(26) NOT NULL,
  created_at bigint(20) unsigned NOT NULL,
  expires_at bigint(20) unsigned NOT NULL,
  result text NOT NULL,
  sent tinyint(1) NOT NULL DEFAULT 0,
  PRIMARY KEY  (id)
) $charset;";

		$sql[] = "CREATE TABLE {$t['store']} (
  name varchar(64) NOT NULL,
  value text NOT NULL,
  expires_at bigint(20) unsigned NOT NULL DEFAULT 0,
  PRIMARY KEY  (name)
) $charset;";

		$sql[] = "CREATE TABLE {$t['rates']} (
  address varchar(45) NOT NULL,
  hits int(10) unsigned NOT NULL DEFAULT 0,
  ends_at bigint(20) unsigned NOT NULL DEFAULT 0,
  PRIMARY KEY  (address),
  KEY ends_at (ends_at)
) $charset;";

		$sql[] = "CREATE TABLE {$t['activity']} (
  id bigint(20) unsigned NOT NULL AUTO_INCREMENT,
  created_at bigint(20) unsigned NOT NULL,
  last_at bigint(20) unsigned NOT NULL DEFAULT 0,
  hits int(10) unsigned NOT NULL DEFAULT 1,
  pool tinyint(1) NOT NULL DEFAULT 0,
  kind varchar(10) NOT NULL DEFAULT '',
  event varchar(32) NOT NULL DEFAULT '',
  user_id bigint(20) unsigned NOT NULL DEFAULT 0,
  user_name varchar(60) NOT NULL DEFAULT '',
  via varchar(10) NOT NULL DEFAULT '',
  ip varchar(45) NOT NULL DEFAULT '',
  user_agent varchar(255) NOT NULL DEFAULT '',
  site bigint(20) unsigned NOT NULL DEFAULT 0,
  subject varchar(191) NOT NULL DEFAULT '',
  detail text NULL,
  PRIMARY KEY  (id),
  KEY pool_time (pool,created_at),
  KEY ip_time (ip,created_at),
  KEY user_time (user_id,created_at),
  KEY last_at (last_at)
) $charset;";

		dbDelta( $sql );
		// Options that are read on every request. They must exist before the version is stored, see Blocks.
		Blocks::install();
		RuleSet::install();
		Traffic::install();
		Cloudflare::install();
		Setup::install();
		Settings::sync_boot();
		Options::update( self::VERSION_OPTION, self::VERSION, true );
	}

	/**
	 * Drops all plugin tables (uninstall only).
	 */
	public static function drop() {
		global $wpdb;
		foreach ( self::TABLES as $name ) {
			$table = esc_sql( self::table( $name ) );
			$wpdb->query( "DROP TABLE IF EXISTS {$table}" ); // phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared,WordPress.DB.DirectDatabaseQuery -- table name built from a constant list.
		}
		Options::delete( self::VERSION_OPTION );
	}
}
