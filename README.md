# TowerHound for WordPress

WordPress security plugin by [TowerHound](https://towerhound.com). Version 0.1 works on its own (no TowerHound
account needed) and contains:

- **Malware scan** of core, plugins, themes and uploads with a bundled signature set.
- **Changed file detection**: added, modified and deleted files since the previous scan (size, mtime, SHA-256).
- **Core file integrity** against the official WordPress.org checksums.
- **Basic firewall**: SQL injection, XSS, path traversal and code injection patterns, attack tools, sensitive file
  probes; blocked requests are logged.
- **Login protection**: lockout after repeated failed logins (login form, XML-RPC, application passwords).
- **Admin page** (TowerHound menu): dashboard, scan results, file changes, firewall log, settings. WP-CLI:
  `wp towerhound scan|status|findings`.

User documentation is in [`readme.txt`](readme.txt). Architecture and roadmap: [design document](docs/design.md).

## Requirements

WordPress 4.7+, PHP 7.3+, single site (multisite is refused on activation in 0.1).

## Development

```sh
composer install          # development tools only; the plugin has no runtime dependencies
vendor/bin/phpcs          # WordPress coding standard + PHP 7.3 compatibility
vendor/bin/phpunit        # unit tests (rules, signature engine, helpers)
./bin/build-zip.sh        # dist/towerhound-<version>.zip, files listed in .distignore are left out
```

Malware samples in `tests/fixtures/malware/` are stored base64-encoded and decoded only in memory by the tests.
Each file is named after the signature it must trigger.

### Layout

```
towerhound.php        plugin header, requirement checks, bootstrap
uninstall.php         drops tables and options (unless "keep data" is set)
data/signatures.json  signature set (data only: anchors + regular expressions, never code)
src/Plugin.php        hook registration, activation, daily maintenance
src/Scanner/          time-sliced scan job, file index, core checksums, signature engine, findings
src/Firewall/         request rules, request inspection, log
src/Login/            failed login counter and lockouts
src/Admin/            admin page and labels
src/Cli/              WP-CLI commands
src/Support/          settings, schema, paths, client IP
languages/            translation template (text domain "towerhound")
```

### How a scan runs

A scan is a job with stages `inventory → integrity → signatures`. Each request processes files until a time budget
(8 s from the admin screen, 20 s from WP-Cron, kept below `max_execution_time`) and stores its cursor in the
`th_scans` row, so scans fit shared hosting limits and survive interruptions. Slices are driven by the open admin
screen (AJAX) and by WP-Cron, so a scan continues when the admin leaves the page. A lock option prevents two slices
from running at the same time.

- **Inventory** walks the WordPress tree (symlinks are not followed) and updates the `th_files` index. New and
  changed files (size/mtime changed, then SHA-256 compared) are recorded in `th_changes` and queued for the
  signature stage. Files that disappeared are recorded as deleted. The first completed scan is the baseline.
- **Integrity** downloads the checksums of the installed WordPress version once per day and compares core files.
  Verified core files are never pattern-scanned.
- **Signatures** reads queued files (up to the configured size) and runs the signature set: cheap literal anchors
  first, the regular expression only when an anchor is present. PHP files in uploads and PHP code hidden in
  uploaded media are reported by location.

### Firewall

The firewall runs at the start of `plugins_loaded` (before other plugins act on the request). A clean request costs
no database query: settings, the allowlist and the current user are read only after a rule matched. Users who may
post unfiltered HTML are exempt. The client IP comes from `REMOTE_ADDR` unless the admin selects a proxy header.

### Data

Tables (`{prefix}th_*`): `files`, `scans`, `changes`, `findings`, `firewall_log`, `login_failures`, `lockouts`.
Options: `towerhound_settings` (not autoloaded), `towerhound_boot` (autoloaded on/off flags for the firewall and the
login guard), `towerhound_db_version`. Firewall log entries are kept 30 days (configurable), scans and resolved
findings 90 days. A future TowerHound account connection will use its own option, separate from the local settings.
