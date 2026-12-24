# TowerHound for WordPress

WordPress security plugin by [TowerHound](https://towerhound.com). It works on its own (no TowerHound account
needed) and contains:

- **Malware scan** of core, plugins, themes and uploads with a bundled signature set.
- **Changed file detection**: added, modified and deleted files since the previous scan (size, mtime, SHA-256).
- **Core file integrity** against the official WordPress.org checksums.
- **Comparison with the originals**: plugin and theme files identical to their WordPress.org release are not reported.
- **Basic firewall**: SQL injection, XSS, path traversal and code injection patterns, attack tools, sensitive file
  probes; blocked requests are logged.
- **Blocked addresses**: IP addresses and CIDR ranges, for a limited time or permanently.
- **Live traffic**: requests that reach WordPress, recorded only while the screen is open.
- **Login protection**: lockout after repeated failed logins (login form, XML-RPC, application passwords).
- **Admin pages** (TowerHound menu): dashboard, scan results with explanations and code preview, file changes,
  firewall activity, settings, and a search over all of them. WP-CLI: `wp towerhound scan|status|findings`.

User documentation is in [`readme.txt`](readme.txt). Architecture and roadmap: [design document](docs/design.md).

## Requirements

WordPress 4.7+, PHP 7.3+, single site (multisite is refused on activation).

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
src/Scanner/          time-sliced scan job, file index, core and package checksums, signature engine, findings
src/Firewall/         request rules, request inspection, blocked addresses, log, live traffic
src/Login/            failed login counter and lockouts
src/Admin/            page frame, actions, search, explanations of the findings
src/Admin/Screens/    one class per tab
src/Cli/              WP-CLI commands
src/Support/          settings, schema, paths, client IP
assets/               stylesheet, script, logo and fonts of the admin pages (only menu.css is loaded on other admin pages)
languages/            translation template (text domain "towerhound")
```

### How a scan runs

A scan is a job with stages `inventory → integrity → packages → signatures → compare`. Each request processes files until a
time budget (8 s from the admin screen, 20 s in the background, kept below `max_execution_time`) and stores its
cursor in the `th_scans` row, so scans fit shared hosting limits and survive interruptions. A lock option prevents two
slices from running at the same time. Slices are driven by, in this order:

1. **The site itself.** Every slice starts the next one with a non-blocking request to `admin-ajax.php`, authorized by
   a random token that exists only while the scan runs. The scan goes on when the admin leaves the page.
2. **The open admin page** (AJAX), when the site cannot send requests to itself. The page says so.
3. **WP-Cron**, for scheduled scans and as the fallback for everything else.

- **Inventory** walks the WordPress tree (symlinks are not followed) and updates the `th_files` index. New and
  changed files (size/mtime changed, then SHA-256 compared) are recorded in `th_changes` and queued for the
  signature stage. The first completed scan is the baseline.
- **Integrity** downloads the checksums of the installed WordPress version once per day and compares core files.
  Verified core files are never pattern-scanned.
- **Packages** compares the queued files of every plugin and theme directory, also in other WordPress copies below the
  site, with the release of the installed version: checksum lists for plugins, the theme package itself for themes
  (WordPress.org has no checksums for them). Files with identical content (SHA-256) are marked in `th_files` and not
  pattern-scanned; their earlier findings are closed. Everything else goes on to the signature stage. A plugin or theme
  without queued files causes no request, and after two failed downloads in a row the scan stops asking.
- **Signatures** reads queued files (up to the configured size) and runs the signature set: cheap literal anchors
  first, the regular expression only when an anchor is present. PHP files in uploads and PHP code hidden in
  uploaded media are reported by location.
- **Compare** records the files that disappeared since the previous scan as deleted and completes the scan.

### What a visitor request costs

Everything that is needed on every request is an autoloaded option, which WordPress loads with its own options:
`towerhound_boot` (switches and the source of the visitor's address), `towerhound_blocks` (at most 1,000 blocked
addresses and ranges) and `towerhound_live` (the time until which requests are recorded). They always exist, because
WordPress asks the database for options it does not know. A clean request therefore causes no additional query;
`tests/unit/BlocksTest.php` checks this, also with a full list. Settings, the allowlist and the current user are looked
up only after a block or a rule matched.

### Live traffic

The open screen asks for new rows every 3 seconds. That request also moves `towerhound_live` at most 90 seconds ahead;
when the screen is closed, hidden or paused nobody moves it any more and the recording ends. Requests are stored on
`shutdown`, when the status is known. `towerhound_traffic_expire` (WP-Cron) deletes requests before they are 48 hours
old and is scheduled only while there are any.

### Admin actions

The forms of the admin pages post to `admin-post.php`, which redirects back with a notice. `assets/admin.js` sends the
same form, with the same nonce, to `admin-ajax.php` and then loads the current page in the background to update the
header, the menu counter and the content. Both ways end in `Actions::handle()`. An action is a method that calls
`guard()` first and returns an `outcome()`.

### Firewall

The firewall runs at the start of `plugins_loaded` (before other plugins act on the request). A clean request costs
no database query: settings, the allowlist and the current user are read only after a rule matched. Users who may
post unfiltered HTML are exempt. The client IP comes from `REMOTE_ADDR` unless the admin selects a proxy header.

### Data

Tables (`{prefix}th_*`): `files`, `scans`, `changes`, `findings`, `firewall_log`, `login_failures`, `lockouts`.
Options: `towerhound_settings` (not autoloaded), `towerhound_boot` (autoloaded on/off flags for the firewall and the
login guard), `towerhound_db_version`. Firewall log entries are kept 30 days (configurable), scans and resolved
findings 90 days. A future TowerHound account connection will use its own option, separate from the local settings.
