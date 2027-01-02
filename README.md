# TowerHound for WordPress

WordPress security plugin by [TowerHound](https://towerhound.com). Firewall and login protection work from activation.
Scans need a free key, which connects the site to TowerHound. The plugin contains:

- **Malware scan** of core, plugins, themes and uploads with signed signature packages from TowerHound, or the bundled
  set until the first one arrives.
- **Changed file detection**: added, modified and deleted files since the previous scan (size, mtime, SHA-256).
- **Core file integrity** against the official WordPress.org checksums.
- **Comparison with the originals**: plugin and theme files identical to their WordPress.org release are not reported.
- **Quarantine and repair**, on request only: move the file of a finding to quarantine or replace it with the verified
  original from WordPress.org, and put it back. Changes that break the site are undone.
- **Line by line**: the differences between a changed WordPress file and its original.
- **Basic firewall**: SQL injection, XSS, path traversal and code injection patterns, attack tools, sensitive file
  probes; blocked requests are logged. Log only mode, and exceptions for one rule, path and field.
- **Blocked addresses**: IP addresses and CIDR ranges, for a limited time or permanently.
- **Live traffic**: requests that reach WordPress, recorded only while the screen is open.
- **Login protection**: lockout after repeated failed logins (login form, XML-RPC, application passwords).
- **After an attack**: logs everybody out except the administrator who does it, resets passwords, deletes application passwords, renews the security keys.
- **Activity log**: logins, changes to users, plugins, themes, WordPress and important settings, and who is logged in. Local only.
- **Security tweaks**, all off by default: XML-RPC, file editor, application passwords, user names, login errors, PHP files
  in uploads.
- **Recommendations**: risky settings such as an old PHP version, and how to correct them. Only looks, changes nothing.
- **Admin pages** (TowerHound menu): dashboard, scan results with explanations and code preview, file changes,
  firewall activity, activity log, security tweaks, settings, and a search over all of them. WP-CLI: `wp towerhound scan|status|findings`.
- **Connection to TowerHound**: registration by e-mail or key, reports to the panel, and signed commands from it.

User documentation is in [`readme.txt`](readme.txt). Architecture and roadmap: [design document](docs/design.md).

## Requirements

WordPress 4.7+, PHP 7.3+. On multisite the plugin is activated for the whole network, see [Networks](#networks-multisite).

## Development

```sh
composer install          # development tools only; the plugin has no runtime dependencies
vendor/bin/phpcs          # WordPress coding standard + PHP 7.3 compatibility
vendor/bin/phpunit        # unit tests (rules, signature engine, helpers)
php bin/pack-signatures.php  # after a change of resources/signatures.json: writes data/signatures.json
tests/multisite/run.sh subdir|subdomain  # checks the plugin on a WordPress network, the settings are explained in the file
./bin/build-zip.sh        # dist/towerhound-<version>.zip, files listed in .distignore are left out
./bin/build-zip.sh directory  # the same for the WordPress.org directory: without src/Update and everything about it
```

Malware samples in `tests/fixtures/malware/` are stored base64-encoded and decoded only in memory by the tests.
Each file is named after the signature it must trigger.

### Layout

```
towerhound.php        plugin header, requirement checks, bootstrap
uninstall.php         drops tables and options (unless "keep data" is set)
data/signatures.json  bundled signature set (data only: anchors + regular expressions, never code), base64
resources/            the same set in readable form, not part of the zip
src/Plugin.php        hook registration, activation, daily maintenance
src/Scanner/          time-sliced scan job, file index, core and package checksums, signature engine, findings
src/Rules/            signature packages: signature and version check, storage
src/Repair/           quarantine, originals, comparison with them, restoring, check that the site still works
src/Recovery/         after an attack: sessions, passwords, application passwords, security keys in wp-config.php
src/Firewall/         request rules, request inspection, exceptions, blocked addresses and countries, request limit, log, live traffic
src/Early/            the firewall for PHP files that do not load WordPress: loader, setup, copy of the settings
src/Update/           new versions of the plugin from TowerHound; not in the build for the WordPress.org directory
src/Login/            failed login counter and lockouts, two-factor login, one-time codes, QR codes
src/Activity/         activity log: storage, logins, changes, open sessions
src/Tweaks/           security tweaks: hooks in WordPress, and the rules for the uploads folder; recommendations
src/Admin/            page frame, actions, search, explanations of the findings
src/Admin/Screens/    one class per tab
src/Cli/              WP-CLI commands
src/Support/          settings, schema, paths, client IP
assets/               stylesheets, scripts, logo and fonts of the admin pages (only menu.css is loaded on other admin pages);
                      hound.js and hound.css are the animation on the dashboard
languages/            translation template (text domain "towerhound")
```

### How a scan runs

A scan is a job with stages `inventory → integrity → packages → known → signatures → compare`. Each request processes files
until a time budget (8 s from the admin screen, 20 s in the background, kept below `max_execution_time`) and stores its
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
  Verified core files are marked in `th_files` and left out of the next stages.
- **Packages** compares the queued files of every plugin and theme directory, also in other WordPress copies below the
  site, with the release of the installed version: checksum lists for plugins, the theme package itself for themes
  (WordPress.org has no checksums for them). Files with identical content (SHA-256) are marked in `th_files` and
  left out of the next stages; their earlier findings are closed. Everything else goes on. A plugin or theme
  without queued files causes no request, and after two failed downloads in a row the scan stops asking. A release that
  WordPress.org did not deliver is asked for once per scan.
- **Known** looks up the SHA-256 values in `th_files` of all files that are not verified in the list of known malicious
  files. It reads nothing from the disk, except to make sure about a hit: style sheets, images and other files that cannot
  hold code are compared with their original only then.
- **Signatures** reads queued files (up to the configured size) and runs the signature set: cheap literal anchors
  first, the regular expression only when an anchor is present. When the stack of a compiled expression is full, it runs
  again without compiling. One that gives up even so (backtrack limit) is reported as `scan.incomplete`, and what it
  found in the file before stays open. The same goes for a file that was not read at all, because it is larger than the
  limit (`scan.too_large`) or not readable (`scan.unreadable`); both weigh more when there are earlier findings about it.
  A file on which the server ends the request twice is passed over as `scan.incomplete`, so it cannot stop the scan. PHP files in uploads and PHP code hidden in
  uploaded media are reported by location.
- **PHP settings** (`IniFile`): in `.user.ini` and `php.ini` the signature `server.prepend_from_uploads` also asks PHP's own
  parser, because a path can be written in pieces that no pattern sees. A file with such a directive that cannot be parsed
  counts as not checked (`scan.incomplete`), never as clean. The pattern stays: it is the only check for `.htaccess`. Known limit: an
  `include_path` is considered only in the file with the directive, not in the `.user.ini` of a directory above it.
- **Compare** records the files that disappeared since the previous scan as deleted and completes the scan.

### Where signatures come from

`Connect\RuleUpdates` asks `GET /rules` once a day, and earlier when the answer to a report names a newer package. It runs
after a report, before the scheduled scan and before the first scan. A package replaces the bundled set completely, so
a signature can also be withdrawn. The same package has the rules of the firewall, see [Firewall](#firewall).

- `Rules\Package` checks, in this order: size, key ID (`Trust::RULE_KEYS`), Ed25519 signature over the compressed bytes,
  size of the JSON, format, version. The version must not be lower than any that was installed before or than
  `Trust::RULES_LOWEST`. Nothing is unpacked before the signature is right.
- `Rules\RuleStore` replaces the file under `uploads/towerhound/signatures-<random>/` in one step. It keeps the package as
  it came, in base64 and compressed: key ID, signature and package on one line each, so nothing is parsed before the
  signature was checked, which happens whenever it is loaded. The scan leaves out this file and the license text next to
  it only while they hold what was signed. The highest version is stored
  apart from it in `th_store`, so deleting the file does not make way for an older package.
- If the file is gone or damaged, the bundled set takes over until the package is downloaded again. Findings are not
  closed in the meantime only because the bundled set does not know them.
- `th_findings` stores what found a file (`known`: its checksum) and the `channel` of the package. When a site changes
  from `live` to `delayed`, a finding whose signature is not in the new package, or only in another form (`signature`),
  stays open while the file is the same. A
  signature that is missing in its own channel was withdrawn, and what it found is closed.
- When a package arrives, `ScanRunner::use_new_rules()` compares its checksums with `th_files` for at most 5 seconds. Files
  are read only to confirm a hit. The next scan reads files again only if patterns or byte strings changed, not for new
  checksums (`SignatureEngine::code_version()`).

Without a key in `Trust::RULE_KEYS` the plugin asks for nothing and uses the bundled set.

### How the plugin is updated

`Update\Updater` hooks into the update screens of WordPress. Whenever WordPress looks for updates, it reads
`https://get.towerhound.com/wordpress/stable.json` (at most every 5 minutes, without anything about the site) and adds the
release to the list. `upgrader_pre_download` then downloads the package and hands it to WordPress only if size and SHA-256
are the signed ones. What a server sends beyond the signed size is not stored. An update of this plugin from any other
address is refused, also one that the WordPress.org directory offers.

- `Update\Release` checks the Ed25519 signature over `towerhound-wordpress-release-v1\n` + manifest with the keys in
  `Release::KEYS`. The private key is kept offline. The address of the package follows from the version and is not part of the
  manifest.
- A release that is not newer than the installed version is never offered, so an old signed manifest cannot bring back an old
  version. It can hide a new one for as long as someone controls the server.
- Directory rules forbid a plugin to update itself from elsewhere. `bin/build-zip.sh directory` leaves out `src/Update/`, the
  header `Update URI` and the parts of `readme.txt` between `<!-- updates -->` marks, and fails if anything is left. The
  normal build only leaves out the marks.

To release a version:

1. Raise the version in `towerhound.php` (twice) and `readme.txt`, describe it under `== Changelog ==`, merge.
2. `./bin/build-zip.sh`, then `php bin/release.php manifest dist/towerhound-<version>.zip > dist/manifest.json`.
3. Sign it where the key is:
   `{ printf 'towerhound-wordpress-release-v1\n'; cat manifest.json; } > msg.bin`, then
   `openssl pkeyutl -sign -inkey rel-2026-a.pem -rawin -in msg.bin | base64 | tr -d '\n'`.
4. `php bin/release.php seal dist/towerhound-<version>.zip dist/manifest.json <signature> > dist/stable.json` checks the
   signature and the package with the code of the plugin.
5. Upload the zip to `/wordpress/<version>/` first and `stable.json` to `/wordpress/` last. A published zip never changes.

### How a file is changed

`Repairs` is only called by the actions `fix_file` and `restore_file`, after capability, nonce and password
(`Admin\Confirm`, 15 minutes per login, 5 tries), and by signed commands that a user gave in the panel (see
[Connection to TowerHound](#connection-to-towerhound)). There is no automatic and no WP-CLI way to it. `Support\Lock`
lets one request at a time change files, from the first look at the file to the last check of the site. Otherwise a
second request would judge the site while the first one has broken it.

1. `SafeFile::problem()` refuses paths that leave the site, symbolic links (the file or any directory below the root),
   and directories that are not writable. `wp-config.php` is refused, because without it WordPress offers its setup to
   every visitor; so are the files of the plugin and sites with `DISALLOW_FILE_MODS`. Only the security keys in it can be renewed,
   in a way of its own, see [After an attack](#after-an-attack).
2. For a replacement, `Originals` finds the release with the classes of the scanner (`CoreIntegrity`, `Packages`,
   `PackageChecksums`), downloads the file and lets the same classes check it. WordPress.org has no checksum list for
   themes; there the package itself is the reference, as in the scan. A custom plugin or theme can share its directory
   name and version with a public one, so another original file has to be there. A plugin that consists of one file has
   to have the same name and author in its header instead.
3. `Probe` opens the TowerHound page (with the login of the user), the home page and the login page. If the TowerHound
   page does not open, nothing is changed. Pages that are broken already are not taken into account.
4. `Vault` stores a copy as base64 under `uploads/towerhound/quarantine-<random>/` and reads it back.
5. The current file is renamed within its directory, the new one takes its name, and OPcache forgets the old version.
   Where `opcache_invalidate()` is disabled or restricted, the change waits until OPcache looks at the file again
   (`opcache.revalidate_freq`). If that takes more than a minute or never happens, files are not changed at all.
6. `Probe` opens the pages again. If one got worse, the renamed file gets its name back: it is the same file, so
   content, permissions, times and owner cannot differ. This also happens when PHP stops in between (shutdown function)
   and, if PHP was killed, with the daily maintenance (`Repairs::settle()`).
7. The copy in the vault is deleted only if the file in its place has the same hash.

If PHP is killed (`SIGKILL`, power loss) while the site is broken, WordPress does not start and `settle()` cannot run.
The original is then next to its place as `.towerhound-<32 characters>.tmp` and has to be renamed over SFTP.

Restoring works the same way in the other direction. It does not need step 3 to succeed, because it may be the way to
repair a site. It never overwrites a file that changed since. The owner of a restored file is the user PHP runs as.

### How a file is compared

**Compare with the original** is offered for files that `CoreIntegrity` found to be modified. `Repair\Comparison` downloads the
original like a replacement does and uses it only if it has an official checksum. Nothing is stored or changed.

- **Own code for the differences.** `Scanner\LineDiff` does not use the classes of WordPress (`wp-includes/Text`): their files are
  among those that can be infected, and looking at one must not run it. Its time does not explode for texts that were made for it;
  lines are compared by a hash with a random prefix, because they could be made to collide as keys of an array.
- **Secrets.** What is in the original is public, so only added lines can hold a secret. `Preview` masks values that look like
  credentials. Nothing is shown if the added lines hold the keys or the database login of a site, or if the name of the file says
  that it is for credentials. A password without a telling name next to it cannot be recognized, and of a value with several lines,
  such as a heredoc, only the first one is masked.
- **Masks can hide code.** Whoever changed the file can write code that looks like a password. A mask says how many characters it
  hides, and a note above the lines says that something is masked. A line that could not be checked is replaced by a text that says
  so, never by nothing.
- **Hiding places.** A single carriage return ends a line, because it ends a comment in PHP. Many spaces in a row are replaced by
  their number, and a long line is shown from where it differs. A zero byte does not make a text binary; only the original decides.
- **Limits.** 6 MB and 300,000 lines per file. On the screen 500 added lines and, counted separately, 250 removed ones, at most 50
  in one place: code that replaces a whole file must not be lost below the lines it replaced. The screen says above the lines what
  is missing. Symbolic links are not followed.
- **Translated WordPress.** The download has the English release. A few files, such as `version.php`, differ in the translated
  packages; the screen says so.

### Security tweaks

Everything is off until an administrator switches it on; an update never adds one that is on.

- `Tweaks\Tweaks` has the five that work inside WordPress. They are hooks and nothing else, so they work on every web server
  and are gone when they are switched off or the plugin does not run. The names of those that are on are in the autoloaded option
  `towerhound_boot`. `Tweaks::fixed()` tells when something else decides, for example `DISALLOW_FILE_EDIT`; the page then
  shows the state without a switch.
- `Tweaks\Uploads` keeps the web server from running PHP files in uploads. Apache and LiteSpeed get a block in
  `uploads/.htaccess`. For Nginx the page shows a line for its configuration. There is no setting that says "on": the page
  shows what a test found out. It puts a text file and PHP files with the usual endings (`Uploads::ENDINGS`) into a new folder
  in uploads and opens them through the web server. Blocked means that every PHP file was refused or sent as text **and** the
  text file opened. Any other answer counts as unknown, and so does a `.htaccess` that changed during the test.
- The result counts only for the server software, the folder and the content of `.htaccess` that it was made with. It is
  repeated daily. If the rules do not work or other files no longer open when they are switched on, they are removed in the
  same request. If the server answers with error 500 later, a test removes them, but only if files open without them and fail again with them.
  Without an answer they stay.
- In a network the folder is that of the main site, with `sites/` in it. The older `wp-content/blogs.dir` is not covered, and the
  page says so where it exists.
- Rules are refused where WordPress, plugins or themes are inside the uploads folder. Deactivating the plugin removes them.

Not included on purpose: closing the whole REST API (breaks forms and the block editor), hiding the WordPress version (stops
nobody, and breaks caching when it removes `ver=`), another login address and another table prefix (easy to find out, and
they lock people out), security headers (pages from a cache would not have them; they belong into the server).

### Recommendations

`Tweaks\Recommendations` looks at nine settings: the PHP version, HTTPS, error messages on the pages, the debug log, registration,
the rights of `wp-config.php`, automatic security updates, the user name `admin` and the file editor. Each entry has the
current state, the risk and what to do, with a link to the place where it is changed. The page is a view of the tab "Security
tweaks"; the dashboard counts what is open under "When you have time".

- It only reads. It changes nothing, sends nothing, opens no address and stores no result, so an entry is gone as soon as the
  setting is right. There is no button that corrects something, on purpose. One question leaves a trace for a moment: to see
  whether PHP may change its files, WordPress makes an empty file in its folder and deletes it again, as on its page for updates.
- What WordPress decides is asked from WordPress: `WP_Automatic_Updater`, `Core_Upgrader` and the filter `auto_update_core` say
  whether security updates install themselves, so that constants, options, filters, version control and the access to the files
  count as they do there. `should_update()` is not used, because it can send an email to the administrator.
- Behind a service that ends HTTPS in front of the server, `https://` in the addresses leads to an endless redirect as long as
  `is_ssl()` is false. If `X-Forwarded-Proto` or `CF-Visitor` tell of HTTPS, the page says to correct that first. Anybody can send
  these headers, so they only choose the text.
- Whether the debug log opens depends on the web server. The page says so and links to it instead of trying. The folder of the
  web server (`DOCUMENT_ROOT`) counts as part of the site, because WordPress can be in a folder below it.
- `Recommendations::PHP_ENDS` has the last day of security fixes for each PHP version, from
  [php.net](https://www.php.net/supported-versions.php). Add a line when a new version is out. A version that is not in the list
  is never called old.
- In a network the addresses of all sites are looked at, 100 with one query. The dashboard uses an answer that is up to an hour
  old, the page asks again. `admin` counts if it administrates the network or any of the sites. Registration is left out,
  because new users get no role on a site there.

### Connection to TowerHound

`src/Connect` talks to `https://api.towerhound.com/site/v1`. Nothing is sent before the registration form is submitted.

- **Identity.** The site makes an Ed25519 key pair (`KeyPair`) when the form is sent and signs every request with it
  (`Client`). The license key is sent once and not stored. Without the sodium functions (PHP extension, or WordPress
  5.2+) the site cannot register; the connection screen says so.
- **Password.** Connecting and disconnecting asks for the password (`Admin\Confirm`), because the owner of the connection
  can change files from the panel. This makes a stolen login harder to misuse, but WordPress lets an administrator do a
  lot without a password, so it is no guarantee. The confirmation, the number of tries and the connection are in a table
  (`Store`), because `wp-admin/options.php` can write every option. No password is needed to send the same email again, to cancel a registration that waits, or to change the key (the service accepts keys of the same account).
- **Without a connection** only scans are off (`Connection::can_scan()`). Firewall, login protection, settings, earlier
  results and quarantine work as before, also after an update from a version that needed no key. When TowerHound cannot
  be reached or answers with an error, a connected site keeps scanning.
- **Reports** (`Sync`, `Report`): every 15 minutes with WP-Cron, after a scan and after a change made by an
  administrator. Findings are sent only if the plan includes them in the panel, and only those that changed.
- **Wake-up** (`Wake`): `POST /?towerhound-wake=1` makes the site report now. It carries no data, needs no signature and
  is ignored more often than every 10 seconds. After an error the site does not report for a minute, or for as long as
  `Retry-After` says; a wake-up does not change that. Commands come only as the answer to a signed request of the site.
- **Commands** (`Commands`) are signed with a key whose public half is built into the plugin (`Trust`). Signature, site
  ID, period of validity and single use are checked, in this order, then the arguments. The list of actions is closed.
  A file is changed only if it still has the content that the site reported; the copy in the vault is compared again.
  `Repairs` does the work, with the same checks as for an administrator, except that `Probe` cannot open a page with a
  login and asks `admin-ajax.php` instead.
- **Copies.** Before a command is carried out and before its result is sent, the address of the site (`home`) is compared
  with the registered one. A copy at another address does neither. It only tells TowerHound where it is and asks the
  administrator what it is.
- **Monitor only.** `define( 'TOWERHOUND_MONITOR_ONLY', true );` in `wp-config.php` refuses every command that changes
  something. Scans and checks of a file stay possible.

The protocol belongs to the service. `tests/fixtures/site-protocol.json` has its signature vectors. To try the plugin
with another server, change the constants in `src/Connect/Trust.php`; there is no setting for them on purpose.

### Known bad addresses

`Connect\IpUpdates` asks `GET /ip-list` once a day while the setting `ip_list_enabled` is on, and earlier when the answer to a report names a
newer list. `Firewall\IpList` (in `SignedList`, which the country data shares, like `Connect\SignedListUpdates`) checks size, key ID (`Trust::RULE_KEYS`), signature (with a prefix of its own), format and version, in
this order, and writes the unpacked list to `uploads/towerhound/addresses-<random>/addresses.bin` in one step: a line of JSON, then sorted ranges
in binary. An answer that says there is no list, or none for the plan, is not signed and therefore changes nothing. A list is used for 30 days.
`IpUpdates::forget()` deletes it when the setting is switched off, `uninstall.php` with the plugin.

A request opens the file and halves its way to the address. That is a dozen reads of a few bytes for thousands of entries, and no
query. Only for an address on the list the site itself, the allowlist, the current user and `AdminCookie` are looked up. The cookie lets
the browser of an administrator past this list and past blocked countries, and past nothing else. Refused requests are counted per day in `th_store`
(`ip_listed_<day>`) and logged once an hour for each address, with the category `list`.

### Blocked countries

`country_scope` is empty (off), `login` or `site`, `country_list` has the codes. The selection never leaves the site: `Connect\CountryUpdates` gets
one signed file with all countries (`GET /countries`), about 3 MB to download and 5 MB in `uploads/towerhound/countries-<random>/countries.bin`. The file says
where a country starts, so an address needs one search by halving (`Firewall\CountryList`). Search engines, Cloudflare and unused addresses have no country in it.
No country, no data, data older than 30 days or a damaged file: nobody is refused.

For `site` the check runs after the one for known bad addresses, also in `Early\Guard`. The wake-up request (`Connect\Wake`) is let through if it looks
exactly like the one of TowerHound (`Wake::is_plain()`): other plugins run before it ends with `init`, so it must not carry anything to them.
For `login` nothing runs before WordPress. `login_init` covers `wp-login.php` and plugins that move it, `authenticate` every other form and XML-RPC, and
`wp_authenticate_application_password_errors` application passwords, where the current user must not be asked for.
`set_auth_cookie` covers logins without a password (links in emails, other services): it ends the request before the cookie is sent, except for who came with a
valid cookie and for an account created in the same request (a shop does that at the checkout). A refused login does not count as a failed one.
The exemptions are those of the list above. Refused requests are counted (`country_blocked_<day>`), and at most 20 an hour are logged, with the category `country`.

`Admin\Actions::save_countries()` gets the data first and always leaves the country of the administrator out; the form shows it as disabled. Which continent
a country is listed under is in `Admin\Countries::CONTINENTS`. The licence of the data (CC BY 4.0) and the
terms of DB-IP want a link on pages that use it: `BlockPage` shows the first of the `sources` in the file, and the setting says so.

### Two-factor login

WordPress checks the password and makes a session as always. What is different is what the session is worth: if the user has a
second factor or a role that needs one, it counts only with the mark `towerhound_two_factor` in its session information.

- `Login\TwoFactorGate` decides. Without the mark the filter `determine_current_user` says "nobody", so the browser is logged out
  on pages, in `admin-ajax.php`, `admin-post.php` and the REST API, and the firewall does not take it for an administrator. It does
  not matter which form or plugin started the login, or what that does afterwards. The mark is the time at which the second factor
  was set up, so a new one ends all older sessions. A session without the mark can open the page that asks for the code, for 30
  minutes after the login, and is deleted after that. The time of the login is `towerhound_login` in the session information. When
  WordPress renews a session because of its cookie, the time stays the same, and a session from before the second step was needed
  has none: there the user logs in again. So a copied cookie is not enough to set up a second factor.
- `Login\TwoFactorPages` has the pages during the login: `wp-login.php?action=towerhound_two_factor`. They have a frame of their own
  with the styles of the TowerHound page, so nothing that other plugins add to the login form is loaded there. They work without
  JavaScript and in the small window over the admin area. After the code the browser gets a new session and the old one is deleted.
- `Login\TwoFactorAccount` sets up and changes the own second factor, and `Login\TwoFactorView` prints the cards. Who manages TowerHound
  does that under **Firewall > Two-factor login** (`Admin\Screens\TwoFactorScreen::handle()`, before the page is printed). Everybody
  else, and every login that waits for the set-up, gets the same cards on the login page. These forms are not among the
  `Admin\Actions`, because those redirect, and the backup codes would have to be stored readably until the next page.
- **Without a session.** A password that is checked outside of `wp_signon()`, or during an XML-RPC or REST request, is refused with
  the error `towerhound_two_factor`. `LoginGuard` does not count that as a failure, because the password was right. Application
  passwords are accepted on purpose: only a complete login can make one, and a stolen login password does not help to get one.
- `Login\TwoFactor` has the accounts and the codes. Everything is user meta, which the sites of a network share: `_towerhound_two_factor`
  (time and secret), `_towerhound_two_factor_step` (the last code that was used) and `_towerhound_two_factor_backup` (one row with a
  checksum for each backup code). A code is used up with one conditional write, so it also works only once for requests at the same time.
- **Limits.** Wrong codes count as failed logins of the address (`LoginGuard`). For each account, 20 wrong codes of the app in a
  row stop them for a day, whatever the addresses; backup codes have 60 bits and still work.
- **Rights.** Setting it up needs the password unless it was entered just before. Changing it needs a code. Administrators can reset the
  account of somebody else with their own password. Nobody can require it for a role of their own before they have it.
- `Login\Totp` is RFC 6238 with what every app supports: SHA-1, six digits, 30 seconds, one step of tolerance. `Login\QrCode` makes the
  code as SVG on the site, so that the secret goes nowhere.

**What it does not cover.** A plugin with login tokens of its own does not use the sessions of WordPress. It gets no new token with
the password, but tokens from before stay valid. And as long as somebody whose role needs a second factor has not set one up, whoever
knows the password can do it in their place.

### After an attack

`Admin\Screens\RecoveryScreen` is a view of the scan results. Its form is sent to the page itself and handled on `load-…`, before anything
is printed, because the browser gets new cookies and the answer names users. It is not among the `Admin\Actions`, and there is no way to it
from WP-CLI, the panel or an API. It needs the capability to manage TowerHound and `edit_users`, a nonce, and the password every time:
that it was confirmed a moment ago does not count here. The form is checked as a whole first. If anything in it is wrong, such as
a user name that nobody has, nothing is done. Either a new password of one's own is entered, or a box says that it was changed since the
attack: who knows the old one would log in again right after everybody was logged out, and could make an application password.

`Recovery\Recovery::run()` then goes through these steps. What a step did stays, whatever happens to the next one.

1. **The own password** is changed first, if a new one was entered.
2. **Application passwords and sessions** are next, and once more after the passwords: setting many of them takes some seconds, and until
   then an old one still opens the account. Links for a new password from earlier emails lose their validity with the sessions, because
   who could write to the database can have made one that is valid for years. All sessions end with `WP_Session_Tokens::destroy_all_for_all_users()`, that of the
   administrator too, because it may have been copied. They get a new one, which the rest of the request uses by way of `$_COOKIE`. The
   browser gets the cookies at the end, once.
3. **Passwords** of the selected users become random. The own account is refused here: nobody should depend on an email.
   If it was asked for, the second factor is reset in the same step, never without a new password. An attacker who could read the
   database has the secrets of two-factor login, and new security keys do not change that.
4. **Security keys**, see below.
5. **A second look.** A request that was let in before the sessions ended goes on, and can set a password or make an application password
   after all that. So after 3 seconds the stored passwords are compared with those that were set, the application passwords counted and
   the sessions ended again. If somebody did something, it is undone and looked at again, at most four times. The page says so.
6. **Emails** with the link of WordPress for a new password, at most for 20 seconds. Who did not get one is named on the page.

Every step is in the activity log.

**The security keys** (`Recovery\Keys`). Each of the eight keys is a constant in `wp-config.php` or, if it is missing there or still has the
placeholder, an option that WordPress made. Options are simply written. For the file:

- `KeyFile` reads the code with the tokenizer of PHP and replaces only the value in `define( 'AUTH_KEY', '…' )`. Comments and everything else
  stay the same to the byte, and the result has to be valid PHP. A key that comes from the environment, from another file or from a
  loop is not touched: then nothing is changed at all.
- Nothing is changed either if the directory is not writable, the file is a link or belongs to another user, `DISALLOW_FILE_MODS` is
  set, a plugin changes the keys, OPcache would go on running the old file, or the site cannot open its own pages. The page says
  so beforehand where that is possible, and shows new keys to put in by hand.
- The copy and the new version are written next to the file, readable only for the web server's user, and take its name with `rename()`.
  So there is no moment without `wp-config.php`. Permissions and group stay the same.
- After that, this request signs with the new keys as well (filter `salt`), and `Repair\Probe` opens the TowerHound page, the start page
  and the login page. The first one only opens if WordPress accepts a cookie that was signed with the new keys. If a page is worse than
  before, or PHP stops with an error or `exit`, the copy takes its place again and the options get their old values.
- The copy has the password of the database, so it is deleted right away. There are two cases in which it stays as
  `.towerhound-<32 characters>.tmp` (option `towerhound_keys`): the way back failed, or PHP was killed (`SIGKILL`, power loss, a limit of
  the web server) before it could go back. In the second case nobody checked the new file, and if the site does not work with it, the
  old one has to be renamed over SFTP. The page names the file and keeps it until an administrator says that the site works; the
  dashboard points to the page. Until then the keys cannot be renewed again. Deleting the plugin deletes the copy too.

`Support\Lock` is the same as for other files. Changes to files that others make in the same second are noticed by their checksum.

### Activity log

`src/Activity` notes who did what. Nothing in `src/Connect` reads it, which `tests/unit/ActivityTest.php` checks; the panel gets nothing
of it.

- `Journal` is the table `th_activity`. Texts go through `Log::text()`. Each entry belongs to one of four pools with a limit of its
  own: administrators, software and settings (10,000 rows), others who can write (5,000), everybody else (5,000), failed logins (5,000).
  So neither a wave of failed logins or registrations nor a contributor can push out the entry about a new administrator. On a network
  only its administrators count as such, and what the administrator of one site changes there goes to the second pool. The time is
  `log_retention_days`, as for the firewall log.
- **Limits for an account.** Logins and what somebody changes about their own account get 30 rows in an hour, and a right password that did
  not lead to a login gets 10. After that one row per event (`more`) counts the rest.
- A table that cannot hold a character, such as an emoji in the name of a browser, gets the row with a question mark instead.
- `Logins` works with the sessions that are made, the cookies that came with the request and the passwords that were checked, and not
  only with the hook `wp_login`: WordPress calls that one also when somebody who is logged in opens the login page, and malicious code
  that makes a session does not call it. A right password without the second step is `login_waiting` under the failed logins. The
  session that waits has the number of that entry (`towerhound_entry`), so the right code turns only this one into a login, even if somebody
  else is waiting at the same address. Some of the hooks run while WordPress finds out who the user is, so they only take notes, and
  the entries are written on `shutdown`.
- **Failed logins.** The same account and address share a row for an hour. After 200 new rows in an hour one row counts the rest.
  Right passwords that were refused are not part of that, so a wave of wrong ones does not hide them.
  Programs that log in with each request get one entry per hour.
- `Recorder` has the changes. It looks at what WordPress stores and not at what it reports: the user meta `…capabilities`, and the options
  `active_plugins`, `active_sitewide_plugins`, `site_admins` and `stylesheet`. So a role that is written directly, a single capability
  and a plugin that is activated silently are noticed too. The database takes `wp_càpabilities` or a name with a space at the end for the
  same row, so for every name that is not plain ASCII it is asked which one it means. `Rights` decides what makes an administrator, and such entries
  are marked. For the lists of users the database looks for the names of rights in what is stored. PHP also reads names that are written
  in another way (`S:5:"\61dmin"`), so such rows are searched once more with these characters put back (`Rights::unusual()`). All
  steps of one request are one entry, and none if the rights are the same in the end, unless somebody was an administrator in
  between. Changed roles are compared once at the end of the request. A new site of a network is not taken for changes of its settings.
- **What is not stored:** passwords, codes, keys, email addresses (unless one is a user name), and what was typed as the user name when
  there is no such user. `LoginGuard` does keep the latter, for lockouts. Of the settings `OPTIONS` has all that are recorded, so an
  option of another plugin with a secret in it cannot end up in the log.
- **Who did it.** The current user, or the panel, WP-Cron or the command line. WP-CLI can take any user and picks an administrator
  itself for some commands, so entries from there name no user. While WordPress runs `determine_current_user` nobody is looked up, because
  a plugin that checks a password or makes an account there would be called again without an end.
- `Sessions` lists the sessions that WordPress keeps in `session_tokens`, without those that wait for the second step. It lists at most
  2,000 users and reads at most 20,000, because many have only expired sessions; those who can administrate come first, then those who can
  write. The database does the search. Sessions get the address of the visitor as `towerhound_ip`, because WordPress stores that of the proxy.
- There is no action that clears the log. Who can run code on the site can change it all the same; it is no proof.

### What a visitor request costs

Everything that is needed on every request is an autoloaded option, which WordPress loads with its own options:
`towerhound_boot` (switches and the source of the visitor's address), `towerhound_blocks` (at most 1,000 blocked
addresses and ranges), `towerhound_firewall_rules` (rules of the last package, empty for the built-in ones), `towerhound_early` (whether the firewall runs before WordPress), `towerhound_ip_list_dir` (name of the directory of the list, only asked for while the list is on), `towerhound_live` and `towerhound_live_panel` (the times until which requests are recorded for the
screen in WordPress and for the one in the panel). They always exist, because
WordPress asks the database for options it does not know. A clean request therefore causes no additional query;
`tests/unit/BlocksTest.php` checks this, also with a full list. Settings, the allowlist and the current user are looked
up only after a block or a rule matched.

### Live traffic

The open screen asks for new rows every 3 seconds. That request also moves `towerhound_live` at most 90 seconds ahead;
when the screen is closed, hidden or paused nobody moves it any more and the recording ends. Requests are stored on
`shutdown`, when the status is known. `towerhound_traffic_expire` (WP-Cron) deletes requests before they are 48 hours
old and is scheduled only while there are any.

**In the panel** (`Connect\PanelTraffic`, paid plan). Every answer to a report and to a delivery says for how many seconds
somebody still watches, 0 for nobody; the site never takes more than 120. That end is an option of its own, and only
requests recorded while it runs are sent. A request sends on `shutdown`, after it hung up on the visitor
(`fastcgi_finish_request()` or the one of LiteSpeed); it waits until 5 seconds have passed since the last delivery and
takes the requests of the others along, so while somebody watches a busy site one PHP process is mostly occupied with it.
Without these functions WP-Cron sends, which is slower. After any error it stops, and the next report starts it again.
`define( 'TOWERHOUND_NO_PANEL_TRAFFIC', true );` in `wp-config.php` turns it off; the panel cannot change that.

### Admin actions

The forms of the admin pages post to `admin-post.php`, which redirects back with a notice. `assets/admin.js` sends the
same form, with the same nonce, to `admin-ajax.php` and then loads the current page in the background to update the
header, the menu counter and the content. Both ways end in `Actions::handle()`. An action is a method that calls
`guard()` first and returns an `outcome()`.

### Firewall

The firewall runs at the start of `plugins_loaded` (before other plugins act on the request). A clean request costs
no database query: settings, exceptions, the allowlist and the current user are read only after a rule matched. Users who may
post unfiltered HTML are exempt. The client IP comes from `REMOTE_ADDR` unless the admin selects a proxy header
and the request was sent by a known proxy: `REMOTE_ADDR` is in `Ip::INTERNAL` or in `TOWERHOUND_PROXIES`, or, for `CF-Connecting-IP`, belongs
to Cloudflare. Behind a proxy of the site, `CF-Connecting-IP` must also agree with the headers that the proxy sets itself.

A request from an address of Cloudflare does not prove that the site is behind it: with Workers, anybody can have one sent
from there to any server. `Support\Cloudflare` therefore looks up the DNS records of the site, at most once an hour, and
only then does `Ip::client()` use `CF-Connecting-IP`. What counts is the address that is left after the proxies of the
site are taken off the right end of the selected header, not `REMOTE_ADDR`.

**Rules** are data: conditions with targets (`path`, `agent`, `query`, `body`), an optional field name and a pattern. How they are
compared is part of the site protocol, and `InspectionTest` runs its test vectors. `Rules::built_in()` has the rules that come with the
plugin. They have to be the same as those of the service at the time of a release, and `Trust::RULES_LOWEST` the first
package that contains them. `Inspection` compares one request with the rules and knows nothing about WordPress.

`RuleSet` keeps the rules of the last signed package ([above](#where-signatures-come-from)) in one autoloaded option, because reading and
checking the package on every request would take too long. The option has a checksum. It is only written when a package
arrives and by the daily event, and again after an update of the plugin or of PHP. The built-in rules are used when it
is empty, damaged, made by another version of the plugin, older than `Trust::RULES_LOWEST` or without a single usable rule, and when
its package is gone or signed with a key that the plugin does not trust any more. A package replaces the whole set, so a rule can also be turned off;
`RuleSet::weakened()` is what the screens show about that.

`Trial` runs every new pattern on texts of up to 64 KB that are made to keep it busy. A rule is left out if this PHP cannot read a
pattern or if it takes more than 100 ms for one of them. When the plugin has a rule with the same ID, its conditions are used
instead. An inspection looks at the clock between the patterns and ends after 3 seconds. It cannot stop a pattern that is running,
so `Trial` has to find the slow ones.

The time a pattern takes has to grow in step with the text; `FirewallRulesTest` measures all of them. At most 2 MB of
text, in all the forms in which it is compared, and 50,000 values of a request are looked at. `Rules::find()` raises
`pcre.backtrack_limit` for a long text on which a pattern gave up, where the host allows `ini_set()`. The rest is let through and
logged with the category `limit`.

A rule with the action `log` never refuses. Its matches are logged with `log_only = 2`. Like requests of the category `limit` they are logged once a minute for each address, rule
and target (path, `rest_route`, `action` and the like), and at most 10 times a minute for each address and rule.

A top-level field with the name of a secret (`Rules::is_secret()`) is not looked at. Below another field such a value is compared, because
whoever sends the request chooses the names, but what it holds is not logged.

In log only mode (`firewall_log_only`) a match, a request over the limit, from a known bad address or from a blocked country is logged with `log_only = 1` and let through. Blocked addresses are
checked before that and stay in force.

An exception (`Exceptions`) is made from a log entry and covers one rule ID, one path, one target and one part of the
request, such as `body:comment`. For a rule with several conditions that is where the last one was met. The target is what `Request::TARGETS` (`rest_route`, `action`, …) say in the query and
in the form fields: WordPress takes `rest_route` on every path. Field names are escaped (`Inspection::name()`) so that two
names never look the same in the log. `Inspection` passes over a rule that is excepted and goes on, so an exception
never hides another rule or the same attack in another field. The path is everything before the first `?`, compared as a whole and not parsed as a URL: the
server runs `xmlrpc.php` for `//xmlrpc.php/contact/`, while `parse_url()` calls that the path `/contact/`. Entries whose
path, target or field name was cut cannot become an exception, and neither can entries from before schema 10.

**Request limit** (`RateLimit`, off by default). The count of a request runs after the check for blocked addresses and before the
inspection, so a flood does not reach the rules. `towerhound_boot` holds the limit, so nothing is read while it is off. An address
over the limit gets 429 with `Retry-After` for the time that was set; more requests do not extend it. Who is exempt (administrators
with `manage_options`, the allowlist, `Ip::own()`) is only looked up for addresses over the limit. Internal addresses are never
counted: when a proxy next to the web server is not configured, they stand for every visitor. The settings say so when the
administrator has such an address, and ask before the limit is switched on when visitors seem to share the address of a proxy.
IPv6 is counted by /64, and the log names that network, so that it gets one entry per minute as well.

- With a persistent object cache (`wp_using_ext_object_cache()`) the counts are in the group `towerhound_rate`, and there is no query. When the cache
  cannot count, the table is used. A drop-in that says it is persistent but lost its server counts from 1 on every request, so nobody is limited.
- Without one, a request costs one `INSERT … ON DUPLICATE KEY UPDATE` on `th_rates`, and the count comes back through `LAST_INSERT_ID()`. The
  count stops one above the first refused request, so the row of a refused address stays the same and InnoDB writes nothing.
  The statement needs MySQL or MariaDB. When it fails, the request goes on and
  nothing is logged; the settings try it out (`RateLimit::works()`).
- One of 200 counted requests deletes up to 2,000 rows whose time is over, the daily event deletes the rest.

A request that does not reach PHP, such as a page from a page cache, is not counted.

### PHP files that do not load WordPress

Off by default. When an administrator switches it on, `auto_prepend_file` makes PHP run a small loader,
`towerhound-firewall.php` in the WordPress folder, before every PHP file of the site. The loader includes `src/Early/run.php` and does
nothing when the plugin or its data are gone. Nothing that goes wrong in there keeps the file that was asked for from running.

`Guard` leaves requests to WordPress itself to `Firewall`, which knows the user. So nobody can be locked out of the screen that
switches this off, and no request is checked twice: when a checked file loads WordPress later, `Firewall` skips the inspection. Files outside the
WordPress folder and those of another WordPress below it are left alone. `ABSPATH` stays undefined, because plugins look at it to refuse
direct requests, and no autoloader is registered. The classes `Rules`, `Inspection`, `Request`, `Blocks`, `Exceptions`, `Ip`, `Cloudflare`
and `Settings` therefore have to work without WordPress, as far as `Guard` uses them.

There is no database either:

- `Snapshot` writes settings, blocks, exceptions, rules and passes to a JSON file in a private directory below uploads, at the end of
  any request that changed one of them. The file has no code, and rules in it are used only by the version of the plugin that wrote them.
- `Passes` are checksums of the login cookies of users who may post unfiltered HTML. They are noted when such a user opens an admin
  page, hold for 12 hours at most and end with the login or when the user is changed.
- `Spool` keeps log entries as lines of base64 in two files of at most 1 MB each. They are moved to the log every hour and when somebody opens the plugin.

| Server | Setting |
|---|---|
| Apache, PHP as a module | `php_value` in `.htaccess` |
| Apache, PHP-FPM or FastCGI | `.user.ini` |
| Nginx, PHP-FPM | `fastcgi_param PHP_VALUE`, added by hand |
| anything else (LiteSpeed, Caddy, IIS, Windows) | not offered |

`Setup` changes the files. It tries the setting in a new folder, makes it for the site, runs a file in another new folder that loads
WordPress, and opens the pages of the site (`Probe`). If anything is worse than before, or PHP stops half way, the lines are taken out
again; the rest of the file stays as it is, byte for byte. If PHP was killed, the daily event does it. It is not offered when another file is set as `auto_prepend_file` already.

The setting always goes before the loader. PHP remembers `.user.ini` for `user_ini.cache_ttl` seconds and ends every request with an error when
the file it names is missing, so the loader stays for that long. When the plugin is deleted in the meantime, the request that deleted it waits
in the background and deletes the loader (PHP-FPM only; elsewhere it stays and does nothing). PHP-FPM keeps a `PHP_VALUE` from Nginx until it is reloaded, so there the loader is never deleted by the plugin.

`EarlyTest` sends requests to a real PHP server with the loader. Switching it on has to be tested on real web servers.

### Networks (multisite)

The sites of a network share the files, users and plugins, so there is one TowerHound for all of them. It has to be active for
the whole network; for a single site the activation is refused. `src/Support/Network.php` says what belongs where, and nothing
else in the plugin asks WordPress about it:

- **Data.** The tables are those of the main site (`wp_th_*`). Options and transients are network options (`Options`), which the
  administrator of a site cannot write, also not through `wp-admin/options.php`. When a site becomes a network, the next
  activation takes over its options. Locks are rows in the options table of the main site, because `wp_sitemeta` has no unique
  key.
- **Rights.** `Network::capability()` is `manage_network_options` in a network and `manage_options` elsewhere. It decides about
  the pages, all actions and who gets past the firewall. A right that somebody has on one site only never counts.
- **Requests.** `Plugin::boot()` registers the protection on every site. The pages, the actions, the wake-up call of the panel
  and the scan exist on the main site only, see `Plugin::boot_management()`.
- **Object cache.** What all sites count together has to be in a global group, see `RateLimit`.
- **Events.** All WP-Cron events belong to the main site (`Schedule`), whatever site they are planned on.
- **Connection.** The panel gets the address of the main site and no word about the others.
- **Cloudflare.** Sites can have domains of their own, so whether a host is behind Cloudflare is known for each host.

An exception and the log know the path of a request and not its host. An installation with several networks is protected on the
sites of its main network.

### Data

User meta: `_towerhound_two_factor`, `_towerhound_two_factor_step`, `_towerhound_two_factor_backup` (the `_` keeps them out of the APIs of other plugins), see "Two-factor login".
Tables (`{prefix}th_*`): `files`, `scans`, `changes`, `findings`, `firewall_log`, `login_failures`, `lockouts`, `traffic`,
`quarantine`, `commands`, `activity`, `rates` (address, count and end of the request limit), `store` (connection: state, site ID, private key of the site, registered address, plan;
password confirmations, secrets of a two-factor login that is being set up, and its wrong codes).
Options: `towerhound_settings` (not autoloaded), `towerhound_boot` (autoloaded on/off flags for the firewall and the
login guard, the roles that need two-factor login, and the request limit), `towerhound_db_version`, `towerhound_vault` (name of the quarantine directory),
`towerhound_server` (not autoloaded, latest addresses of the server, so that a command cannot block them),
`towerhound_cloudflare` (autoloaded, whether the site is behind Cloudflare),
`towerhound_firewall_rules` (autoloaded, firewall rules of the last signed package),
`towerhound_ip_list_dir` and `towerhound_countries_dir` (autoloaded, names of the directories of the list of known bad addresses and of the country data),
`towerhound_exceptions` (not autoloaded, read only after a rule matched),
`towerhound_keys` (only while the security keys are renewed: names of the files that have to be deleted afterwards),
`towerhound_early` (autoloaded, state of the firewall that runs before WordPress), `towerhound_early_dir` (name of its directory),
`towerhound_early_passes` (checksums of logins that it does not check), `towerhound_early_left` (when the loader may be deleted). Entries of the
firewall log and the activity log are kept 30 days (configurable), scans and resolved findings 90 days, commands until a day after they
expire.
