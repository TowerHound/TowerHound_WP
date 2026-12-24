=== TowerHound ===
Contributors: towerhound
Tags: security, malware, scanner, firewall, file integrity
Requires at least: 4.7
Tested up to: 7.2
Requires PHP: 7.3
Stable tag: 0.6.0
License: GPLv2 or later
License URI: https://www.gnu.org/licenses/gpl-2.0.html

Malware scanning, changed file detection and a basic firewall for WordPress.

== Description ==

TowerHound watches your WordPress site for malicious code and unexpected file changes, and blocks common attacks.

* **Malware scan.** Scans WordPress core, plugins, themes and uploads for web shells, backdoors, obfuscated code, injected scripts and malicious server configuration. Runs from the admin screen, from WP-CLI, or once a day on its own.
* **Changed file detection.** Every scan compares each file's size, modification time and SHA-256 hash with the previous scan and lists files that were added, modified or deleted.
* **Core file integrity.** Compares WordPress core files with the official checksums published by WordPress.org and reports modified, missing and unknown files.
* **Original plugins and themes are left alone.** Plugin and theme files that are identical to the release in the WordPress.org directory are not reported. This also covers other copies of WordPress below your site, such as a staging copy.
* **Basic firewall.** Blocks requests that carry SQL injection, cross-site scripting, path traversal and code injection patterns, known attack tools and probes for sensitive files. Blocked requests are logged.
* **Blocked addresses.** Block an IP address or range for an hour, a day, a week or permanently, with one click from the firewall log or the live traffic.
* **Live traffic.** See the requests that reach WordPress as they arrive. Requests are recorded only while you look at the screen.
* **Login protection.** Locks an IP address out for a while after too many failed logins (login form, XML-RPC, application passwords).

* **Explained findings.** Every finding says why it was reported, where the file may come from and what to do next, and shows the lines in question. Values that look like passwords or keys are masked, and files that hold them are never shown.
* **Quarantine and repair.** Replace a changed WordPress, plugin or theme file with the verified original from WordPress.org, or move a malicious file to quarantine. Every change can be taken back, and TowerHound takes it back by itself if your site stops working.
* **Quick search.** Press `/` on any TowerHound page to find a file, a finding, an IP address or a setting.

TowerHound never changes your files on its own. It does so only when an administrator asks for it and confirms it with the password.

= External services =

TowerHound uses WordPress.org to find out whether files are original. It sends requests only during a scan and when you click **Check file again** or **Fix this file** on a finding:

* **WordPress checksums** from `https://api.wordpress.org/core/checksums/1.0/`. The request contains the WordPress version and the site locale.
* **Plugin checksums** from `https://downloads.wordpress.org/plugin-checksums/`. The request contains the directory name and the version of one plugin.
* **Original themes** from `https://downloads.wordpress.org/theme/`. The request contains the directory name and the version of one theme. The theme is downloaded to a temporary file, compared and deleted; it is never installed or run.
* **The original of one file**, only when you choose to replace it: from `https://core.svn.wordpress.org/` for WordPress itself (the request contains the WordPress version and the path of the file), from `https://downloads.wordpress.org/plugin/` and `https://downloads.wordpress.org/theme/` for plugins and themes (directory name and version). The file is used only if it matches the official checksum.

Plugins and themes are asked for one by one, and only when they have files that are new, changed or reported. This includes inactive ones, those in other copies of WordPress below your site, and paid or custom ones, because the plugin cannot know beforehand whether the directory has them. Plugins and themes whose header names another update source (`Update URI`) are left out. The requests do not contain the address of your site, file contents or personal data. As with every web request, WordPress.org sees the IP address of your server.

WordPress.org is run by the WordPress project: [privacy policy](https://wordpress.org/about/privacy/).

While a scan runs, the site also sends requests to itself (`wp-admin/admin-ajax.php`) so that the scan goes on after you leave the page. They go to your own site address only. When you fix a file or put one back, the site opens three of its own pages before and after the change: the home page, the login page and, with your login, the TowerHound page.

This version sends nothing to TowerHound. The firewall log and the live traffic stay in the database of your site. The fonts of the admin pages (Inter, Space Grotesk and JetBrains Mono, all under the SIL Open Font License) are part of the plugin.

== Installation ==

1. Upload the plugin zip in **Plugins > Add New > Upload Plugin**, or extract it to `wp-content/plugins/towerhound`.
2. Activate **TowerHound**.
3. Open **TowerHound** in the admin menu and click **Run scan now**. The first scan records the baseline; file changes are reported from the second scan on.

The firewall and login protection are on from activation and can be switched off on the **Firewall** tab.

= Recovery =

If you lock yourself out, add one of these lines to `wp-config.php`:

`define( 'TOWERHOUND_DISABLE_LOGIN_GUARD', true );`
`define( 'TOWERHOUND_DISABLE_FIREWALL', true );`

The second line also suspends blocked addresses.

= WP-CLI =

* `wp towerhound scan` runs a scan in the foreground.
* `wp towerhound status` shows the last scan, open findings and firewall activity.
* `wp towerhound findings` lists open findings.

== Frequently Asked Questions ==

= Why is a file of a plugin or theme still reported? =

Files that are identical to the release in the WordPress.org directory are not reported. A file is still checked like any other file when it differs from the original by a single byte, when it is not part of the release, when the directory does not have the plugin, theme or version (paid and custom ones, for example), or when WordPress.org could not be reached. A finding closes by itself with the next scan that can confirm the file.

= How do I check that the scanner works? =

Create a file such as `wp-content/uploads/towerhound-test.php` that contains the line `TOWERHOUND-SCANNER-TEST-FILE-0123ABCD` and run a scan. The scanner reports it as a test file. The file is harmless; delete it afterwards.

= Will the firewall block my own work? =

Logged-in users who may post unfiltered HTML (administrators and editors) are never blocked. You can also add your IP address to the always allowed addresses under **Firewall > Firewall settings**.

= What does the live traffic record? =

The time, IP address, method, path, status and browser of each request that reaches WordPress. Query strings, form fields, cookies and referrers are never recorded, and parts of a path that look like an ID, a token or an e-mail address are replaced. Nothing is recorded unless an administrator has the **Live traffic** screen open: the recording stops at most 2 minutes after the screen is closed or hidden, and the requests are deleted within 48 hours. The deletion relies on WP-Cron, which runs when your site gets visits.

= Why can a blocked address still open some pages? =

TowerHound works inside WordPress. A page that comes from a page cache or from Cloudflare's cache never reaches WordPress, so such a request is neither listed under **Live traffic** nor blocked. The same is true for images and other files that the web server sends by itself. Block the address at Cloudflare or in the server's firewall to shut it out completely.

Always allowed addresses and logged-in administrators are let through even if their address is blocked.

= My site is behind Cloudflare or a proxy. =

Cloudflare is detected automatically. For another proxy, select the matching header under **Firewall > Firewall settings**, otherwise all visitors appear with the proxy's address and a lockout would affect all of them. The page shows which address it finds for you.

= What does "Fix this file" do? =

If WordPress.org has the original of the file, TowerHound offers to replace the file with it. For other files, such as those of paid plugins and files that someone added, it offers quarantine.

In both cases the current file is copied to a folder with a random name in your uploads directory, in a form that no web server can run. **Scan results > Quarantine** lists these files, and **Put back** restores content, permissions and modification time. Before a file is changed you have to enter your password; it counts for 15 minutes.

TowerHound opens your site before and after the change. If a page that worked before does not work any more, the file is put back at once. If your site cannot open its own pages, or if the server keeps old versions of PHP files in memory and does not let TowerHound clear them, nothing is changed, because this check would not be possible. `wp-config.php` and the files of TowerHound itself are never moved, and nothing is changed on sites that set `DISALLOW_FILE_MODS`.

= The server stopped in the middle of a change and my site is down. What now? =

This is very unlikely. Connect over SFTP and open the folder of the file that you were changing. The earlier version is there under a name like `.towerhound-0123456789abcdef0123456789abcdef.tmp`. Rename it back to the name of the file. SFTP programs may hide names that start with a dot until you turn on "Show hidden files".

= What happens to quarantined files when I delete the plugin? =

They are deleted with it, unless **Keep data after uninstalling** is on under **Settings**. Put back what you still need first.

= What happens to a finding that I ignore? =

It moves to the ignored list. TowerHound remembers the SHA-256 hash of the file and opens the finding again as soon as the file changes.

== Changelog ==

= 0.6.0 =
* New: **Fix this file** on a finding. Replaces a changed WordPress, plugin or theme file with the original from WordPress.org, or moves the file to quarantine.
* New: **Scan results > Quarantine** lists quarantined and replaced files and puts them back with the same content, permissions and modification time.
* The site is checked before and after every change. If it stops working, the file is put back by itself.
* File changes need the password of the administrator. Nothing is ever changed automatically.

= 0.5.0 =
* New: block an IP address or a range for 1 hour, 24 hours, 7 days or permanently under **Firewall > Blocked addresses**, or with one click from the firewall log and the live traffic. Up to 1,000 blocks. Your own address, the address of the site and always allowed addresses cannot be blocked.
* New: **Firewall > Live traffic** shows requests as they arrive. They are recorded only while the screen is open, without query strings, form fields and cookies, and deleted within 48 hours.
* The firewall screens warn when visitor addresses are probably read from the wrong place, for example behind a proxy that is not selected.
* Refused requests are marked so that page caches do not store the answer. XML-RPC requests that are refused get status 403.
* Requests of visitors still cause no additional database query.

= 0.4.0 =
* Saving settings, ignoring and restoring findings, checking a file again, starting and stopping a scan, allowing an address, clearing the log and removing a lockout no longer reload the page. Lists and counters are updated in place; the scroll position, filters and settings you have not saved yet are kept.
* When something fails, the reason is shown next to the button.
* Everything still works without JavaScript.
* Firewall settings: pressing Enter in a field saves the settings. It used to add your own address to the always allowed addresses.

= 0.3.0 =
* Plugin and theme files that are identical to the release in the WordPress.org directory are no longer reported, and findings of earlier scans for such files are closed. Files that cannot be confirmed are checked as before.
* The same applies to other copies of WordPress below the site, such as a staging copy.
* "Check file again" compares the file with the original as well.
* Requests to WordPress.org no longer contain the address of the site.

= 0.2.1 =
* Values in the firewall log (request address, field names, matched text, browser) are sanitized before they are stored. Tags are shown with square brackets, for example [script].
* The style of the menu entry is loaded as a style sheet.
* Windows: a content directory on another drive is scanned.
* Dashboard: fixed a PHP warning that appeared before the first scan and after a stopped or failed scan.

= 0.2.0 =
* New design for all admin pages: dashboard, scan results, file changes, firewall and settings.
* Findings explain why a file was reported, where it may come from and what to do. The lines in question are shown with passwords and keys masked.
* A single file can be checked again without a full scan.
* Scans show their stages, the percentage and the current file, can be stopped, and go on after you leave the page.
* Ignored findings have their own list and come back when the file changes.
* Quick search for files, findings, IP addresses and settings (press `/`).
* Firewall: chart of the last 24 hours, attack types, and a button that allows the address of a blocked request.
* File changes are grouped by plugin, theme and folder and can be searched.
* A scan that was stopped can no longer be marked as completed by work that was still in progress.
* File changes found by a scan that was stopped or failed are included in the report of the next completed scan.

= 0.1.6 =
* Sites behind Cloudflare: with the default IP source, requests from Cloudflare edge addresses are attributed to the visitor (CF-Connecting-IP). The firewall log and login lockouts used to record the Cloudflare edge address, so one lockout could block unrelated visitors.

= 0.1.5 =
* Large PHP files (above 512 KB, such as the Freemius SDK) are also matched without comments and strings when the memory limit allows; otherwise matches on comment lines are skipped.
* The web shell marker signature ignores names written as part of a regular expression, as in the Wordfence firewall rules file (wflogs/rules.php).
* Scan slices raise the memory limit the way WordPress does for admin tasks.

= 0.1.4 =
* Signatures that describe a function call (code run from request data, shell commands, decoded code) ignore comments, docblocks and the text of string literals, so documentation and the rule files of other security tools are no longer reported.
* Core files are checked against both the site locale and the en_US checksums, and Windows line endings or a byte order mark no longer count as a modification.
* A core file that cannot be read is reported as "could not be read for verification" (low) instead of "modified".
* A file in wp-admin or wp-includes whose content is identical to an official core file is not reported; other unknown files there are rated by what they can do (PHP high, server configuration medium, anything else low).
* When most core PHP files differ from the checksums, the scan notes explain the possible causes.
* When a modified core file is restored to the official version, the signature findings of its earlier content are closed.

= 0.1.3 =
* Plugin URI now points to the plugin's GitHub repository.
* Table names are passed through esc_sql() before they are used in queries.
* Removed the load_plugin_textdomain() call; WordPress loads translations automatically.

= 0.1.2 =
* Plugin header: removed the Plugin URI, which was the same as the Author URI.

= 0.1.1 =
* Admin screen uses the TowerHound logo as its menu icon and header, and the brand colour palette.

= 0.1.0 =
* First release: malware scan, changed file detection, core file integrity, basic firewall, login protection.
