=== TowerHound ===
Contributors: towerhound
Tags: security, malware, scanner, firewall, file integrity
Requires at least: 4.7
Tested up to: 7.2
Requires PHP: 7.3
Stable tag: 0.2.3
License: GPLv2 or later
License URI: https://www.gnu.org/licenses/gpl-2.0.html

Malware scanning, changed file detection and a basic firewall for WordPress.

== Description ==

TowerHound watches your WordPress site for malicious code and unexpected file changes, and blocks common attacks.

* **Malware scan.** Scans WordPress core, plugins, themes and uploads for web shells, backdoors, obfuscated code, injected scripts and malicious server configuration. Runs from the admin screen, from WP-CLI, or once a day on its own.
* **Changed file detection.** Every scan compares each file's size, modification time and SHA-256 hash with the previous scan and lists files that were added, modified or deleted.
* **Core file integrity.** Compares WordPress core files with the official checksums published by WordPress.org and reports modified, missing and unknown files.
* **Basic firewall.** Blocks requests that carry SQL injection, cross-site scripting, path traversal and code injection patterns, known attack tools and probes for sensitive files. Blocked requests are logged.
* **Login protection.** Locks an IP address out for a while after too many failed logins (login form, XML-RPC, application passwords).

* **Explained findings.** Every finding says why it was reported, where the file may come from and what to do next, and shows the lines in question. Values that look like passwords or keys are masked, and files that hold them are never shown.
* **Quick search.** Press `/` on any TowerHound page to find a file, a finding, an IP address or a setting.

The plugin detects and reports; it never deletes or changes your files.

= External services =

During a scan the plugin downloads the official checksums of your WordPress version from WordPress.org (`https://api.wordpress.org/core/checksums/1.0/`). The request contains the WordPress version and the site locale and nothing else. See the [WordPress.org privacy policy](https://wordpress.org/about/privacy/).

While a scan runs, the site also sends requests to itself (`wp-admin/admin-ajax.php`) so that the scan goes on after you leave the page. They go to your own site address only.

This version sends nothing to TowerHound. The fonts of the admin pages (Inter, Space Grotesk and JetBrains Mono, all under the SIL Open Font License) are part of the plugin.

== Installation ==

1. Upload the plugin zip in **Plugins > Add New > Upload Plugin**, or extract it to `wp-content/plugins/towerhound`.
2. Activate **TowerHound**.
3. Open **TowerHound** in the admin menu and click **Run scan now**. The first scan records the baseline; file changes are reported from the second scan on.

The firewall and login protection are on from activation and can be switched off on the **Firewall** tab.

= Recovery =

If you lock yourself out, add one of these lines to `wp-config.php`:

`define( 'TOWERHOUND_DISABLE_LOGIN_GUARD', true );`
`define( 'TOWERHOUND_DISABLE_FIREWALL', true );`

= WP-CLI =

* `wp towerhound scan` runs a scan in the foreground.
* `wp towerhound status` shows the last scan, open findings and firewall activity.
* `wp towerhound findings` lists open findings.

== Frequently Asked Questions ==

= How do I check that the scanner works? =

Create a file such as `wp-content/uploads/towerhound-test.php` that contains the line `TOWERHOUND-SCANNER-TEST-FILE-0123ABCD` and run a scan. The scanner reports it as a test file. The file is harmless; delete it afterwards.

= Will the firewall block my own work? =

Logged-in users who may post unfiltered HTML (administrators and editors) are never blocked. You can also add your IP address to the always allowed addresses under **Firewall > Firewall settings**.

= My site is behind Cloudflare or a proxy. =

Cloudflare is detected automatically: TowerHound looks up the DNS records of your site and uses the address that Cloudflare names only if they point to Cloudflare. This also works if you have selected the header of a proxy of your own behind Cloudflare. If your site is not recognized, or if you use a Cloudflare Tunnel, select **Cloudflare (CF-Connecting-IP header)** under **Firewall > Firewall settings**.

For another proxy, select the matching header there, otherwise all visitors appear with the proxy's address and a lockout would affect all of them. The page shows which address it finds for you. Make sure that the proxy sets this header itself and does not hand on what the visitor sent.

A header counts only if the request was sent by a proxy that TowerHound knows. Otherwise anybody could make one up to avoid a lockout or to pass for an always allowed address. Known are proxies with an address in a private network, such as `127.0.0.1` or `10.0.0.2`, and Cloudflare. If your proxy has a public address, name it in `wp-config.php`, for example `define( 'TOWERHOUND_PROXIES', '192.0.2.10, 198.51.100.0/24' );`. The settings page shows the line for your site when it sees such a proxy. Without it, all visitors count as one address: that of the proxy.

= Which protection does my server need behind Cloudflare? =

Let nobody reach your server directly. Use a [Cloudflare Tunnel](https://developers.cloudflare.com/cloudflare-one/connections/connect-networks/), or [authenticated origin pulls](https://developers.cloudflare.com/ssl/origin-configuration/authenticated-origin-pull/) with a certificate of your own. Allowing only Cloudflare's addresses in the server's firewall is not enough, because anyone with a Cloudflare account can send requests from them. Whoever reaches the server past Cloudflare can pretend to have any address, and so avoid blocks and lockouts or cause them for others.

= What happens to a finding that I ignore? =

It moves to the ignored list. TowerHound remembers the SHA-256 hash of the file and opens the finding again as soon as the file changes.

== Screenshots ==

1. Dashboard: what needs your attention, which protection is on, and what changed since the last scan.
2. Scan results: every finding explains why the file was flagged and what to do, and shows the lines in question with passwords masked.
3. A running scan with its stages. It goes on after you leave the page and can be stopped at any time.
4. File changes: files that were added, modified or deleted since the scan before, grouped by plugin, theme and folder.
5. Firewall: blocked requests of the last 24 hours by hour and attack type, and addresses locked out after failed logins.
6. Firewall settings: request firewall, login limits, visitor addresses behind a proxy and always allowed addresses.
7. Quick search: press / on any TowerHound page to find a file, a finding, an IP address or a setting.

== Changelog ==

= 0.2.3 =
* A proxy header (X-Forwarded-For, X-Real-IP or CF-Connecting-IP) is used only if the request was sent by a known proxy: one in a private network, Cloudflare, or one that `TOWERHOUND_PROXIES` names in `wp-config.php`. With such a header selected, visitors who reached the server directly could make up their address, and so avoid lockouts or match an always allowed address.
* X-Forwarded-For is read from the right, so that entries written by the visitor do not count.
* Cloudflare is detected from the DNS records of the site. A request from one of Cloudflare's addresses alone does not prove that the site is behind it.
* If you selected a proxy header and your proxy has a public address, add that address to `wp-config.php`. **Firewall > Firewall settings** shows the line to add.

= 0.2.2 =
* The core file checksums received from WordPress.org are sanitized and validated before they are cached, including the file paths. Entries that are not valid are dropped.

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
