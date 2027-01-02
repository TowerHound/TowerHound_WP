=== TowerHound ===
Contributors: towerhound
Tags: security, malware, firewall, two-factor authentication, file integrity
Requires at least: 4.7
Tested up to: 7.2
Requires PHP: 7.3
Stable tag: 0.25.0
License: GPLv2 or later
License URI: https://www.gnu.org/licenses/gpl-2.0.html

Malware scanning, changed file detection, a firewall and two-factor login for WordPress.

== Description ==

TowerHound watches your WordPress site for malicious code and unexpected file changes, and blocks common attacks.

The firewall and login protection work as soon as you activate the plugin. Scans need a TowerHound key. It is free: enter your email address in the plugin, confirm the email, and the first scan starts.

* **Malware scan.** Scans WordPress core, plugins, themes and uploads for web shells, backdoors, obfuscated code, injected scripts and malicious server configuration. Runs from the admin screen, WP-CLI, or daily on its own.
* **Up-to-date signatures.** Connected sites get new signatures once a day, without a plugin update: with a paid plan right away, with the free key 30 days after their release.
* **Changed file detection.** Every scan lists files that were added, modified or deleted since the scan before.
* **Core file integrity.** Compares WordPress core files with the official checksums of WordPress.org and reports modified, missing and unknown files.
* **Original plugins and themes are left alone.** Plugin and theme files identical to their WordPress.org release are not reported.
* **Basic firewall.** Blocks requests that carry SQL injection, cross-site scripting, path traversal and code injection patterns, known attack tools and probes for sensitive files. A log only mode shows what would be blocked, and an exception takes one click. Connected sites get new firewall rules together with the signatures, on the same terms.
* **PHP files that do not load WordPress.** An option lets the server run the firewall before every PHP file of the site, so that direct requests to plugin files are checked as well. Off by default.
* **Blocked addresses.** Block an IP address or range for an hour, a day, a week or permanently, with one click from the firewall log or the live traffic.
* **Known bad addresses.** Requests from addresses that attacked other websites are refused. TowerHound puts the list together from public sources and its own entries, and signs it; your site compares its visitors with it and sends no address anywhere. The list comes with the paid plans. Off by default.
* **Country blocking.** Refuse logins, or all requests, from the countries you select. Search engines such as Google and Bing get through, and you cannot select the country you are in. Your site looks up the country itself and sends no address anywhere. The country data comes with the paid plans. Off by default.
* **Request limit.** An address that sends too many requests in a minute has to wait. Off by default.
* **WordPress networks (multisite).** Activated for the whole network, TowerHound protects all of its sites together, with one scan, one set of settings and one panel entry.
* **Known vulnerabilities.** Warns when WordPress, a plugin or a theme has a known vulnerability, and names the version that fixes it. The comparison runs on your site, and the warnings of a connected site are shown in the panel too. The data comes from Wordfence Intelligence, and every warning links to its record there.
* **Live traffic.** See requests as they reach WordPress, recorded only while you look at the screen.
* **Login protection.** Locks an IP address out for a while after too many failed logins (login form, XML-RPC, application passwords).
* **Two-factor login.** After the password, WordPress asks for a code of an authenticator app, or for a backup code that works once. Every user can set it up, and you can require it by role. The QR code is made on your site, and nothing is sent to anybody.
* **Activity log.** See logins and failed logins, changes to users, roles, plugins, themes, WordPress and important settings, and who is logged in right now. It is never sent to TowerHound.
* **Security tweaks.** Block XML-RPC, lock the plugin and theme file editor, block application passwords, hide user names from visitors, give no hints when a login fails, and keep the server from running PHP files in the uploads folder. Each one says what it can break and is off by default.
* **Recommendations.** Shows risky settings, such as an old PHP version or a missing HTTPS, and how to correct them. It changes none itself.
* **Explained findings.** Every finding says why it was reported, where the file may come from and what to do next, and shows the lines in question, for WordPress files all that was changed. Values that look like passwords or keys are masked, and files that hold them are never shown.
* **Quarantine and repair.** Replace a changed WordPress, plugin or theme file with the verified original from WordPress.org, or move a malicious file to quarantine. Every change can be taken back, which TowerHound does by itself if your site stops working.
* **After an attack.** Log everybody else out, reset passwords, delete application passwords and renew the security keys.
* **Quick search.** Press `/` to find a file, a finding, an IP address or a setting.
* **Panel.** Connected sites are listed in your TowerHound account. With a paid plan you also see all findings there and can start scans, quarantine or repair files and block addresses.

TowerHound never changes your files on its own. It does so only when an administrator asks for it and confirms it with the password, or when you ask for it in the panel of a paid plan. `define( 'TOWERHOUND_MONITOR_ONLY', true );` in `wp-config.php` turns off all changes from the panel.

= External services =

The plugin uses two services: TowerHound, for the key, the connection and the panel, and WordPress.org, to find out whether files are original.

**TowerHound** (`https://api.towerhound.com`)

Nothing is sent before you send the form with your email address or your key. The dashboard of the plugin shows this list next to the form.

* **When you connect the site:** your email address and the version of the terms you accepted, or your key; the address and language of the site; the versions of WordPress, PHP and TowerHound; a public key that the site makes for itself. The email address is used to send you the key and the link to confirm, and it becomes the login of your TowerHound account. While the site waits for the confirmation, it asks about once an hour whether you have confirmed, and every few seconds while the page is open.
* **While the site is connected,** about every 15 minutes, after a scan and after changes you make in the plugin: the address and versions as above; the time, state and number of files of the last scan; the number of findings by severity, ignored findings and quarantined files; WordPress, plugins and themes that are installed in a version with a known vulnerability (directory name, name, version, whether it is in use, the version that fixes it, and the IDs and titles of the public records), unless you ignore the warning; whether changes from the panel are allowed. The answer contains the plan and, with a paid plan, what you started in the panel.
* **Once a day while the site is connected,** and when the answer to a report names a newer one: which signature set the site has. The answer contains the new set. It is a list of checksums, text samples, search patterns and firewall rules, never code that runs, and it is used only if it carries a valid signature of TowerHound.
* **Once a day while the site is connected,** and when the answer to a report names a newer one: which list of known vulnerabilities the site has. The answer contains the complete new list, about 2 MB. Your site compares it with what is installed. Only what is found to be vulnerable is reported, as described above; the other plugins and themes you have are not sent.
* **Once a day while the site is connected and the list of known bad addresses is switched on,** when you switch it on, and when the answer to a report names a newer one: which of these lists the site has. With a paid plan the answer contains the new list, a file of addresses and the names of their sources. It is used only if it carries a valid signature of TowerHound. Your site compares its visitors with it; their addresses are not sent.
* **Once a day while the site is connected and country blocking is switched on,** when you switch it on, and when the answer to a report names newer data: which country data the site has. With a paid plan the answer contains the new data, one file for all countries of about 3 MB. It is used only if it carries a valid signature of TowerHound. Which countries you block is not sent, and neither are the addresses of your visitors.
* **Only with a paid plan:** for each finding the path of the file, the rule, type and severity, the line number, the status, when it was first and last seen, the size, time of change and SHA-256 checksum of the file, and whether an original exists; the results of what you start in the panel.
* **Live traffic in the panel is not available yet, and nothing is sent for it.** Once it is, only with a paid plan and only while someone in your account has the live traffic of this site open in the panel: for each request that reaches WordPress the IP address of the visitor, the time, the method, the path, the status and whether TowerHound blocked it. Parts of a path that look like an ID, a token or an e-mail address are replaced before it is sent. Query strings, form fields, cookies, referrers and the browser are not sent. The sending stops at most 2 minutes after the screen is closed, and TowerHound deletes the requests within 48 hours. `define( 'TOWERHOUND_NO_PANEL_TRAFFIC', true );` in `wp-config.php` turns this off. If you use it, mention it in the privacy policy of your site.
* **Only if an administrator agreed to it, once an hour:** the IP addresses whose requests a rule of the firewall blocked or that were locked out after failed logins (of an IPv6 address only the /64 network), the type of attack, the CVE number if the rule is for one published vulnerability, and the number of requests. TowerHound makes the public statistics on towerhound.com from it: the numbers of all sites together, with shortened addresses, never with the name of a site. Paths, query strings, contents, user names and browsers are not sent, and nothing about visitors who were not blocked. Addresses that you blocked, that are on the list of known bad addresses or that belong to a blocked country, the request limit and what was only logged do not count. TowerHound deletes the reports within 48 hours. The connect form and, on a site that is connected already, a notice ask for it; the box is not ticked beforehand. **Settings > Your data > Report blocked attacks** switches it off at any time. If you use it, mention it in the privacy policy of your site.
* **When you change the key:** the new key and the address of the site.
* **When you disconnect the site or delete the plugin:** the address of the site, that it is to be removed, and which of the two it was.

The contents of your files, the code that was found, data from your database or `wp-config.php`, the users of your site, passwords and what visitors enter in forms are never sent, and the addresses of visitors only as described above. As with every web request, TowerHound sees the IP address of your server.

When something is started in the panel, or the live traffic is opened there, TowerHound calls your site (`/?towerhound-wake=1`) so that it asks for it right away. This call contains no data and no command.

<!-- updates -->
To find new versions of the plugin, the site reads `https://get.towerhound.com/wordpress/stable.json` whenever WordPress looks for updates, usually twice a day, with or without a key. The request names only the installed version of TowerHound. When you update, the package is downloaded from the same server.
<!-- /updates -->

TowerHound is run by the makers of this plugin: [terms of service](https://towerhound.com/terms), [privacy policy](https://towerhound.com/privacy).

**WordPress.org**

Requests are sent only during a scan, when you check a file again, compare or fix it, here or in the panel, and, with a paid plan, before findings are reported, to find out whether an original exists:

* **WordPress checksums** from `https://api.wordpress.org/core/checksums/1.0/`. The request contains the WordPress version and the site locale.
* **Plugin checksums** from `https://downloads.wordpress.org/plugin-checksums/`. The request contains the directory name and the version of one plugin.
* **Original themes** from `https://downloads.wordpress.org/theme/`. The request contains the directory name and the version of one theme. The theme is downloaded to a temporary file, compared and deleted; it is never installed or run.
* **The original of one file**, only when you compare or replace it: from `https://core.svn.wordpress.org/` for WordPress itself (the request contains the WordPress version and the path of the file), from `https://downloads.wordpress.org/plugin/` and `https://downloads.wordpress.org/theme/` for plugins and themes (directory name and version). The file is used only if it matches the official checksum.

Plugins and themes are asked for one by one, and only when they have files that are new, changed or reported. This includes inactive ones, those in other copies of WordPress below your site, and paid or custom ones, because the plugin cannot know beforehand whether the directory has them. Plugins and themes whose header names another update source (`Update URI`) are left out. The requests do not contain the address of your site, file contents or personal data. As with every web request, WordPress.org sees the IP address of your server.

WordPress.org is run by the WordPress project: [privacy policy](https://wordpress.org/about/privacy/).

When you switch on the block for PHP files in the uploads folder or test it, and once a day after that, the site puts a few small files into a new folder in uploads, opens them at its own address and deletes them.

While a scan runs, the site also sends requests to itself (`wp-admin/admin-ajax.php`) so that the scan goes on after you leave the page. They go to your own site address only. When you fix a file or put one back, the site opens three of its own pages before and after the change: the home page, the login page and, with your login, the TowerHound page. For a change from the panel there is no login; `wp-admin/admin-ajax.php` is opened instead.

The firewall log and the activity log stay in the database of your site, and so do the live traffic you watch in WordPress and the addresses that the request limit counts. The daily cleanup deletes such an address when its time is over. While the list of known bad addresses or country blocking is switched on, the browsers of administrators get a cookie that lasts 90 days (`towerhound_admin_…`), so that an administrator can log in even if their address is on the list or in a blocked country. Visitors get no cookie. The fonts of the admin pages (Inter, Space Grotesk and JetBrains Mono, all under the SIL Open Font License) are part of the plugin.

== Installation ==

1. Upload the plugin zip in **Plugins > Add New > Upload Plugin**, or extract it to `wp-content/plugins/towerhound`.
2. Activate **TowerHound**.
3. Open **TowerHound** in the admin menu, enter your email address and your WordPress password and click **Email me a key**. The password is only checked on your site. It makes a stolen login harder to misuse. If you have a key already, choose **I already have a key**.
4. Open the link in the email and confirm that the site is yours. The first scan starts by itself and records the baseline; file changes are reported from the second scan on.

The firewall and login protection are on from activation and can be switched off on the **Firewall** tab.

= WordPress networks (multisite) =

Activate TowerHound in the network admin under **Plugins** with **Network Activate**. It cannot be activated for a single site, because the sites of a network share their files, users and plugins. You find it in the menu of the network admin. See "Does it work on a network?" in the FAQ.

= Recovery =

If you lock yourself out, add one of these lines to `wp-config.php`:

`define( 'TOWERHOUND_DISABLE_LOGIN_GUARD', true );`
`define( 'TOWERHOUND_DISABLE_FIREWALL', true );`

The second line also suspends blocked addresses, the list of known bad addresses, country blocking and the request limit. If you use the option for PHP files that do not load WordPress, open any page of your site once after you added it.

If no page of the site opens after you moved it to another folder or server, remove the lines between "BEGIN TowerHound" and "END TowerHound" from `.htaccess` and `.user.ini` in the WordPress folder. On Nginx, remove the line with `auto_prepend_file` from its configuration, and reload Nginx and PHP-FPM.

If you cannot enter the code of two-factor login, there are four ways back in:

1. Use one of your backup codes: click **Use a backup code** under the field.
2. Let another administrator reset your account under **TowerHound > Firewall > Two-factor login**. In a network this has to be a network administrator.
3. Run `wp towerhound two-factor reset <user>` with WP-CLI.
4. Add `define( 'TOWERHOUND_DISABLE_TWO_FACTOR', true );` to `wp-config.php`. Passwords alone are enough for everybody then, so remove the line right after you reset your account.

If files from the uploads folder no longer open, remove the lines between "BEGIN TowerHound" and "END TowerHound" from `.htaccess` in that folder.

= WP-CLI =

* `wp towerhound scan` runs a scan in the foreground. The site has to be connected.
* `wp towerhound status` shows the connection, known vulnerabilities, the last scan, open findings and firewall activity.
* `wp towerhound findings` lists open findings.
* `wp towerhound two-factor status <user>` shows whether an account has two-factor login, and `wp towerhound two-factor reset <user>` takes it away.

== Screenshots ==

1. Dashboard: what needs your attention, which protection is on, and what changed since the last scan.
2. Scan results: every finding explains why the file was flagged and what to do, and shows the lines in question with passwords masked.
3. A running scan with its stages. It goes on after you leave the page and can be stopped at any time.
4. File changes: files that were added, modified or deleted since the scan before, grouped by plugin, theme and folder.
5. Firewall: blocked requests of the last 24 hours by hour and attack type, and addresses locked out after failed logins.
6. Firewall settings: request firewall, login limits, visitor addresses behind a proxy and always allowed addresses.
7. Quick search: press / on any TowerHound page to find a file, a finding, an IP address or a setting.
8. Two-factor login: scan the QR code with an authenticator app, and WordPress asks for a code after the password.

== Frequently Asked Questions ==

= Do I have to register? =

For scans, yes. The key is free and needs only an email address. Without a key the firewall, the login protection and the settings work, but no scan runs. One free key works for all your sites. A paid key works for the number of sites in its plan.

= I updated from a version that needed no key. What changes? =

Your settings, blocked addresses, earlier results and quarantined files stay, and the firewall and login protection go on without a break. New scans start once the site is connected.

= What happens when TowerHound cannot be reached? =

Nothing changes on a connected site: scans, firewall and login protection go on. The report is sent later. Only connecting a site needs the service.

= I copied my site to another address. =

The copy keeps scanning, but does nothing that is started in the panel and reports no results. The dashboard asks whether the site moved or is a copy. Confirm a move in the panel; choose **Separate this copy** for a staging site and connect it as a site of its own.

= Can someone take over my site through the panel? =

The panel can only ask for a fixed list of actions: start or stop a scan, check, ignore, quarantine, restore or replace the file of a finding, block, unblock or allow an address, and remove a lockout. It cannot run code, send files or change other settings. Every command is signed, is meant for one site, expires after a few hours at most and works once. A file is only touched if it still has the content you saw. Add `define( 'TOWERHOUND_MONITOR_ONLY', true );` to `wp-config.php` to allow only scans and checks.

<!-- updates -->
= How is the plugin updated? =

Like any other plugin: WordPress shows a new version on **Dashboard > Updates** and **Plugins**, and you can switch on automatic updates there. The versions come from TowerHound, not from WordPress.org. Your site installs a package only if it is the one that TowerHound signed; the key for that is not on the download server. This needs WordPress 5.2 or newer, or PHP with the sodium extension.

Versions before 0.14.0 do not look for updates. Install 0.14.0 once by hand: download it from [towerhound.com/wordpress-plugin](https://towerhound.com/wordpress-plugin), upload it under **Plugins > Add New > Upload Plugin** and choose to replace the current version. Settings and results stay.
<!-- /updates -->

= How are new signatures installed? =

A connected site downloads them once a day, or earlier when there is a new set, and keeps them in a folder with a random name in your uploads directory. A set is used only if it is signed by TowerHound and not older than the one before. Otherwise the site goes on with the signatures it has. The plugin also comes with a small set of its own, so scans work before the first download. **Settings** shows which set is in use.

When a new set arrives, files that are known from the last scan are compared with it at once. New search patterns are applied with the next scan.

= Where do the firewall rules come from? =

The plugin comes with its own rules, so the firewall works without a key and without a connection. On a connected site the signed set described above also brings the current firewall rules, which take the place of the built-in ones. If a set is damaged, unsigned or older, or if TowerHound cannot be reached, the site goes on with the rules it has. Your exceptions stay.

Each new rule is tried out on your server first. A rule that your version of PHP cannot use, or that would slow your site down, is left out. If a set turns off a built-in rule or lets it only record, **Firewall > Activity** names the rule and the set. **Firewall > Firewall settings** shows which set is in use.

= Where do the warnings about vulnerable versions come from? =

TowerHound gives connected sites a list of known vulnerabilities every day. It is made from the data of [Wordfence Intelligence](https://www.wordfence.com/threat-intel/), copyright Defiant Inc., which may be redistributed under the license shown below the warnings. TowerHound is not affiliated with Wordfence or Defiant. Your site compares the list with the versions of WordPress, plugins and themes that are installed, active or not. TowerHound only warns: it does not update or delete anything by itself.

You can ignore a warning, for example when your host has fixed an old version. It comes back when the version changes or another vulnerability becomes known. A plugin that is not on the list may still be vulnerable, because nobody has reported it yet.

= Why is a file of a plugin or theme still reported? =

Files that are identical to the release in the WordPress.org directory are not reported. A file is still checked like any other file when it differs from the original by a single byte, when it is not part of the release, when the directory does not have the plugin, theme or version (paid and custom ones, for example), or when WordPress.org could not be reached. A finding closes by itself with the next scan that can confirm the file.

= How do I check that the scanner works? =

Create a file such as `wp-content/uploads/towerhound-test.php` that contains the line `TOWERHOUND-SCANNER-TEST-FILE-0123ABCD` and run a scan. The scanner reports it as a test file. The file is harmless; delete it afterwards.

= Does it work on a network (multisite)? =

Yes, with subdirectories and with subdomains. TowerHound protects the network as a whole:

* **One of everything.** One scan covers WordPress, all plugins and themes and the uploads of all sites. The firewall, login protection, blocked addresses and security tweaks hold on every site, with one set of settings. Failed logins on different sites count together.
* **For network administrators only.** TowerHound is in the network admin. The administrator of a single site does not see it, cannot change anything in it, and is subject to the firewall and to blocks like every other visitor.
* **One site in the panel.** One key connects the whole network, and it counts as one site with the address of the main site.
* The firewall log and the live traffic show the path of a request without the name of the site. An exception applies to its path on every site.
* When you fix a file, TowerHound checks that the main site still opens. Look at the sites that use the plugin or theme yourself.
* Networks that began before WordPress 3.5 can have the uploads of their other sites in `wp-content/blogs.dir`. The scan covers that folder, but the security tweak for PHP files in the uploads folder does not. Its page says so if your network has the folder.
* An installation with more than one network is protected if TowerHound is active for the main network, but only on the sites of that network.

If your site had TowerHound before it became a network, activate it once more for the network. Your settings and the results so far are kept.

= How does two-factor login work? =

Open **TowerHound > Firewall > Two-factor login** and click **Set up for my account**. Users who do not see TowerHound click **Set up two-factor login** in their profile. Scan the QR code with an authenticator app, enter the code that the app shows, and save the ten backup codes. From then on WordPress asks for a code after the password. Each code works once. Logins on other devices end when you set it up.

Under **Required for** you select the roles that need it. Who has such a role and has not set it up yet does so after the next login. Until then a stolen password is still enough to get in and set it up, so remind everybody to log in soon. The page lists who is missing.

Wrong codes count as failed logins, so the login protection locks the address out after a few of them. After 20 wrong codes in a row from any addresses, codes of the app are not accepted for this account for a day. Backup codes still work.

This also holds for the login forms of other plugins and for single sign-on, as long as they use the sessions of WordPress. The login is complete only after the code.

= Can a program still log in to an account with two-factor login? =

Only with an application password. WordPress has them since version 5.6, in the profile of each user. XML-RPC and the REST API refuse the normal password of such an account, because nobody is there who could enter a code. These refusals do not lock the address out.

Application passwords work without a code. That is on purpose: only somebody who has logged in completely can make one, it is long and random, and it works for XML-RPC and the REST API only, not on the login page. If you do not need them, the security tweak **Block application passwords** switches them off for everybody.

A plugin that gives out login tokens of its own decides for itself whom it lets in. TowerHound refuses the password when such a plugin checks it, but a token that exists already keeps working until it expires. Revoke old tokens there after you set up two-factor login.

= What is in the activity log? =

Open **TowerHound > Activity log**. It has:

* logins: with the login form, with a code of two-factor login, of programs over XML-RPC or the REST API, and sessions that something else made without a login;
* failed logins, and whether the password was right and only the code was missing or wrong. Attempts on the same account from the same address within an hour share an entry with a number;
* new, changed and deleted users, roles and single rights, passwords, email addresses and application passwords. Whoever becomes an administrator is marked, also when a plugin gives them only the rights of one;
* plugins and themes that were installed, updated, activated, deactivated, switched or deleted, and updates of WordPress, with the versions;
* changes of the site address, the registration, the role of new users, the administration email address, of what roles may do, and of the settings of TowerHound.

Each entry has the time, the user, the IP address and, for logins, the browser. Passwords, codes and keys are never stored, and for passwords and email addresses it says only that they changed. What somebody typed as the user name is not stored in this log when there is no such user, because people type their password there by mistake. If your users log in with their email address as the user name, that name is in the log. The login protection keeps what was typed for lockouts in its own list, as before.

**Logged in now** lists everybody whose login has not ended, with the time, address and browser. These people may not be on your site at the moment. On a site with very many users it lists up to 2,000 of them, administrators first, and says so.

= How long is the activity log kept? =

30 days. **Keep log entries for** under **Firewall > Firewall settings** changes that for this log and the firewall log. There is also a limit for the number of entries: 10,000 for what administrators do and for changes of plugins, themes and settings, 5,000 for others who can write, 5,000 for all other users and 5,000 for failed logins. So neither many failed logins nor a user with few rights can push out what matters. After 30 logins and changes to their own account in an hour, more of the same user are only counted. On a network, 10,000 is for the network administrators, and who administrates a single site belongs to those who can write. Nobody can clear the log in TowerHound, because somebody who broke in would do that first.

The log stays in the database of your site. Nothing of it is sent to TowerHound or shown in the panel. It has the IP addresses of people who log in, so mention it in the privacy policy of your site.

= Is there anything that the activity log does not see? =

Yes. It sees what goes through WordPress, also when a plugin gives somebody rights or switches on another plugin without telling WordPress. It does not see who changes the database or files directly, for example over phpMyAdmin or FTP; changed files are reported by the scan. Deleted themes are noticed since WordPress 5.8. Somebody who can run code of their own on your site can also change the log.

= My site was hacked and I removed the malicious files. What now? =

Open **TowerHound > Scan results > After an attack**. Malicious files are often only half of it: the attacker may still be logged in, know passwords or have an application password. There you can, with your password:

* **change your own password** first, because an attacker who knows it would log in again at once;
* **log everybody out** except you, on all devices. Links for a new password from earlier emails stop working as well;
* **reset the passwords** of the users you select. They get an email with a link to choose a new one. Check their email addresses first, because an attacker may have changed one. If you wish, their two-factor login is reset as well;
* **delete all application passwords**;
* **renew the security keys** of WordPress. This is off until you switch it on, because plugins that encrypt something with these keys need it again afterwards. TowerHound copies `wp-config.php` first, opens your site with the new keys, and puts the old file back if something does not work. If it cannot change the file safely, it changes nothing and shows you the lines to put in yourself.

The page also lists what only you can do, such as changing the password of the database.

= Will the firewall block my own work? =

Logged-in users who may post unfiltered HTML (administrators and editors) are never blocked. On a network that is only network administrators, because the sites share their files and users. You can also add your IP address to the always allowed addresses under **Firewall > Firewall settings**.

= The firewall stops a harmless request. What can I do? =

Open **Firewall > Activity**, find the request and press **Add exception**. From then on this one rule no longer checks this one field of the requests to this one path. For AJAX and REST requests the exception also covers only this one action or route. The rule stays on everywhere else, and all other rules still check the field. You can remove exceptions under **Firewall > Exceptions**. Entries from before version 0.9.0 have no such button.

If you want to see first what the firewall would stop on your site, switch on **Log only** under **Firewall > Firewall settings**. Requests that look like an attack, and those from known bad addresses or blocked countries, are then let through and listed as "Would have been blocked". Addresses you blocked and login lockouts stay in force. Remember to switch it off again: in this mode the firewall does not stop attacks.

= Does the firewall see requests to PHP files that do not load WordPress? =

Only if you switch that on under **Firewall > Firewall settings**, "PHP files that do not load WordPress". The server then runs TowerHound before every PHP file of the site. Blocked, known bad and always allowed addresses, country blocking for the whole site, your exceptions, the rules and the **Log only** mode apply there too; the request limit does not. Requests to WordPress itself are checked where they always were, so this cannot lock you out of WordPress.

It works on these servers. On others, such as LiteSpeed or Windows, TowerHound does not offer it.

* Apache with PHP as a module: TowerHound adds the setting `auto_prepend_file` to `.htaccess`.
* Apache with PHP-FPM or FastCGI: the setting goes to `.user.ini`. PHP reads this file every five minutes, so it takes that long until the setting applies everywhere.
* Nginx with PHP-FPM: TowerHound shows you one line for the configuration of Nginx, which you or your host have to add.

TowerHound tries the setting in a new folder first. After it is made for the site, TowerHound opens your pages, and if one of them does not work as before, the setting is removed at once. It also goes when you switch it off, or deactivate or delete the plugin. The file `towerhound-firewall.php` in the WordPress folder stays a few minutes longer, because PHP remembers the setting. If it is still there after you deleted the plugin, it does nothing and you can delete it. On Nginx, first remove the line from the configuration, and reload Nginx and PHP-FPM: without the file no PHP file of the site runs while the setting is in force.

Other PHP software in or below the WordPress folder is checked as well. If you have any, use the **Log only** mode first. Another WordPress in a folder of this one is left alone. A plugin folder outside the WordPress folder is not covered. Switch the option off before you move the site to another folder or server.

= How does the list of known bad addresses work? =

It is off until you switch it on under **Firewall > Firewall settings**, and it needs a connected site with a paid plan. The site downloads the list from TowerHound when there is a new one and keeps it in a folder with a random name in your uploads directory. It is used only if TowerHound signed it. The settings show the date of the list, how many entries it has, how many requests were blocked in the last 30 days, and the sources with their licenses.

Logged-in administrators, always allowed addresses and the site itself get through, and so does a browser in which an administrator was logged in within the last 90 days. The addresses that Google, Bing, Apple, DuckDuckGo and Yandex publish for their search engines are never on the list, and neither are those of Cloudflare. Other search engines do not publish their addresses. If one of them, or a visitor you know, is refused, press **Allow this IP** next to the entry under **Firewall > Activity**. To see first what would be blocked, use the **Log only** mode.

If TowerHound cannot be reached, the site goes on with the list it has for up to 30 days. After that the list is no longer used, because addresses change hands. The same happens when the paid plan ends. When you switch the list off or delete the plugin, the site deletes its copy.

The list holds a few thousand addresses that were seen attacking recently. It takes load and noise off your site, but most attackers are on no list, so it does not replace the other protection. Pages that a page cache or a CDN answers are not checked.

= How does country blocking work? =

It is off until you choose what to block under **Firewall > Firewall settings**, and it needs a connected site with a paid plan. **Block logins** refuses the login screen, XML-RPC, application passwords, other login forms, for example those of shops, and logins without a password, for example with a link in an email or through another service. A plugin that has a login of its own, without the login cookies of WordPress, is not covered. Your pages stay open to everyone, visitors can still create an account where your site offers that, for example at the checkout, and nobody who is logged in is logged out. **Block the whole site** refuses every request that reaches WordPress. Pages that a page cache or a CDN answers do not reach it and are still shown.

Logged-in administrators, always allowed addresses and the site itself get through, and so does a browser in which an administrator was logged in within the last 90 days. The country you are in cannot be selected, also not with **Select all**. If you selected it earlier from somewhere else, it is taken out when you save the settings. If you lock yourself out all the same, see "Recovery" under Installation.

The addresses that Google, Bing, Apple, DuckDuckGo and Yandex publish for their search engines, and those of Cloudflare, have no country in the data, so they are never refused because of it. Other search engines do not publish their addresses. An address whose country is not known is let through, and so is everyone when the data is missing or older than 30 days.

The country of an address is right most of the time, not always, and a VPN hides it. Services that call your site, such as payment providers, can be in a blocked country: add their addresses to the always allowed ones. To see first who would be refused, use the **Log only** mode. The log lists up to 20 addresses an hour for this reason.

The data is "IP to Country Lite" by [DB-IP](https://db-ip.com), licensed under [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/). The licence asks for a link to DB-IP where the data is used, so the page that a refused visitor sees has one. It is only shown while you block countries.

= How does the request limit work? =

It is off until you switch it on under **Firewall > Firewall settings**. TowerHound then counts the requests of each address. An address that sends more than the number you set within a minute gets the answer "429 Too Many Requests" for the time you set, and **Firewall > Activity** lists it with the reason "Too many requests". In the **Log only** mode it is listed, but not refused. An IPv6 network (/64) counts as one address, because whoever has it can use any address in it.

Logged-in administrators, always allowed addresses, the addresses of your server and those of internal networks are not limited. Behind Cloudflare or a proxy the address of the visitor counts, see below. Visitors in the same office share an address, so do not set the limit too low, and try it in the **Log only** mode first. If a service calls your site very often, for example a payment provider or a tool that fills your page cache from outside, add its address to the always allowed ones. If your server is behind NAT, TowerHound does not know its public address: add that one as well when a plugin fills your page cache.

Only requests that reach WordPress are counted. A page from a page cache or a CDN, an image or another file that the web server sends by itself is not. The limit relieves WordPress, but it does not replace the protection against large attacks at your host or CDN.

With a persistent object cache (Redis, Memcached) the counts are kept there. Without one, each counted request writes one row to the database, which needs MySQL or MariaDB. Where neither is available, for example on a site with SQLite, the limit does not work, and the settings say so. An address that is refused causes no further writing.

= What does the live traffic record? =

The time, IP address, method, path, status and browser of each request that reaches WordPress. Query strings, form fields, cookies and referrers are never recorded, and parts of a path that look like an ID, a token or an e-mail address are replaced. Nothing is recorded unless an administrator has the **Live traffic** screen open, or someone in your account has it open in the panel (paid plan): the recording stops at most 2 minutes after the screen is closed or hidden, and the requests are deleted within 48 hours. The deletion relies on WP-Cron, which runs when your site gets visits. Requests recorded for the panel are also sent to TowerHound, see "External services".

= Why can a blocked address still open some pages? =

TowerHound works inside WordPress. A page that comes from a page cache or from Cloudflare's cache never reaches WordPress, so such a request is neither listed under **Live traffic** nor blocked. The same is true for images and other files that the web server sends by itself. Block the address at Cloudflare or in the server's firewall to shut it out completely.

Always allowed addresses and logged-in administrators are let through even if their address is blocked.

= My site is behind Cloudflare or a proxy. =

Cloudflare is detected automatically: TowerHound looks up the DNS records of your site and uses the address that Cloudflare names only if they point to Cloudflare. This also works if you have selected the header of a proxy of your own behind Cloudflare. If your site is not recognized, or if you use a Cloudflare Tunnel, select **Cloudflare (CF-Connecting-IP header)** under **Firewall > Firewall settings**.

For another proxy, select the matching header there, otherwise all visitors appear with the proxy's address and a lockout would affect all of them. The page shows which address it finds for you. Make sure that the proxy sets this header itself and does not hand on what the visitor sent.

A header counts only if the request was sent by a proxy that TowerHound knows. Otherwise anybody could make one up to avoid a lockout or to pass for an always allowed address. Known are proxies with an address in a private network, such as `127.0.0.1` or `10.0.0.2`, and Cloudflare. If your proxy has a public address, name it in `wp-config.php`, for example `define( 'TOWERHOUND_PROXIES', '192.0.2.10, 198.51.100.0/24' );`. The settings page shows the line for your site when it sees such a proxy. Without it, all visitors count as one address: that of the proxy.

= Which protection does my server need behind Cloudflare? =

Let nobody reach your server directly. Use a [Cloudflare Tunnel](https://developers.cloudflare.com/cloudflare-one/connections/connect-networks/), or [authenticated origin pulls](https://developers.cloudflare.com/ssl/origin-configuration/authenticated-origin-pull/) with a certificate of your own. Allowing only Cloudflare's addresses in the server's firewall is not enough, because anyone with a Cloudflare account can send requests from them. Whoever reaches the server past Cloudflare can pretend to have any address, and so avoid blocks and lockouts or cause them for others.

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

= 0.25.0 =
* New: **Compare with the original** on a changed WordPress file shows which lines were added and removed. The original comes from WordPress.org and is checked against the official checksum. Values that look like passwords or keys are masked, and files that hold them, such as `wp-config.php`, are not shown.
* Scan results: the links and the search field no longer stick out of the page on tablets.

= 0.24.0 =
* New: **Recommendations** under **Security tweaks** shows settings that are risky and easy to correct: an old PHP version, no HTTPS, error messages that visitors can see, a debug log inside the site, registration that gives too many rights, a `wp-config.php` that everybody on the server can change, missing security updates, an administrator called `admin` and the open file editor. Every entry says how it is now, what can happen and what to do. TowerHound changes none of them and sends nothing of it.

= 0.23.0 =
* New: **After an attack**, a page under **Scan results** that locks out whoever broke in: it changes your own password, logs everybody else out, resets the passwords of the users you select, deletes all application passwords and, if you wish, renews the security keys in `wp-config.php`. It asks for your password every time.

= 0.22.0 =
* New: **Activity log** with logins, failed logins, changes to users and roles, plugins, themes, WordPress and important settings, and a list of who is logged in. It stays on your site, is kept as long as the firewall log (30 days unless you changed it) and has no passwords in it.
* Country blocking: the countries are listed by continent, and every continent has **Select all** and **Select none**.
* Country blocking: the country you are in can no longer be selected, so that you do not lock yourself out. If it is blocked already, it is taken out the next time you save the firewall settings.

= 0.21.0 =
* New: **Two-factor login** with an authenticator app and backup codes. Every user can set it up in the profile, and administrators can require it by role under **Firewall > Two-factor login**. XML-RPC and the REST API accept only application passwords for these accounts. Nothing changes until somebody sets it up or requires it. See "Recovery" under Installation for the ways back in.

= 0.20.0 =
* New: a site can report blocked attacks for the public statistics on towerhound.com: once an hour the blocked IP addresses, the types of attack and the numbers of requests. Off until an administrator agrees, on the connect form or in a notice on a site that is connected already. It can be switched off at any time under **Settings > Your data**. Nothing changes for a site that does not take part.

= 0.19.0 =
* New: TowerHound works on WordPress networks (multisite), with subdirectories and subdomains. Activate it for the whole network. One scan covers all sites, the firewall, login protection, blocked addresses and security tweaks hold on every site, and the network is one site in the panel. Only network administrators see TowerHound and can change it.

= 0.18.0 =
* New: **Country blocking** under **Firewall > Firewall settings** refuses logins, or all requests, from the countries you select. Logged-in administrators, always allowed addresses and search engines that publish their addresses get through. The plugin asks before you block the country you are in. The country data comes from TowerHound, is signed and is part of the paid plans. A refused visitor sees a link to DB-IP, the source of the data. Off by default.

= 0.17.0 =
* New: the firewall can refuse requests from addresses that attacked other websites. Switch it on under **Firewall > Firewall settings**, "Known bad addresses". The list comes from TowerHound, is signed and is part of the paid plans. Logged-in administrators, always allowed addresses, search engines that publish their addresses and Cloudflare are not affected. Off by default.

= 0.16.0 =
* New: **Security tweaks**, a tab with six settings that close parts of WordPress that attackers like: XML-RPC, the plugin and theme file editor, application passwords, lists of user names, hints after a failed login, and PHP files in the uploads folder. Everything is off until you switch it on, and every setting says what it can break.
* For PHP files in the uploads folder TowerHound writes rules on Apache and LiteSpeed and shows the line to add on Nginx. It is shown as blocked only after a test on your server, which is repeated once a day.

= 0.15.0 =
* New: the panel shows which installed versions of WordPress, plugins and themes have a known vulnerability. For this, a connected site sends the name, the version and the known vulnerabilities of what is vulnerable with its regular report. What else is installed is not sent. A warning that you ignore is not sent either, and disappears from the panel.

= 0.14.1 =
* The page that a visitor sees when the firewall refuses a request has a new design. It shows the name of the site, the reason, what the visitor can do and the time of the request in UTC, which helps you to find it under **Firewall > Activity**. The page loads nothing and does not mention TowerHound.

= 0.14.0 =
<!-- updates -->
* New: updates come from TowerHound. WordPress shows new versions on its update screens, and the package is installed only if TowerHound signed it. Install this version by hand; the next ones arrive as updates.
<!-- /updates -->
* **Settings** links to a comparison of the free and the paid plan.

= 0.13.1 =
* A proxy header (X-Forwarded-For, X-Real-IP or CF-Connecting-IP) is used only if the request was sent by a known proxy: one in a private network, Cloudflare, or one that `TOWERHOUND_PROXIES` names in `wp-config.php`. With such a header selected, visitors who reached the server directly could make up their address, and so avoid lockouts and blocks or match an always allowed address.
* If you selected a proxy header and your proxy has a public address, add that address to `wp-config.php`. **Firewall > Firewall settings** shows the line to add.

= 0.13.0 =
* New: a warning when WordPress, a plugin or a theme is installed in a version with a known vulnerability, with the affected versions and the version that fixes it. Connected sites get the list once a day and compare it themselves, without sending which plugins and themes they have. The data comes from Wordfence Intelligence.

= 0.12.0 =
* New: the firewall can check requests to PHP files that do not load WordPress. Switch it on under **Firewall > Firewall settings**. It is off by default and works on Apache and, with one line that you add yourself, on Nginx.
* A picture is no longer taken for PHP code because the characters `<?=` happen to be in it.
* The log tells long requests apart by every parameter, and requests to the same path by the names of their parameters. One long request could keep the next one out of the log.
* The log is sorted by the time of the request.

= 0.11.0 =
* New: **Request limit** under **Firewall > Firewall settings** makes an address wait when it sends too many requests in a minute. The number of requests and the time are up to you. It is off by default. Logged-in administrators, always allowed addresses and the site itself are not limited, and the **Log only** mode applies to it as well.

= 0.10.2 =
* New: a watchtower and a small hound on the dashboard. The hound walks along the cards, sniffs at them and sleeps by the tower, hurries while a scan runs, and points at **Findings** when a file needs your review. Nothing moves while it sleeps, or if your system asks for reduced motion.

= 0.10.1 =
* Security: a script in an HTML attribute can no longer hide behind a very long text in front of it.
* Security: the short form of a PHP tag is found at the start of large encoded files as well.
* The log shows every path to which an address sends requests that are too large to check completely, up to 10 a minute. Before, it showed one request a minute.
* A visitor's address is recognized if the proxy adds the port to it.
* A new firewall rule that is very slow on your server is refused sooner. It could keep the site from getting newer rules.

= 0.10.0 =
* New: connected sites get new firewall rules together with the signatures, without an update of the plugin. Each set is signed; if one is damaged, unsigned or older, or cannot be downloaded, the site goes on with the rules it has. Exceptions also apply to the new rules.
* New: a rule can only record what it finds. The firewall log shows such requests as "Recorded only".
* New: **Firewall > Activity** names the rules that a set turned off or lets only record, and the version of the set. The details of a log entry show the title of the rule.
* Security: the firewall looks at requests with comments in more than one way, so an attack cannot hide in or behind them, and it looks at the names of nested fields.
* Fields with the name of a password or token below another field are checked now. What they hold is not recorded, and the firewall log no longer shows the values of such parameters in the address.
* The rules for system commands and for paths that leave the site stop fewer harmless texts and find more ways to write an attack.

= 0.9.1 =
* Data received from WordPress.org and TowerHound is validated before it is stored: file paths and checksums of WordPress, plugins and themes, error codes and dates of the connection, and the license text of a signature package. What is not valid is dropped.

= 0.9.0 =
* New: **Log only** under **Firewall > Firewall settings** lets requests that look like an attack through and lists them as "Would have been blocked". It is off by default. Blocked addresses and login lockouts stay in force.
* New: **Add exception** in the firewall log turns off one rule for one field of the requests to one path. The list is under **Firewall > Exceptions**.

= 0.8.1 =
* The scan reads .user.ini and php.ini files the way PHP does. A setting that runs a file from a temporary or uploads folder before or after every page is found even if its path is written in pieces.
* A .user.ini or php.ini with such a setting that cannot be read completely is reported as not checked.

= 0.8.0 =
* New: connected sites download new signatures from TowerHound once a day. Each set is signed; a damaged, unsigned or older one is refused and the site goes on with the one it has.
* New: files are compared with a list of known malicious files. This also happens when a new list arrives, without reading the files again.
* Files that are identical to the original from WordPress.org are left out of both checks.
* A file that could not be checked completely is reported as such, and earlier findings about it stay open. This also applies to files that became too large or cannot be read any more.
* A file on which the check does not come to an end no longer stops the scan.
* PHP files in the uploads directory are reported even if they are larger than the limit.
* The signatures that come with the plugin are stored in a form that the malware scanner of a hosting company does not mistake for malware.
* Security: the address that Cloudflare names is used only if your site is behind Cloudflare. Before, anyone with a Cloudflare account could send requests with a made-up address to any site, and so avoid a lockout or a block, or cause one for someone else.
* Security: with a proxy header selected, the address that the visitor wrote into the header is no longer used. Behind Cloudflare and a proxy of your own, a lockout no longer affects other visitors.
* Security: the firewall also looks at large requests, which could hide an attack behind the first 64 KB or 500 fields. Requests that are still too large to check completely are let through and listed in the log.
* Security: a request could keep some firewall rules busy for seconds.
* The firewall recognizes more ways to write a path and PHP code in encoded files. Fields such as "passenger" are no longer skipped as passwords.

= 0.7.0 =
* New: scans need a free TowerHound key. Enter your email address on the dashboard and confirm the email, or paste a key you have. The page notices the confirmation by itself.
* The firewall and login protection work without a key. Settings, earlier results and quarantined files stay after the update.
* New: connected sites report to the panel. With a paid plan the panel shows the findings and can start scans, quarantine, restore or replace files, and block or allow addresses.
* New: `TOWERHOUND_MONITOR_ONLY` in `wp-config.php` turns off changes from the panel.
* New: with a paid plan the panel shows the live traffic of the site and can block an address. Requests are sent only while the screen in the panel is open, without query strings, form fields and cookies. `TOWERHOUND_NO_PANEL_TRAFFIC` in `wp-config.php` turns it off.
* Behind Cloudflare the visitor’s address is always the one that Cloudflare names, also when another proxy header is selected. Visitors can write into the other headers themselves.
* Live traffic also replaces long tokens of lower case letters and digits in a path.
* New: **Settings > Connection to TowerHound** shows the plan and the last contact, changes the key and disconnects the site.
* A copy of the site at another address is recognized. It takes no commands until you say what it is.
* Connecting and disconnecting the site needs the password of the administrator, like changes of files.
* What is sent is listed next to the form and under "External services".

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
