# TowerHound for WordPress: architecture and scope (design v0.2)

Status: **v0.2, owner decisions of 12 Dec 2026 applied (two rounds)**. v0.1 was merged in PR #1; v0.2
records the answers to its open questions (§9) and updates licensing and billing (§3), minimum versions (§4.2),
vulnerability data (§5.1) and site registration (§6). No plugin code exists yet.

Related documents:

- TowerHound architecture v1.1 (internal, approved 11 Dec 2026): server agent, API, panel, security model.
- TowerHound agent protocol (`docs/agent-protocol.md` in the API repository): signed request scheme, command envelope, release manifest.
  The plugin reuses these patterns instead of inventing new ones (§6).

Facts checked while writing (12 Dec 2026): current WordPress is 7.2 and its minimum PHP is 7.4
(`api.wordpress.org/core/version-check/1.7`); the slug `towerhound` is not taken on WordPress.org;
`api.wordpress.org/core/checksums/1.0` and `downloads.wordpress.org/plugin-checksums/<slug>/<version>.json`
both answer and return MD5 + SHA-256 per file.

---

## 1. Goals and non-goals

**Product goal.** A WordPress security plugin that competes with Wordfence: it scans the site on its own,
reports what it finds, and blocks attacks. The plugin is free; every site is registered with a license key, either
a free key issued against an e-mail address (like Wordfence) or a paid key. Paid sites are reported to the
TowerHound panel and get new signatures at once.

**Design goals**

1. **One setup step.** Activation shows a single registration screen (e-mail → free key, or paste an existing key).
   Login protection works immediately; the baseline scan starts as soon as the key is active.
2. **Cheap on shared hosting.** No measurable cost on visitor requests; scans run in short, resumable slices.
3. **Never break a site silently.** Same rule as the server product (architecture decision 2): the plugin detects
   and reports on its own; quarantine, delete and repair happen only on an explicit user action.
4. **The plugin must not become the weak point.** A security plugin with a vulnerability is worse than no plugin;
   the attack surface is kept as small as possible (§8).
5. **Privacy by default.** A free site sends only what registration and rule updates need; scan results leave the
   site only for paid sites that report to the panel (§6.4).
6. **WordPress.org compliant from day one** (§7), so the free plugin can ship through the directory.

**Non-goals for the first release**

- A full web application firewall (WAF). It is planned (§2), but not in v1.
- Cleaning infected files by editing their content. Repair means "replace with the original from WordPress.org";
  arbitrary code removal is never automatic.
- Replacing the server agent. The plugin sees only what PHP can see inside one WordPress install; the server agent
  (Go agent with its scanner engine) sees the whole server. They complement each other (§6.6).

## 2. Scope and priorities

### 2.1 Feature matrix

| Area | v1.0 | v1.1 | v2 | Reason for the placement |
|---|---|---|---|---|
| **File integrity**: core and WordPress.org plugin files against official checksums; unknown files in `wp-admin/` and `wp-includes/`; PHP files under `uploads/` | ✅ | | | Highest signal, lowest false-positive rate, no signature data of our own needed (checksums come from WordPress.org). |
| **Malware signature scan** of PHP/JS/HTML files (hash + pattern signatures) | ✅ | | | Core value of a scanner; needs the rule pipeline in §5, which is also the base for the free/premium split. |
| **Vulnerable software check**: core, plugins, themes against a vulnerability database | ✅ | | | Cheap (one lookup per installed component) and very high value: most WordPress compromises start from a known vulnerable plugin. Data source: Wordfence Intelligence (decision Q3). |
| **Recommendations** (hardening checks): outdated PHP, no HTTPS, error messages on the pages, debug log inside the site, open registration with a powerful role, `wp-config.php` writable for everybody, no automatic security updates, an administrator called `admin`, file editor enabled | ✅ (0.24) | | | Nine read-only checks with the current state, the risk and what to do. Free for everybody and local only. No automatic changes, and no requests: whether uploads can be listed would need one, so it is not checked. |
| **Security tweaks**: XML-RPC, file editor, application passwords, user enumeration, login errors, PHP in uploads | ✅ (0.16) | | | Opt-in switches, each with what it can break. Free for everybody. The one that needs the web server is shown as on only after a test. |
| **Login protection**: failed-login rate limit and lockout, XML-RPC auth limiting | ✅ | | | Brute force is the most common attack seen in logs; this code runs only on login/XML-RPC/REST-users requests, so it costs nothing on normal page views. |
| **Reporting**: dashboard, scan history, findings list with ignore/resolve. E-mail about new critical and high findings comes from TowerHound, not from the plugin; there is no weekly summary | ✅ | | | Without reporting nothing above is visible. |
| **Quarantine and restore** of a flagged file, on explicit user action | ✅ | | | Required for a scanner to be actionable; kept manual by design goal 3. |
| **Repair**: replace a modified core / WordPress.org plugin file with the original | | ✅ | | Needs a safe download-verify-replace path and a backup of the replaced file; built on top of v1 quarantine. |
| **Comparison** of a modified core file with the original, line by line | ✅ (0.25) | | | Free for everybody and read only. Tells an edit from an attack. What is not in the original is masked like in the preview, and files with credentials are not shown. |
| **Two-factor login** (TOTP + backup codes, per-role enforcement) | ✅ (0.21) | | | Free for everybody. It got its own release and test cycle, because recovery that goes wrong locks admins out of their own site. Recovery: backup code, another administrator, WP-CLI, `wp-config.php`. |
| **Activity log** (logins, users, roles, plugins, themes, core, settings) and open sessions | ✅ (0.22) | | | Free for everybody and local only. It names users and addresses, so nothing of it goes to the panel (§6.4). |
| **After an attack**: log everybody out, reset passwords, delete application passwords, renew the security keys | ✅ (0.23) | | | Free for everybody. Deleting the malware does not help while the attacker is still logged in. Only an administrator can start it, with the password; the panel cannot. The change of `wp-config.php` is optional and taken back if the site does not work with it. |
| **License key registration** (free e-mail key or paid key) | ✅ | | | Owner decision Q9: every site is bound to a key (§6). |
| **Panel reporting** for paid sites (site in panel, findings, history) | ✅ | | | Paid value is delivered as a service (§3, §7). |
| **Remote actions from the panel** (start scan, quarantine, restore) | | ✅ | | Needs the site command channel (§6.5); in v1 paid sites only report. |
| **WAF, plugin mode**: request rules evaluated as early as WordPress allows (must-use plugin loader) | | | ✅ | A real WAF needs a rule language, a rule feed, a false-positive workflow and a learning mode. Shipping a weak one is worse than shipping none. |
| **WAF, extended mode** (`auto_prepend_file`, runs before WordPress) | ✅ (0.12) | | | Host-specific setup (`.user.ini`, `.htaccess`, Nginx); highest risk of taking a site down. Opt-in only, tried out before it is made for the site and taken back when a page fails. |
| **IP reputation / real-time blocklist** | | | ✅ | Needs opt-in attack telemetry from many sites first (§6.4). |
| **Manual IP blocking, live traffic view** | ✅ (0.5) | | | Owner decision of December 2026. Both work inside WordPress and do not see cached responses; the screens say so. |
| **Country blocking** | ✅ (0.18) | | | Owner decision of December 2026: a paid feature. The country data is the service that is paid for; the code is the same for everyone. |

### 2.2 v1.0 in one paragraph

Activate → login attacks are throttled from the first minute → register with an e-mail address (free key) or paste
a key → baseline scan runs in the background → dashboard shows integrity issues, malware findings, vulnerable
components and hardening warnings → user can ignore, quarantine or restore → paid sites also send their report to
the panel. Free sites get new signatures and firewall rules with a delay; paid sites get them at once (§5.3).

## 3. Plans and licensing

Decisions of 12 Dec 2026 (Q1, Q2, Q9):

- **Sold separately from the server product, per WordPress install.** A server subscription does not include
  WordPress sites. Paid licenses come in **site packs: 1 site, 5 sites, 10+ sites**.
- **Free plan exists**, Wordfence-style: same plugin, threat data delayed.
- **Every site needs a key.** The free key is issued against a verified e-mail address; sites are bound to their key.

Principles that make this work:

- **All plugin code is free and identical for every user.** Paid value is delivered as a *service*: real-time rule
  feed, findings and history in the panel, remote actions. This is also required by WordPress.org guideline 5
  ("no trialware": code in the directory may not be locked behind a payment), see §7.
- **Entitlements live on the API, not in the plugin.** A registered site receives an `entitlements` object
  (plan, rule channel, reporting, remote actions) derived from its key. Changing a plan never needs a plugin
  release.

The table shows what is built. The first version of this document also planned hourly scans and Slack alerts for paid
sites and delayed vulnerability data for free ones; none of the three exists.

| | Free key | Paid key (1 / 5 / 10+ site pack) |
|---|---|---|
| Integrity, signature scan, vulnerability check, hardening checks, login protection, quarantine | ✅ | ✅ |
| New malware signatures and firewall rules | 30 days after release | at once |
| List of known bad addresses (since 0.17.0) | — | ✅ |
| Country data for country blocking (since 0.18.0) | — | ✅ |
| Vulnerability data | same list (§5.1) | same list |
| Scan frequency | daily, and on demand | daily, and on demand |
| TowerHound panel: key, site list, number of findings | ✅ | ✅ |
| E-mail about new critical and high findings | number only | number only |
| TowerHound panel: findings and their history | — | ✅ |
| Remote actions (v1.1) | — | ✅ |
| Sites per key | unlimited (N1) | seats of the pack |

**Seats.** A paid key carries a seat count (1, 5, or the purchased quantity from 10 upward). Each registered site
uses one seat; removing a site in the panel or uninstalling the plugin frees it. Registering beyond the seat count
is rejected with an "add seats" link; the site keeps its current state. Features do not differ between packs, only
the seat count (N2). A copy of a site at another URL is a new site and needs its own seat; there is no staging
exception (N6, §6.2).

**Billing (N3).** Polar, like the server product: fixed 1-site and 5-site packs and a per-site price from 10 seats;
checkout and card update open as a modal/embed, never as a redirect.

- **Monthly** is the base price.
- **Yearly** is optional: **60 % off** the yearly list price (12 × monthly) in the first year, **30 % off** on every
  renewal. Example with a 100 USD yearly list price: 40 USD in year one, 70 USD from year two.
- Implementation on Polar: the yearly price is set to the renewal price (70 % of list) and a one-time discount
  (`duration: once`) covers the first year (40 / 70 → 42.86 % off, or a fixed amount once prices are rounded).
  The panel and pricing page show both numbers so the renewal price is never a surprise.
- Amounts are not set yet; they are worked out separately before the billing issue.

Note on architecture decision 7 ("no free tier, per-server pricing"): that decision is about the server product.
The plugin's free plan costs us a registration row and a cacheable rule file per site, so it does not conflict
(confirmed, Q2).

## 4. Plugin architecture

### 4.1 Components

```mermaid
flowchart TB
  subgraph WP["WordPress site (WP 4.7+, PHP 7.3+)"]
    direction TB
    Boot["towerhound.php<br/>bootstrap, autoloader, hooks"]
    Login["Login Guard<br/>(login, XML-RPC, REST users)"]
    Runner["Job Runner<br/>time-sliced, resumable, locked"]
    Scan["Scanners<br/>integrity · signatures · vulnerabilities"]
    Rules["Rule Store<br/>signed bundles, verified with sodium"]
    Find["Findings + Quarantine"]
    Notify["Notifier (wp_mail)"]
    Admin["Admin UI + REST (capability + nonce)"]
    CLI["WP-CLI: wp towerhound …"]
    Conn["Connector<br/>(license key, site key)"]
    DB[("Own tables<br/>wp_th_*")]
    Boot --> Login & Runner & Admin & CLI
    Runner --> Scan --> Find --> DB
    Scan --> Rules
    Find --> Notify
    Admin --> Runner & Find
    Conn --> Find
  end

  WPORG["WordPress.org<br/>core + plugin checksums,<br/>original files"]
  RULES["rules.towerhound.com (CDN)<br/>signed rule bundles"]
  API["api.towerhound.com<br/>/site/v1 (signed requests)"]

  Scan -- "HTTPS GET" --> WPORG
  Rules -- "HTTPS GET, short-lived URL from the API" --> RULES
  Conn -- "HTTPS, outbound only" --> API
```

| Component | Responsibility | Runs on |
|---|---|---|
| Bootstrap | Version/PHP checks, PSR-4 autoloader for `TowerHound\` (no Composer runtime dependency), hook registration only for what is needed on the current request | every request (must stay tiny) |
| Login Guard | Count failed logins per IP and per username, lockout with exponential backoff, limit on login attempts batched into a single XML-RPC request, block `?author=N` and `/wp-json/wp/v2/users` enumeration for anonymous users, generic error messages | login / XML-RPC / REST users requests only |
| Job Runner | Executes scans as slices of ≤ 20 s, keeps a cursor in the DB, chains slices, prevents concurrent runs (§4.3) | WP-Cron, loopback request, WP-CLI, admin page |
| Scanners | File walker + three checkers (integrity, signatures, vulnerabilities) | inside Job Runner |
| Recommendations | Risky settings of WordPress, PHP and the site (`Tweaks\Recommendations`). Looked at when the page or the dashboard is opened, never stored as findings | admin page |
| Rule Store | Downloads rule bundles, verifies Ed25519 signature, stores verified bundle, exposes compiled signatures | Job Runner |
| Findings + Quarantine | Persist findings with status (`open`, `ignored`, `resolved`, `quarantined`), move files to and from quarantine | Job Runner, admin actions |
| Notifier | Email on new critical finding, weekly summary; rate-limited to avoid mail floods | Job Runner |
| Admin UI | Registration, Dashboard, Scan, Findings, Login security, Settings, License; all data via own REST routes | wp-admin only |
| WP-CLI | `wp towerhound scan [--full]`, `findings list`, `quarantine`, `rules update`, `status` | CLI |
| Connector | Registration (free e-mail key / paid key), signed requests, rule URLs, paid reports, (v1.1) command polling | WP-Cron, admin |

### 4.2 Code and repository layout (proposal)

```
towerhound.php            plugin header, bootstrap only
uninstall.php             removes tables, options, quarantine (unless "keep data" is set)
readme.txt                WordPress.org readme, including the "External services" section
src/                      PSR-4, namespace TowerHound\
  Admin/  Cli/  Connector/  Findings/  Login/  Rules/  Runner/  Scanner/  Support/
assets/                   admin CSS/JS (built, versioned; loaded only on TowerHound screens)
languages/                text domain "towerhound"
tests/                    PHPUnit (WordPress test suite via wp-env), defanged malware fixtures
docs/                     this document, later site-protocol.md
.distignore               keeps tests/docs/dev files out of the release zip
```

- **Minimum versions (decisions Q8 and N4):** customers still run WordPress 4.x, so the floor is
  **WordPress 4.7 and PHP 7.3** instead of the proposed 6.5/7.4. WordPress 4.7 is the first release with the core
  REST API, which the admin UI and the loopback runner use; core checksums for 4.7 are still served by
  WordPress.org (checked). PHP 7.3 is the oldest PHP the owner's customers run (7.3–7.4); it includes `ext-sodium`
  in core and keeps the code base on modern syntax. Sites below PHP 7.3 are refused on activation with a clear
  message.
  - Compatibility layer `src/Support/Compat/` for functions added after 4.7 (e.g. `wp_timezone()` 5.3,
    `wp_get_environment_type()` 5.5); no block-editor APIs.
  - Signature verification order: `ext-sodium` → core's `sodium_compat` (WordPress 5.2+) → a bundled copy of
    `paragonie/sodium_compat` (ISC licence, GPL-compatible), loaded only when neither exists.
  - CI matrix: WordPress 4.7 + PHP 7.3, WordPress 5.9 + PHP 7.4, latest WordPress + PHP 8.4. Old WordPress
    releases emit their own deprecation notices on PHP 7.3; those are filtered, notices from our code fail the
    build. `readme.txt`: `Requires at least: 4.7`, `Requires PHP: 7.3`.
  - An outdated core is itself reported by the vulnerability check, so old sites see why updating matters.
- **No runtime Composer dependencies** apart from the conditional `sodium_compat` fallback above. Fewer bundled
  libraries means fewer supply-chain and version conflict problems with other plugins. Development tools (PHPCS,
  PHPStan, PHPUnit) are dev-only.
- **Multisite** (since 0.19.0)**:** network activation only; one scan per network, UI in Network Admin, capability
  `manage_network_options`. The panel sees the network as one site with the address of its main site. Several networks in one
  installation: the main network only.

### 4.3 Storage

| Data | Where | Why |
|---|---|---|
| Settings | one option `towerhound_settings`, `autoload = no` except a small `towerhound_boot` flag set | keeps the autoloaded options payload small on every request |
| File index (path hash, size, mtime, inode, SHA-256, last scanned) | table `wp_th_files` | makes repeat scans incremental (§4.4) |
| Scans, findings | tables `wp_th_scans`, `wp_th_findings` | queryable history, statuses |
| Login attempts, lockouts | table `wp_th_login_events` | fast counters; pruned after 30 days |
| Second factor: secret, last used code, checksums of the backup codes | user meta `_towerhound_two_factor*` | belongs to the user, holds on all sites of a network, and WordPress deletes it with the user. The secret is not encrypted: a key could only come from `wp-config.php`, and renewing the keys there, which is the right thing to do after an attack, would lock everybody out. Whoever can read the database can read the secrets, as with every plugin that does not ask another server. Renewing the keys of `wp-config.php` does not help then: after somebody read the database, the second factors of all users have to be reset and set up again; the page for the time after an attack offers that. The names begin with `_`, because WooCommerce hands out other user meta to its API keys |
| Activity log (logins, changes to users, software and settings, also those of TowerHound) | table `wp_th_activity` | accountability; kept as long as the firewall log and at most 25,000 rows, because it has personal data. What matters cannot be pushed out by failed logins or by users with few rights |
| Blocked addresses (max. 1,000) and the end of the live traffic recording | options `towerhound_blocks`, `towerhound_live`, autoloaded | needed on every request without an additional query; `towerhound_live_panel` is the same for the panel |
| Live traffic (path without query string, no body, no cookies) | table `wp_th_traffic` | recorded only while the screen is open; deleted within 48 hours |
| Verified rule bundle | `wp-content/uploads/towerhound/signatures-<random>/` (highest version in `wp_th_store`) | the plugin directory is replaced on every update, so data cannot live there |
| Quarantined files | `wp-content/uploads/towerhound/quarantine-<random>/` | see §8.4 for how they are made non-executable |
| Site key pair, `site_id`, license state (key prefix only) | table `wp_th_store` | not an option, because an administrator can write every option without a password; see §6.2 |

Tables are created with `dbDelta`, versioned with a schema version option, and dropped in `uninstall.php`.

### 4.4 Scan engine

**Constraints on shared hosting** (the design target, not the exception):

- `max_execution_time` often 30 s, sometimes enforced by the web server regardless of PHP settings.
- `memory_limit` 128–256 MB; no `exec()`/`proc_open()`, no `pcntl`; `open_basedir` may be set.
- CPU is metered (CloudLinux LVE); a scan that pegs a core gets the whole account throttled.

**How the engine stays inside them**

1. **Slices.** A scan is a job with stages (`inventory → integrity → packages → signatures → vulnerabilities → report`). Each request processes files until it reaches a time budget (default 20 s, lowered automatically if
   `max_execution_time` is smaller) or a file budget, saves its cursor and exits. The next slice continues.
2. **Incremental by default.** The file index stores size, mtime, inode and SHA-256. Unchanged files are skipped
   unless the rule bundle changed since the file was last scanned. A full re-hash runs weekly (catches mtime-forging
   malware).
3. **Cheap checks first.** Integrity (one hash comparison per file) runs before pattern matching. Files that match an
   official checksum are never pattern-scanned. A file matches when it equals the site-locale or the en_US
   checksum, also after undoing Windows line endings and a UTF-8 byte order mark. A listed file that cannot be read
   is "could not be verified" (low), never "modified". An unlisted file whose content equals an official file (a
   stray copy, e.g. a name cut short by an archiver) is not reported.
   Plugin and theme files are compared with the WordPress.org release of the installed version, in the site and in
   every WordPress copy below it. This comparison is exact, without the line ending tolerance. A file that cannot be
   confirmed (no such release, not part of it, different, download failed) is pattern-scanned; "could not be
   verified" never counts as clean. A match is stored with the file as a tag of type, directory, version and
   TowerHound version, so an update of either makes the scanner compare again. Directories in uploads are
   not compared, because PHP there is reported for its location.
4. **Pattern matching with prefilters.** Each signature carries one or more literal "anchors". The engine runs
   `strpos`/`stripos` for the anchors first and runs the PCRE pattern only when an anchor is present. Hash signatures
   (whole-file SHA-256 of known malware) are a set lookup. `pcre.backtrack_limit` is capped per match and a regex
   error is reported for the file ("could not be checked completely") instead of stopping the scan; it never closes
   an earlier finding. Signatures that describe a function call
   (`"scope": "code"`) run against a tokenized view of the PHP file in which comments, docblocks and the text of
   string literals are blanked out; array keys and strings passed to code-running constructs stay visible. This
   keeps documentation and the rule files of other security plugins from being reported as live code. Payload
   signatures (encoded blobs, web shell markers, hex escapes) keep matching the raw bytes. There are deliberately
   no path exceptions for `vendor/` or for other security plugins: attackers drop files into exactly those places,
   and development packages can be dangerous when exposed (the PHPUnit `eval-stdin.php` case).
5. **Bounded reads.** Files are hashed with `hash_file()` (streamed). Pattern matching reads at most 2 MB per file
   (configurable); bigger PHP files are reported as "too large to scan" instead of silently skipped. Media files are
   pattern-scanned only if they contain a PHP open tag in their first and last 8 KB or have a double extension.
6. **CPU duty cycle.** "Low resource mode" (default on shared hosting detection, user-switchable) inserts short
   `usleep()` pauses so a slice uses at most ~50 % of one core over time.
7. **Never on visitor requests.** Slices run only in WP-Cron, loopback, WP-CLI or admin contexts.
8. **One scan at a time.** A lock row in `wp_th_scans` with an expiry (atomic `INSERT … ON DUPLICATE KEY` /
   `UPDATE … WHERE lock_expires < NOW()`), so a crashed slice does not block scans forever.

**What PHP signature scanning cannot do**, written down so we do not promise it: it cannot see files outside
`open_basedir`/the WordPress tree, cannot scan the database deeply in v1 (v1 checks only well-known spots:
`siteurl`/`home`, admin users created recently, `wp_options` entries with `<script` or `eval(`), cannot unpack
encrypted/obfuscated payloads beyond a few common layers (base64, gzinflate, str_rot13, hex), and is slower than
server-side malware scanners. Where the server agent is installed, it covers the server-level gaps (§6.6).

### 4.5 Scheduling: is WP-Cron enough?

**As a trigger, yes. As an executor, no.** WP-Cron only runs when someone visits the site, is often disabled
(`DISABLE_WP_CRON`) on managed hosts, and runs inside a visitor's request on some setups.

Chosen approach, in order of preference at runtime:

1. **System cron / WP-CLI** if the user or host configured it (`wp towerhound scan` or the documented
   `wp-cron.php` cron line). Detected and shown as "best" in the UI.
2. **Loopback chaining:** WP-Cron starts the job; each slice ends by firing a non-blocking `wp_remote_post()` to the
   site's own REST route with a one-time token (random 32 bytes, stored hashed, 2-minute TTL, single use) that
   starts the next slice. This is the pattern Wordfence and WordPress core's Site Health use; it gives fast scans on
   most hosts.
3. **Admin fallback:** if loopback requests fail (Site Health's loopback test or our own probe), slices run through
   an AJAX/REST poll while a TowerHound admin screen is open, and through WP-Cron otherwise. The UI says so and
   recommends option 1.

No Action Scheduler dependency: it would add a large library for a single job type, and it has the same WP-Cron
trigger problem.

## 5. Threat data

### 5.1 Data types and sources

| Data | Source | Notes |
|---|---|---|
| Core file checksums | `api.wordpress.org/core/checksums/1.0` | official; no TowerHound involvement; cached per WordPress version + locale |
| WordPress.org plugin checksums | `downloads.wordpress.org/plugin-checksums/<slug>/<version>.json` | official (MD5 + SHA-256 per file). Premium/custom plugins and themes have no official checksums (see below). |
| Theme originals | WordPress.org theme zip for the installed version | no checksum API for themes; the zip (50 MB at most) is downloaded, hashed in a slice and deleted. Needs the PHP zip extension; without it themes are pattern-scanned |
| Malware signatures | **TowerHound rule bundle** (§5.2) | ours; seed set per Q4 (§9) |
| Vulnerability data | **Wordfence Intelligence vulnerability feed** (Q3), normalized and redistributed through the TowerHound rule bundle | an API key already exists |
| Non-WordPress.org plugins/themes | "known good hash" list built from what paid sites report (hash only, §6.4) | later; v1 treats them as "no reference, pattern scan only" |

**Vulnerability data (decision Q3): start with the Wordfence Intelligence feed.** It is the easiest option: an API
key already exists and the feed has broad WordPress coverage.

> Built in 0.13.0, with these differences from the plan below: the list is a download of its own (`GET /site/v1/vulnerabilities`,
> `docs/site-protocol.md` §15 of the API) and not part of the signed rule bundle; free and paid sites get the same list at
> the same time; every site compares it locally and reports only what is vulnerable, so no site sends the
> list of its plugins and themes. The terms are settled: each record carries a license that allows redistribution with a link to
> the record, the copyright notice and the license text.

- The API key stays on the API server (`.env`); it never reaches the plugin or the repository. The API pulls the
  feed on a schedule and normalizes it into our own schema (`slug`, `type`, `affected` version ranges, `fixed_in`,
  `severity`, `cvss`, `references`, `source`), so the source can be swapped or combined (Patchstack, WPScan,
  CVE/NVD) without a plugin release.
- **Before launch, the feed's terms of use must be checked** for redistribution to paying customers and attribution
  (N5). Whatever attribution the terms require is shown in the plugin's vulnerability view and in the panel.
- Depending on a competitor's feed is a business risk; the normalized schema keeps the exit open.

### 5.2 Rule bundle format and distribution

> Built in 0.8.0. This section is the plan from before; where it differs, the
> [README](../README.md#where-signatures-come-from) describes what the plugin does. The main differences: the package
> itself is signed instead of a manifest, it comes with the answer instead of from a CDN, both channels are asked daily
> and the hint about a new package is in the answer to `sync`.

- One JSON bundle per channel (`free`, `realtime`), gzip-compressed, stored as static files on
  `rules.towerhound.com` (CDN). Bundles are not publicly listed: the plugin calls
  `GET api.towerhound.com/site/v1/rules` with a signed site request (§6) and receives the current manifest plus a
  short-lived CDN URL for its channel. Downloads stay cheap (served by the CDN) while every download belongs to a
  registered key (Q9).
- Manifest: `{serial, created_at, channel, bundle_sha256, bundle_size, min_plugin_version}` signed with Ed25519,
  same construction as the agent release manifest (`"towerhound-rules-v1\n" || manifest`).
- The plugin embeds **two** public keys (primary + backup), same rule as architecture §4 #5, and verifies with
  `sodium_crypto_sign_verify_detached()`. On hosts without `ext-sodium` the fallback order of §4.2 applies.
- Unsigned, wrongly signed, older-serial or too-big bundles are rejected; the previous verified bundle stays in use.
- **Rules are data only**: patterns, hashes, version ranges and text. They are never PHP code and never `eval`'d
  (WordPress.org forbids executing remote code, and it would turn the rule channel into a remote-code channel).
- Update cadence: free channel checks daily; real-time channel every hour plus a "new rules available" hint in the
  `status`/`report` responses.
- Rule signing key (decision Q6): a separate rule-signing key on the isolated signing service (architecture §4 #3).
  Rules change daily, so a fully offline key is impractical; the offline release key can revoke the rule key.

### 5.3 Free vs real-time

The API builds the free bundle from the same rule set, including only rules whose `published_at` is older than
the free delay (30 days for malware signatures, decision Q2; for vulnerability data, the period allowed by the
feed's terms, N5). Real-time bundles contain
everything. Both channels use the same format and code path; only the source differs. A site whose paid key
expires falls back to the free channel at the next update, it does not lose already downloaded rules.

## 6. Registration and connection to TowerHound

> Built in 0.7.0. This section is the plan from before; where it differs, the
> [README](../README.md#connection-to-towerhound) describes what the plugin does. The main differences: one `sync`
> request replaces `report` and `commands/next`, the terms are accepted with the form, more actions exist in the panel
> (ignore, replace, addresses, lockouts), `TOWERHOUND_SITE_KEY` and signature downloads are not part of 0.7.0.

### 6.1 Principles

- **Every site is registered with a key** (decision Q9). Login protection works before registration, because it
  needs no data and protects the site from the first minute; scanning starts once the key is active.
- **Outbound only.** The plugin connects to `api.towerhound.com`; TowerHound never needs an inbound connection to
  the site, and the plugin registers no unauthenticated REST route that accepts data or commands from outside.
- **Same cryptography as the agent.** Ed25519 key pair per site, signed requests, signed commands. Server-side
  verification code in `towerhound_api` is shared; the site protocol gets its own prefix so a site signature can
  never be replayed as an agent signature.
- **The license key registers, the site key authenticates.** The license key is only used to register a site; every
  later request is signed with the site's own key. A leaked license key therefore cannot impersonate an existing
  site, and a leaked site key affects one site only.

### 6.2 Registration flow and identity

On first activation the plugin generates the site key pair (`sodium_crypto_sign_keypair()`) and shows the
registration screen with two options.

**A. Free key with an e-mail address** (Wordfence-style)

1. The admin enters an e-mail address and accepts the terms and privacy notice (an optional, unchecked
   product-news checkbox is separate). The plugin calls `POST /site/v1/register` with
   `{email, site_url, public_key, wp_version, php_version, plugin_version, consent}`.
2. The API creates the account for that e-mail (or reuses it), issues the account's free license key, creates the
   `sites` row in state `pending_verification`, and sends a verification e-mail. The e-mail also contains the key,
   so the same key can be used on other sites.
3. When the link is clicked, the site becomes `active`. The plugin learns this from `GET /site/v1/status` (polled
   every 30 s while the registration screen is open, otherwise hourly by WP-Cron) and starts the baseline scan.
4. The verification e-mail also lets the user set a password for `app.towerhound.com`, where the key and its sites
   are managed.

**B. Existing key** (free or paid)

1. The admin pastes the key; the plugin calls `POST /site/v1/register` with `{license_key, site_url, public_key, …}`.
2. The API checks the key and, for paid keys, the free seats; the site becomes `active` at once (the key's owner has
   already verified the e-mail address).

**After registration**

- Every request is signed with the canonical string of `agent-protocol.md` §3.2, prefix `TH-SITE-REQ-V1` and
  `site_id` instead of `agent_id`; same headers, ±300 s clock skew, nonce cache. The response carries
  `entitlements`.
- The plugin stores only the key prefix (for display), not the full license key: a database dump of the site does
  not leak a reusable key.
- **Upgrading:** pasting a paid key calls `POST /site/v1/license`; the site moves to the paid key's seat without
  re-registering. When a paid key expires, the site drops to the free channel of the account.
- **Removing a site:** from the panel (frees the seat, the site gets `401 revoked` and shows the registration
  screen again) or from the plugin (deactivation keeps the registration; uninstall calls `POST /site/v1/deregister`).
- **Copied and moved sites:** copying a site's files and database to another address (a migration, a backup
  restored elsewhere, a test copy) also copies the site key. The site reports `home_url` with every request; when it
  differs from the registered URL, the API marks the site and the plugin asks the admin "This looks like a copy of
  <url>. Register it as a new site, or is this the same site at a new address?" "New site" registers it with its
  own seat; "moved" updates the URL. Until answered, the copy gets the free channel only, so two installs never
  share one paid seat. There is no separate staging handling (N6).

**Private key storage.** The site key lives in the database (option, not autoloaded). An attacker with database read
access can impersonate that one site towards TowerHound, which allows fake reports for that site but nothing else
(the key cannot issue commands, see §6.5). Optional hardening: define `TOWERHOUND_SITE_KEY` in `wp-config.php` and
the plugin uses it instead of the database copy.

**Accounts on the API side.** An e-mail address is a user in the existing `/app` panel. Each user gets a personal
organization on first registration; WordPress licenses and sites belong to the organization, so teams and agencies
work the same way as for servers.

### 6.3 Endpoints (to be specified in `site-protocol.md`, next issue)

| Endpoint | Purpose | Who | Frequency |
|---|---|---|---|
| `POST /site/v1/register` | register with e-mail (free key) or with an existing key | all | once |
| `GET /site/v1/status` | registration state, entitlements, rules hint | all | hourly; 30 s during registration |
| `POST /site/v1/license` | change the key of a registered site | all | on demand |
| `GET /site/v1/rules` | manifest + short-lived CDN URL for the site's channel (§5.2) | all | daily |
| `POST /site/v1/report` | inventory + scan summary + new/changed findings (idempotent by `scan_id`) | paid | after each scan; heartbeat every 6 h |
| `GET /site/v1/commands/next` (v1.1) | pull signed commands | paid | every 5 min via WP-Cron |
| `POST /site/v1/commands/{id}/result` (v1.1) | command result | paid | per command |
| `POST /site/v1/deregister` | free the seat on uninstall | all | once |

These are added to the existing Laravel app under `api.towerhound.com`, next to `/agent/v1`, with their own rate
limits. `register` is additionally limited per IP and per e-mail address and is the only unsigned-by-site call
besides the e-mail verification link.

### 6.4 What is sent and what is not

| Sent by every registered site | Additionally sent by paid sites | Never sent |
|---|---|---|
| E-mail address (at registration), consent record (terms version, time) | — | File contents (exception: a single flagged file the user explicitly submits for analysis, v2) |
| Site URL, WordPress/PHP versions, plugin version, multisite flag | Findings: path relative to `ABSPATH`, finding type, signature ID, SHA-256, size, mtime, severity, status | The matched code excerpt (it can contain credentials); only line number and signature ID |
| Last scan time and finding counts by severity (no paths); WordPress, plugins and themes in a version with a known vulnerability: name, slug, version, active flag, records (since 0.15.0, for the panel) | — | Database contents, posts, options, `wp-config.php` |
| | Login protection counters (failed attempts, lockouts per day) | WordPress user names, e-mail addresses of site users, the user list |
| | Audit events of TowerHound actions, with the WordPress user ID only | Visitor and attacker IPs (exceptions: requests while someone has the live traffic open in the panel, deleted within 48 hours; since 0.20.0, only if an administrator agreed, blocked attackers for the public statistics, see below) |
| | | The activity log of the site and who is logged in (since 0.22.0) |
| | | The recommendations (since 0.24.0) |
| | | Passwords, salts, API keys, cookies, the full license key after registration |

Every site matches vulnerabilities locally against the downloaded list, so its plugin inventory stays on the site; only what
is vulnerable and not ignored is reported. Everything in the first column is listed in `readme.txt` under "External services" and on the registration
screen before the admin submits.

**Attack statistics (since 0.20.0, `Connect\AttackReports`).** Opt-in, on every plan. The choice is the setting `attack_statistics`:
empty (nobody decided), `on` or `off`. The connect forms ask with a box that is not ticked; a connected site shows a question on the
WordPress dashboard, the plugins page and our own dashboard until somebody answers, and only while the service says that it collects
the numbers (`settings.attack_statistics` in the answer to a report, which is not signed and can only stop the reports). Every sync
sends the hours that are over: rows of the firewall log that were refused (`log_only = 0`) by a rule or are a login lockout, grouped by
address (IPv6: /64) and category. Not what was blocked before the choice, not older than 24 hours. A rule whose ID names a CVE
(`exploit.cve-2026-12345`) is reported for that vulnerability; a general rule never is. Ending the connection forgets the choice.

GDPR/KVKK: collecting the e-mail address makes TowerHound a controller for account data and a processor for paid
sites' scan data. Registration stores the consent record; a privacy page and DPA template are needed before public
launch (legal work, not this repository).

### 6.5 Remote commands (v1.1, paid)

- Pull only: WP-Cron polls `commands/next` every 5 minutes; delay of a remote action is up to one poll interval
  (acceptable; same reasoning as architecture §3.1).
- Command envelope identical to the agent's (`agent-protocol.md` §6.1), signed by the TowerHound command key that the
  plugin embeds; checks: signature, `site_id`, expiry, single-use ID, allowlist, local policy.
- Allowlist: `scan.start`, `scan.stop`, `finding.quarantine`, `finding.restore`, `rules.update`; v1.1 adds
  `file.repair`. Never "run code", "write file", "change option" or "install plugin".
- Local kill switch, same idea as `policy.toml`: setting "Remote actions: allowed / monitor only", plus the constant
  `define( 'TOWERHOUND_MONITOR_ONLY', true );` in `wp-config.php` which the UI and the API cannot override. Default:
  user-initiated destructive actions allowed, matching the server product's decision 2 (decision Q7).

### 6.6 Relationship to the server agent

The server product and the plugin are sold separately (§3), but both live in the same TowerHound account. When a
paid site runs on a server that has the TowerHound agent in the same organization, the panel links them by
document root (the plugin reports `ABSPATH`; the agent reports document roots), shows both findings for the site and
de-duplicates by path + SHA-256. In v1 the two scan independently.

## 7. WordPress.org compliance and distribution

**Distribution decision (proposal): WordPress.org directory as the only channel for the plugin code.**

> Changed in 0.14.0: the full version is distributed from towerhound.com and updates itself from there (README, "How the
> plugin is updated"). The directory build is a separate, smaller one without that code.

- Reach and trust: most users install security plugins from the directory; automatic updates come for free.
- A plugin hosted on WordPress.org may not update itself from another server, so a parallel own update channel for
  the same plugin is not possible. Betas are published as GitHub release zips for testers.
- No separate paid add-on plugin: paid value stays server-side (§3), so the directory build is the only build.

Guidelines that shape the design (from the WordPress.org plugin guidelines and our previous directory reviews):

| Guideline | Effect on this plugin |
|---|---|
| GPLv2-or-later, all bundled code GPL-compatible | plugin licensed GPLv2+; the only bundled library is the `sodium_compat` fallback (ISC) |
| No trialware / locked features (guideline 5); SaaS is allowed (guideline 6) | all code free; paid value = rule feed, panel, alerts, remote actions. The free key requirement is a service registration (as in Wordfence), documented in the readme, and costs nothing |
| No tracking without consent (guideline 7) | nothing is sent before the admin submits the registration screen, which lists what is sent (§6.4); "External services" section in readme |
| No remote code execution / externally loaded executable code (guideline 8) | rules are signed data, never code; admin JS/CSS bundled locally |
| Human-readable code | no minified-only PHP; built JS ships with source in the repo |
| No admin hijacking (nags, dashboard-wide ads) | notices only on TowerHound screens, except one dismissible activation notice and real security alerts |
| Trademarks / naming | decision Q5: name **TowerHound**, slug and text domain **`towerhound`**; no "WP"/"WordPress" in name or slug. The slug is free today and permanent once approved |
| Security: sanitize, validate, escape, nonces, capabilities, prepared SQL | enforced by PHPCS `WordPress-Extra` + `WordPress.Security`, Plugin Check (PCP) in CI |

Release process: GitHub Actions builds the zip (`.distignore`), runs PHPCS, PHPStan, PHPUnit and Plugin Check;
deployment to SVN is a manual approval step. WordPress.org committer accounts use 2FA and the directory's
release confirmation feature is enabled, so a leaked SVN password alone cannot ship a release.

A first directory review typically takes several weeks and more than one round; the submission should happen as soon as
a functional v1 candidate exists, because the slug is only reserved after approval.

**WordPress.org account.** Not opened yet. It should be a TowerHound account (username such as `towerhound`; the
username can never be changed later, the display name can), with 2FA, opened before the submission so that
`Contributors:` in `readme.txt` can name it.

## 8. Security model of the plugin itself

### 8.1 Threats we design against

1. An anonymous attacker uses a bug in TowerHound to take over the site (worst case for a security plugin).
2. A low-privileged user (subscriber, author) uses TowerHound endpoints to read findings, file paths or trigger
   destructive actions.
3. A compromised TowerHound API or rule server pushes something harmful to every site.
4. The plugin locks the legitimate admin out (lockout, 2FA) or breaks the site (quarantine of a needed file).
5. Malware on the site tampers with TowerHound (disables it, edits its rules, hides findings).

### 8.2 Controls

| # | Control | Against |
|---|---|---|
| 1 | **Minimal unauthenticated surface.** Only login hooks and the loopback slice route (one-time token, hashed, 2-min TTL, `hash_equals`) are reachable without login. No unauthenticated route reads or writes data. | 1 |
| 2 | **Capability + nonce on everything.** Custom capability `manage_towerhound` mapped to `manage_options` (`manage_network_options` on multisite); every REST route has a `permission_callback`; every form/AJAX action checks a nonce. | 2 |
| 3 | **Password confirmation for destructive actions** (quarantine, delete, restore, removing the license key, turning protections off): the user re-enters their password, valid for 15 minutes. The page for the time after an attack asks every time. | 2, stolen session |
| 4 | **No dangerous primitives**: no `eval`, `assert` with strings, `create_function`, `exec`/`shell_exec`/`system`, `unserialize` on external data (JSON only), no `include` of paths built from data. Enforced by a CI grep + PHPCS rule. | 1, 3 |
| 5 | **Path safety**: every file action resolves `realpath()` and must stay under `ABSPATH`/`WP_CONTENT_DIR`; symlinks out of the tree are not followed; quarantine restore only from the quarantine directory to the recorded original path. | 1, 2 |
| 6 | **Signed rules and commands, embedded public keys, two-key rotation**; rules are data only; the API cannot send code. | 3 |
| 7 | **Output escaping of everything a scan touches.** File names, paths and matched data are attacker-controlled; they are always escaped (`esc_html`) and never rendered as HTML, in wp-admin and in e-mails. | 1 (stored XSS via malicious file name) |
| 8 | **Lockout safety**: lockouts are temporary with backoff; the current admin's IP is never locked by its own failed attempts on other usernames without warning; recovery via `define( 'TOWERHOUND_DISABLE_LOGIN_GUARD', true );`. Client IP comes from `REMOTE_ADDR` unless the admin selects a proxy header and a known proxy sent the request (private network, `TOWERHOUND_PROXIES`, or Cloudflare for its own header); `CF-Connecting-IP` counts only when it is selected, or when the request comes from an address of Cloudflare and the DNS records of the site point there; `X-Forwarded-For` is read from the right — never blindly from `X-Forwarded-For`, which would let attackers rotate IPs or lock others out. | 4 |
| 8a | **Two-factor login cannot be skipped or locked shut**: a session without the second step counts as logged out everywhere, whichever plugin made it; XML-RPC and REST refuse the password; codes work once and guessing is limited by address and by account. An administrator cannot require it for a role of their own before they have it; recovery via backup code, another administrator, WP-CLI or `define( 'TOWERHOUND_DISABLE_TWO_FACTOR', true );`. | 4, stolen password |
| 9 | **No automatic destructive action**; quarantine keeps the file restorable; repair (v1.1) backs up the replaced file. | 4 |
| 10 | **Self-integrity**: TowerHound verifies its own files against the WordPress.org plugin checksums at each scan and reports tampering as critical; rule bundle hash is stored and re-verified before use; deactivation by another plugin or file change is logged and, for paid sites, reported. | 5 |
| 11 | **Data minimization and retention**: login events 30 days, findings and scans 90 days locally (configurable), activity log as long as the firewall log (30 days); `uninstall.php` removes everything unless "keep data on uninstall" is set. | privacy |
| 12 | **Registration abuse**: `register` rate-limited per IP and e-mail, e-mail verification before a free key activates, disposable-domain check, seats enforced server-side; the full license key is not stored in the site after registration. | key theft, mass sign-ups |
| 13 | **Development**: PHPStan (level ≥ 6), PHPCS WordPress-Extra, Plugin Check, PHPUnit on the §4.2 matrix (WordPress 4.7 + PHP 7.3 up to latest), a security review before each release, `SECURITY.md` with a disclosure address. | all |

### 8.3 Malware fixtures in a public repository

Tests need malware samples, but a public GitHub repository with live web shells gets flagged and is a hazard. Fixtures
are stored **defanged**: base64-encoded inside `.txt` files, decoded only in memory by the test suite, plus
synthetic samples that match test-only signatures (EICAR-style). Real samples never go into the repository.

### 8.4 Quarantine on shared hosting

Quarantined files live under `uploads/`, which is web-accessible and may execute PHP on a badly configured server.
Therefore a quarantined file is stored as base64 inside a `.quarantine` file (not valid PHP, no PHP extension) in a
directory with a random name, an `index.php` and a deny-all `.htaccess`. The original path, hash, permissions and
the finding ID are kept in the database for restore. `README.md` ("How a file is changed") describes the implementation,
including the check of the site and how a change is undone.

## 9. Decisions and remaining questions

### 9.1 Decision log (owner, 12 Dec 2026)

| # | Question | Decision | Where |
|---|---|---|---|
| Q1 | Part of the server plan or separate? | **Separate**, per WordPress install, in **site packs: 1, 5, 10+** | §3 |
| Q2 | Free tier and delay | **Free plan approved**; 30-day delay for malware signatures | §3, §5.3 |
| Q3 | Vulnerability data source | **Start with the easiest: Wordfence Intelligence** (owner already has a key) | §5.1 |
| Q4 | Seed malware signatures | **As recommended**: own set + hashes from a third-party open signature set if the licence allows; fleet findings feed new hash signatures | §5.1 |
| Q5 | Plugin name | **TowerHound**, slug `towerhound`; WordPress.org account not opened yet | §7 |
| Q6 | Rule-signing key | **As recommended**: separate key on the signing service, revocable by the offline release key | §5.2 |
| Q7 | Remote destructive actions default | **As recommended**: allowed, `TOWERHOUND_MONITOR_ONLY` override | §6.5 |
| Q8 | Minimum WordPress / PHP | Proposal 6.5/7.4 **lowered**, because customers still run WordPress 4.x: **WordPress 4.7** (PHP floor set in N4) | §4.2 |
| Q9 | Free account? | **Yes, mandatory**: free key issued against an e-mail address, every site is bound to a key (Wordfence model) | §3, §6.2 |

Second round (owner, 12 Dec 2026):

| # | Question | Decision | Where |
|---|---|---|---|
| N1 | Sites per free key | **Unlimited** | §3 |
| N2 | Packs differ in features or only in seats? | **Only in seats** | §3 |
| N3 | Billing terms | **Monthly** base price; **yearly** optional with 60 % off the first year and 30 % off every renewal; amounts worked out separately | §3 |
| N4 | Minimum PHP | **PHP 7.3** (customers run 7.3–7.4) | §4.2 |
| N5 | Wordfence Intelligence terms | **Owner reviews** the terms | §5.1 |
| N6 | Staging copies | **No staging handling**; a copy at another URL is a new site | §3, §6.2 |

### 9.2 Remaining questions

| # | Question | Needed before |
|---|---|---|
| N3a | Price amounts: 1-site pack, 5-site pack, per-site price from 10 (monthly list prices; yearly follows the N3 rule) | billing issue (§10 step 12) |
| N5 | Result of the Wordfence Intelligence terms review (redistribution to paying customers, attribution, delay for the free plan) | public launch (§10 step 8) |

## 10. Proposed work breakdown (next issues)

Order matters; items in the same step can run in parallel.

1. **Plugin skeleton + CI** (`towerhound_wp`): bootstrap, autoloader, compatibility layer for WordPress 4.7,
   settings, tables (`dbDelta` + schema version), uninstall, admin menu shell, i18n, `readme.txt` draft, GitHub
   Actions (PHPCS, PHPStan, PHPUnit via wp-env on the §4.2 matrix, Plugin Check, release zip with `.distignore`).
2. **Job runner + WP-CLI**: slices, cursor, lock, loopback chaining with one-time token, admin fallback, cron
   detection, `wp towerhound scan`.
3. **Accounts, license keys and site registration on the API side** (`towerhound_api`): `wp_licenses`
   (key hash, prefix, plan, seats), `sites`, e-mail registration + verification, `site-protocol.md` + OpenAPI next
   to `agent-protocol.md`, `register`/`status`/`license`/`deregister` endpoints, panel screens for keys and sites.
   *(parallel with 1–2)*
4. **Plugin registration screen + connector**: site key, both registration paths, status polling, signed requests,
   clone detection. *(after 1 and 3)*
5. **Integrity scanner**: file walker + index, core and WordPress.org plugin checksums, unknown files in core
   directories, PHP in uploads, self-integrity. *(after 2)*
6. **Rule store + signature engine**: bundle format and verification (sodium with fallback), anchors + PCRE + hash
   sets, defanged fixtures, seed signature set. *(after 2; parallel with 5)*
7. **Rule pipeline on the API side**: rule tables, admin screens to manage signatures, free (30-day delayed) and
   real-time bundle builder, signing service integration, publish to `rules.towerhound.com`, `GET /site/v1/rules`
   with short-lived URLs. *(parallel with 5–6)*
8. **Vulnerability data**: Wordfence Intelligence import + normalization (API side, key in `.env`), matching in the
   plugin. *(after 7; N5 before launch)*
9. **Login guard**: rate limit, lockout, XML-RPC, enumeration, trusted proxy setting, recovery constant.
   *(independent, after 1)*
10. **Findings UI, quarantine/restore, hardening checks, notifications**, password confirmation for destructive
    actions. *(after 5–6)*
11. **Paid reporting**: `POST /site/v1/report`, panel screens for WordPress sites (findings, history, alerts).
    *(after 4 and 10)*
12. **Billing for WordPress packs**: Polar products (1 / 5 packs, per-site price from 10), monthly and yearly
    prices with the first-year discount (§3), seats, upgrade flow, modal checkout. *(needs N3a)*
13. **WordPress.org submission**: open the TowerHound account (owner), assets, readme with external services and the
    registration requirement, Plugin Check clean, review rounds. *(when 1–11 form a v1 candidate)*
14. **v1.1**: site command channel (pull, signed, allowlist, kill switch), file repair, TOTP 2FA with recovery codes.
15. **v2**: WAF plugin mode, then extended mode; IP reputation feed from opt-in attack data.

Infrastructure: `rules.towerhound.com` static hosting/CDN with signed URLs, signing service user for the rule key,
rate limits for `/site/v1` on the API server, transactional e-mail for registration (the existing
TowerHound sender).
