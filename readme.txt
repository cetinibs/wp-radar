=== CK Radar Security ===
Contributors: cetinpim
Tags: security, firewall, malware, ai agent, brute force
Requires at least: 5.0
Tested up to: 7.2
Requires PHP: 7.0
Stable tag: 3.1.0
License: GPLv2 or later
License URI: https://www.gnu.org/licenses/gpl-2.0.html

WordPress security: login protection, AI agent firewall, distributed-attack defense, virtual patches, file integrity, and SEO-spam cleanup.

== Description ==

CK Radar Security stops intrusion attempts across multiple layers:

* **AI agent firewall** — An agent connected with an application password normally receives every permission of that user. This module limits it to content work: agents cannot create users, change settings, install plugins, edit the theme or menus, or issue new application passwords, over REST, batch requests, XML-RPC, the Abilities API, or MCP. Three policies (monitor, protected, read-only), write and delete brakes per agent (120 writes and 20 deletes in 10 minutes), and an audit trail. Prompts sent through the WordPress AI client are stopped if they contain secrets such as wp-config keys, and prompts triggered by visitors are rate limited.
* **Distributed-attack (swarm) protection** — Counts attacks per IP, per network block, and for the whole site. A network block that attacks the login page loses access to the login page only. When many addresses attack together, the login form asks the browser for a small proof-of-work calculation; there is no image puzzle and no external service.
* **Behavior analysis** — Every 10 minutes, compares requests with the normal traffic of the same site: probing for sensitive files, exploit attempts, failed logins, rejected API requests, and requests for missing pages. Also links these steps when they come from the same source, for example probing followed by exploit attempts and password guessing. When it can describe an attack without using an IP address, it proposes a temporary rule and first replays it against the traffic recorded in the last 7 days; a rule that would have touched normal visitors is not proposed. Nothing is blocked until an administrator clicks "Uygula" (Apply), and an applied rule ends after 24 hours. Blocking rules are proposed only after 3 days of learning. Pages served from a cache are not seen by the plugin, so they are missing from this comparison.
* **Virtual patches** — Repeats the fix for known, exploited vulnerabilities on sites that have not been updated yet: CVE-2026-63030 (REST batch), CVE-2026-60137 (author__not_in SQL injection), CVE-2026-64638 (login error HTML injection), plus role restrictions on file actions of Slider Revolution and Betheme. This buys time; it does not replace the update.
* **Version check** — Checks once a day whether the installed WordPress version is marked insecure by WordPress.org.
* **AI crawlers (optional)** — Blocks or lists AI training bots in robots.txt. OFF by default because it affects how visible your content is in AI products.
* **Login protection (brute-force)** — IP-based rate limiting and temporary lockout against automated password attempts via wp-login.php / XML-RPC. After a configurable number of failed attempts the IP is blocked, and a generic error message that does not leak usernames is shown.
* **Hardening** — Security HTTP headers (X-Frame-Options, X-Content-Type-Options, Referrer-Policy, Permissions-Policy, optional HSTS), WordPress version/generator hiding, directory-listing disable, and protection of sensitive files (wp-config.php, .htaccess, debug.log, readme).
* **Core file integrity** — Compares core files against the official WordPress.org checksums to detect modified / injected core files.
* **User protection** — Blocks creation of new administrator accounts, role escalation, and hidden admin injection via profile updates outside a "trusted administrators" list captured at activation. Detects fake admins inserted directly into the database via a daily scan.
* **File protection** — Rejects PHP/shell and double-extension files during media upload, scans the uploads folder for web shells, and detects unexpected PHP files dropped in the web root and changes to critical files (wp-config.php, .htaccess, index.php). Disables PHP execution inside uploads via .htaccess. Disables the in-dashboard file editor.
* **Root-folder protection** — Detects unauthorized root folders that WordPress did not physically create (SEO-spam doorway folders such as category, tag, 2024, portfolio) on an hourly scan, on admin login, and at activation. It scans folder contents FIRST. A PHP file that executes request data is moved to a quarantine folder that is closed to the web; a whole folder is moved only when most of its pages are spam. Nothing is deleted. Obfuscated code (which can also be a commercial license check), folders without evidence, and folders that contain another WordPress site are only reported. During the first 24 hours after activation or an upgrade to 3.0.0, root folders are only reported. Legitimate custom folders are protected via an "allowed root folders" list.
* **WordPress structure protection** — Verifies the integrity of core directories (wp-admin, wp-includes, wp-content) and reports missing/broken structure.
* **Malicious link protection** — On the front end (content, excerpt, comments, widgets) it cleans, at render time, links containing spam keywords, hidden links (display:none), or links to blacklisted domains, while preserving the visible text. This hides links already injected into the database from visitors.
* **Content protection** — Blocks porn, gambling/betting, illegal-gaming, and SEO-spam links injected into posts, comments, and site options; catches hidden (display:none) link injections. To reduce false positives, keywords are matched on Unicode word boundaries, and words that also appear in ordinary text (such as "escort" or "slot") are not enough on their own. Auto-blocking requires strong evidence AND a link.
* **Exploit protection** — Blocks path traversal, LFI/RFI wrappers (php://, data://, etc.), SQLi, XSS, and web-shell request signatures; stops known attack/scanning tools (sqlmap, nikto, wpscan, etc.) and empty-user-agent POST bots; trusted administrators are exempt from the firewall to avoid false-positive lockouts. Restricts unauthorized user listing/creation via REST/XML-RPC; stops unauthorized plugin/theme install and updates (wp-cron and WP-CLI auto-updates are unaffected); blocks username enumeration. Disabling XML-RPC is an optional setting.
* **Logging & notifications** — All events are stored in the database; critical events trigger an email to the administrator and an admin-area notice.

== External Services ==

The plugin contacts one external service by default (WordPress.org, item 1). The others are used only when an administrator explicitly enables them.

1. WordPress.org version check — https://api.wordpress.org/
* Purpose: Finds out whether the installed WordPress version is marked insecure. Runs once a day; can be turned off in the settings.
* Data sent: A plain request with a fixed user agent. The site address, installed version, and user data are not sent (the server sees the IP address of your host, as with any request).
* API endpoint: https://api.wordpress.org/core/stable-check/1.0/
* Privacy Policy: https://wordpress.org/about/privacy/

2. VirusTotal — https://www.virustotal.com/
* Purpose: On-demand reputation / malware scanning of a URL or file chosen by the administrator.
* Data sent: Only the URL or the file hash to be scanned; no other data. The API key is supplied by the administrator.
* API endpoint: https://www.virustotal.com/api/v3/
* Terms of Service: https://docs.virustotal.com/docs/terms-of-service
* Privacy Policy: https://support.virustotal.com/hc/en-us/articles/115002168385-Privacy-Policy

3. WPScan — https://wpscan.com/
* Purpose: Compares installed plugin/theme/core versions against the known-vulnerability database (Vulnerability Scan module).
* Data sent: Only the version strings of installed components. The WPScan token is supplied by the administrator.
* API endpoint: https://wpscan.com/api/v3/
* Terms of Service: https://wpscan.com/terms/
* Privacy Policy: https://automattic.com/privacy/

4. Your AI provider, through the WordPress AI Client (WordPress 7.0 or later)
* Purpose: Optional plain-language comment on a behavior analysis finding. OFF by default. It cannot create, change, or apply a rule.
* Data sent: The type of the finding and counts (requests, addresses, paths, browser identities). IP addresses, paths, browser identity texts, the site address, and user data are not included in the prompt.
* When: Once per new finding, at most 10 times a day. Your provider may charge for these requests.
* Service: The provider that you configured in WordPress; its own terms of service and privacy policy apply. The plugin does not include a provider or an API key.

Core file integrity uses WordPress's own get_core_checksums() (api.wordpress.org); that request is handled by WordPress and contains only the core version information.

== Privacy ==

Behavior analysis stores a summary of requests in your own database for 7 days: request type, method, browser identity, and path. The query string is not stored; numbers, email addresses, and token-like parts of the path are masked. The IP address itself is not stored in this summary, only a keyed hash of it, which is still pseudonymous personal data under laws such as the GDPR. Findings, which contain a browser identity and may contain such a hash, are deleted 7 days after they were last seen. This cleanup also runs while behavior analysis is turned off, but not while the plugin is deactivated; uninstalling the plugin deletes all of this data. Normal page views are sampled, not recorded one by one. The separate security event log contains the IP addresses of attackers.

== Installation ==

1. Upload the `ck-radar-security` folder to the `/wp-content/plugins/` directory.
2. Activate the plugin through the "Plugins" menu in WordPress.
3. At activation, all current administrator accounts are stored as "trusted" — therefore activate the plugin only when you are confident your accounts are clean.
4. Configure the modules, the login lockout threshold, and the notification email from the "CK Radar Security" menu.

== Frequently Asked Questions ==

= Does the plugin send data to third parties? =
By default it only downloads a version list from WordPress.org once a day, without sending site data. The VirusTotal and WPScan integrations are opt-in and require an API key/token that you provide yourself. See the "External Services" section for exactly what is sent.

= Does the .htaccess hardening work on Nginx? =
The .htaccess hardening is for Apache. On Nginx, disable PHP execution in the uploads directory from your server configuration instead.

= Will my own AI assistant or automation stop working? =
Reading and content work (posts, pages, media, comments) keep working. Management actions such as changing settings, creating users, installing plugins, or editing the theme are refused for agents. Every client that uses an application password counts as an agent, including the WordPress mobile app, and is limited to 120 writes and 20 deletes in 10 minutes (the write limit is a setting). If an integration needs them, choose the "monitor" policy or adjust the list with the wpgk_ajan_yasak_yetkiler filter.

= What can the agent firewall not see? =
An agent that works inside an administrator's own browser session cannot be told apart from the administrator. Clients that connect through JWT/OAuth plugins are recognized only when they use MCP endpoints or identify themselves as an AI client.

= The root-folder protection moves spam folders to quarantine, but they keep coming back. Why? =
If folders are recreated repeatedly, the real problem is a backdoor/web shell. Review log entries such as "uploads_shell_imza" and "supheli_root_php", clean the suspicious files, change all passwords, and update your plugins/themes. Otherwise the spam folders will keep being recreated.

= Does the content filter affect trusted administrators? =
No. Content from trusted administrators is never blocked, only logged.

== Important Notes ==

* The .htaccess hardening is for Apache. On Nginx, disable PHP execution in the uploads directory from the server configuration.
* The content filter can produce false positives; content from trusted administrators is not blocked, only logged.
* This plugin is defensive; it complements, but does not replace, regular backups and core/plugin updates.
* Root-folder protection automatically quarantines spam folders, BUT if those folders are recreated repeatedly by a backdoor/web shell, the real issue is the backdoor. Inspect log entries, clean suspicious files, change all passwords, and update plugins/themes.

== Changelog ==

= 3.1.0 =
* NEW: Behavior analysis. Compares traffic with the site's own normal every 10 minutes, links multi-stage attacks, and proposes temporary rules that are first replayed against the last 7 days. Rules are applied only after an administrator approves them and end after 24 hours. New admin page: "Davranış Analizi".
* NEW: Alert when an address that probed or attacked the site signs in successfully within an hour.
* NEW: Optional AI comment on findings through the WordPress AI Client. OFF by default; only counts are sent.

= 3.0.0 =
* NEW: AI agent firewall. Least privilege for agents connected with application passwords (REST, batch, XML-RPC, Abilities API, MCP), three policies, write/delete brakes, audit trail, secret detection in outgoing AI prompts, and a limit on prompts triggered by visitors. Notifies the administrator when a new application password is created.
* NEW: Distributed-attack (swarm) protection with per-IP, per-block, and site-wide counting, and a proof-of-work step on the login form while an attack is in progress.
* NEW: Virtual patches for CVE-2026-63030, CVE-2026-60137, and CVE-2026-64638, and role restrictions for Slider Revolution and Betheme file actions (CVE-2026-6692, CVE-2026-6261, CVE-2026-6262). The Slider Revolution and Betheme rules are based on the public advisories and were not tested against the commercial code.
* NEW: Daily WordPress version check without an API key.
* NEW: AI client rules for sensitive pages, hidden AI endpoints in the public REST index, moderation of comments that try to give instructions to AI models, and optional AI training-bot blocking.
* FIX: Privilege escalation through add_role() or a direct write to the capabilities user meta is now reverted; previously only set_role() was watched.
* FIX: SQL injection signatures could be bypassed by writing spaces as "+" or as SQL comments.
* FIX: The REST user-list protection could be bypassed with different letter case or through a batch request.
* FIX: Code injection signatures in deeply nested POST data were not scanned.
* FIX: PHP files inside uploads could be reached through path info (file.php/x) on some Apache setups.
* FIX: 2FA setup no longer accepts the secret from the browser, and disabling 2FA requires a valid code.
* FIX: False positives. Legitimate folders are no longer quarantined for their name or for using base64_decode(), root PHP files are moved only with clear evidence, guard index.php files of form plugins no longer raise alerts, and ordinary words such as "Ford Escort" no longer unpublish content.
* FIX: False "core file changed" alerts on sites installed from the English package and switched to another language. A file must now differ from both official packages. The one-line change that Hostinger's shared-core plan makes to wp-load.php is accepted as well.
* CHANGE: Full xmlrpc.php blocking is skipped while Jetpack is active.
* FIX: Root folders. A folder with one suspicious file is no longer moved as a whole; only the file is moved. Text files no longer count as evidence, and no folder content is moved in the first 24 hours after activation or upgrade.
* FIX: Ordinary searches such as "alarm system (2024)" no longer match the code injection signature.
* FIX: Behind a CDN whose visitor address is not resolved, five failed logins locked the login page for every visitor of the same edge address. The lock now also depends on the username in that case.
* FIX: Rate limiting and automatic IP blocking no longer block a shared CDN address. A client that sends forged proxy headers can avoid these IP blocks; its malicious requests are still refused one by one.
* FIX: X-Forwarded-For is read from the right, and CF-Connecting-IP is accepted only from Cloudflare addresses.
* FIX: The event log stored only the first number of each IP address (for example "45"); it now stores the full address.
* FIX: On multisite, subsites now get their own trusted-administrator list after network activation.
* CHANGE: Clients that use application passwords (including the WordPress mobile app) are limited to 120 writes and 20 deletes in 10 minutes. The write limit is a setting.
* CHANGE: Notification emails are capped at 20 per hour for events that visitors can trigger and 20 per hour for all others. One IP can write at most 100 rows per hour to the event log.
* Integration tests added to the repository (tests/); they are not part of the plugin package.

= 2.9.0 =
* SECURITY HARDENING OF THE PLUGIN ITSELF, following a full audit against the ersinkoc/security-check framework (48 categories; 5 parallel expert passes). Injection (SQLi/XSS/CRLF), code execution (eval/deserialization/LFI), CSRF/nonce coverage, and open redirects came back clean; the fixes below address the real findings.
* IP-spoofing bypass fixed (HIGH). Client IP resolution trusted X-Forwarded-For / CF-Connecting-IP whenever "proxy trust" was on — and it shipped ON by default. An attacker could rotate a forged header to evade brute-force lockout, rate limiting, and behavioral auto-block entirely, or forge a victim's IP to get an innocent visitor (or the admin) blocked. Proxy trust now defaults to OFF, and even when enabled the headers are only honored if REMOTE_ADDR is verified against known Cloudflare edge ranges (extensible via the wpgk_guvenilir_proxyler filter).
* Brute-force counter race condition fixed (HIGH). Login, rate-limit, and behavioral counters used a get_transient -> increment -> set_transient pattern, a read-modify-write race: N concurrent attempts could all read the same value and register as one, letting parallel request bursts blow past the lockout threshold. Counters now use a dedicated table with an atomic MySQL "INSERT ... ON DUPLICATE KEY UPDATE" (with a transient fallback), plus daily pruning of expired rows.
* Destructive-scan safety fixed (HIGH). Recursive folder deletion followed symlinks, so a symlink planted inside a flagged spam folder could make the delete escape and remove files elsewhere on the server. Recursion no longer follows symlinks (links are removed as links), symlinked root entries are skipped entirely, and file quarantine now refuses symlinks so its write-fallback cannot overwrite an unrelated file.
* Data-loss risk removed (HIGH). Malicious root folders were permanently deleted with no backup, and the name-pattern rule matches any 4-digit folder plus names like page/tag/portfolio — a false positive meant irreversible loss of a legitimate folder. Flagged folders are now MOVED to the access-denied quarantine folder instead of deleted: the spam stops being served from the web root, and a mistake is recoverable.
* TOTP replay protection added (MEDIUM). A valid 2FA code could be reused throughout its ~90-second validity window; the last accepted time step is now recorded per user and that step (or earlier) is rejected on reuse.
* Dedicated 2FA brute-force lockout (MEDIUM). Code-entry throttling previously depended on the separate "login protection" toggle; 2FA now enforces its own limit (5 wrong codes -> 15-minute lock per IP+user) regardless of that setting.
* WPScan token no longer written into the page (MEDIUM). The token was rendered into the input's value attribute, readable via View Source/DOM despite type="password". It is now never emitted; leaving the field blank keeps the stored token, and a separate checkbox clears it (matching the VirusTotal key behavior).
* Password-reset flood protection added (MEDIUM). The lostpassword flow bypasses the authenticate chain and was unthrottled, allowing unlimited wp_mail() sends (mailbox bombing). It is now rate limited per IP.
* Missing capability check added (LOW). The root-folder scan/quarantine ran on admin_init for any logged-in user, including subscribers; it now requires manage_options.
* Sensitive-data leak in logs closed (LOW). The full REQUEST_URI including the query string was stored and emailed, which could capture password-reset keys and similar tokens. Only the path is recorded now.
* Path containment tightened (LOW). A request-derived file path used a bare strpos() prefix check, which also matched sibling directories (e.g. /var/www/site vs /var/www/site-backup); the check is now separator-aware.
* Uninstall cleanup completed. TOTP secrets and 2FA user meta, the counters table, the version option, and leftover plugin transients are now removed on uninstall (multisite-aware).
* Upgrade routine added: schema and new setting keys are now applied on version change, not only on activation.

= 2.8.1 =
* False-positive fix: the uploads .htaccess check is now DIRECTION-AWARE. Protective directives that DISABLE PHP — "RemoveHandler .php", "php_flag engine off", "SetHandler none/default-handler" (shipped intentionally by WPForms, WooCommerce, and others) — are no longer flagged as dangerous. Only directives that ENABLE PHP execution (AddHandler/AddType/SetHandler with a PHP handler, "php_flag engine on", auto_prepend/append_file, allow_url_include on) or embedded code/obfuscation still trigger the uploads_htaccess_tehlikeli alert. Comment lines are ignored.
* Noise reduction: an unexpected root .php file WITHOUT a backdoor behavior signature (e.g. a hosting placeholder such as Hostinger's default.php) is now logged as a warning instead of critical, so it no longer sends an email every scan. Files WITH a web-shell signature remain critical and are still auto-quarantined when enabled.

= 2.8.0 =
* Parasite-SEO / gambling-spam ("slot gacor") response — built from a real incident where injected Indonesian gambling products and a hijacked contact link were served on a production site:
* Indonesian gambling (judi) keyword set added to content protection: gacor, maxwin, judi, togel, situs/agen/bandar/daftar/bocoran/pusat slot, rtp slot, gampang jp/menang/pecah, link alternatif, deposit pulsa, taruhan bola, sabung ayam, slot88, toto macau, and more.
* Published-content spam scan now covers ALL public post types (WooCommerce products and other custom types included, not just posts/pages), also inspects the TITLE (a spam title alone is sufficient evidence — doorway pages like "HIBIKIWIN slot gacor" are caught even without links), scans 500 most-recently-modified items, and runs hourly as well as daily.
* Spam auto-unpublish (default ON): content matching the evidence rule (spam keyword + link, hidden link, or spam title) is automatically reverted to draft and logged as yayinda_spam_taslaga_alindi. Trusted-admin content is never touched by the save-time filter.
* Navigation menus are now passed through the malicious-link cleaner at render time — a menu item (e.g. "Contact") whose URL was swapped to a malicious site is stripped while its label is preserved.
* Site-address hijack protection: unauthorized changes to the home / siteurl options (a common redirect-hijack) are blocked and logged as site_adresi_kacirma; only trusted administrators (or WP-CLI) may change them.

= 2.7.0 =
* Active response, upgraded from passive detection. Recurring root-directory backdoors (e.g. default.php) and database-injected rogue administrators previously produced only log/email alerts; they can now be neutralized automatically.
* Root backdoor auto-quarantine (default ON): an unexpected .php file in the site root is now inspected for web-shell BEHAVIOR signatures (code execution, obfuscation, dynamic calls from user input, file upload) rather than the mere "<?php" tag, so legitimate custom files are not touched. A file matching a backdoor signature is moved into a fully access-denied "wp-content/uploads/wpgk-karantina" folder under a non-executable ".txt" name (evidence preserved, execution stopped) and logged as root_php_karantina.
* Rogue administrator auto-neutralization (default OFF, opt-in): the scheduled fake-admin scan can now demote any administrator not on the trusted allowlist to "subscriber" and destroy all of that user's sessions. A safety interlock ensures at least one trusted administrator remains, so it cannot lock out legitimate admins.
* Faster response: the integrity + root-backdoor scan now also runs hourly (previously daily).
* Note: these measures are defense-in-depth. While a web shell with server access remains on the host, malicious accounts and files can be recreated; the underlying backdoor and entry vector must still be removed at the server level.

= 2.6.0 =
* Removed the country/geographic (GeoIP) blocking module entirely. The site is now open to legitimate visitors worldwide; blocking is purely BEHAVIORAL: attack/suspicious request signatures, bad bots, brute-force, rate-limit overflow, and a behavioral automatic IP block triggered by repeated suspicious events. Legitimate overseas visitors and search engines are no longer blocked; only malicious traffic is stopped.

= 2.5.2 =
* Added behavioral automatic IP blocking: if the same IP produces more suspicious events than a configured threshold within a configured window (firewall signature match, bad bot, failed login, rate-limit overflow, etc.), that IP is temporarily blocked. Independent of geography; administrators and the IP allowlist are exempt. Threshold, window, and block duration are configurable (default: 20 events in 60 min -> 60 min block). Triggers a critical log entry and an email.

= 2.5.1 =
* (Legacy) Added an allowlist mode and verified-search-engine exemption (reverse/forward DNS) to the country-blocking module so search engines could keep crawling. Note: the GeoIP module was later removed entirely in 2.6.0.

= 2.5.0 =
* New protection modules (all OFF by default / opt-in):
  - Two-factor authentication (2FA / TOTP): compatible with Google Authenticator and similar apps, fully local (no external service). Enabled per user from the "2FA Setup" page.
  - Login CAPTCHA: a simple math question that requires no external service.
  - Manual IP block/allow lists (CIDR supported): the allowlist bypasses all blocks; the blocklist denies access entirely.
  - Rate limiting: a temporary block when the per-IP request/window threshold is exceeded; administrators and the allowlist are exempt.
  - Vulnerability scanning (WPScan API): compares installed plugin/theme/core versions against known vulnerabilities; requires a token, and logs a critical event + email when a vulnerability is found.

= 2.4.0 =
* Security-review hardening:
  - IP spoofing protection: unconditional trust of `X-Forwarded-For` / `CF-Connecting-IP` headers was removed. A new "proxy/CDN trust" setting controls behavior: when off, only REMOTE_ADDR is used; when on, the first PUBLIC address from CF-Connecting-IP / X-Forwarded-For is used.
  - Firewall bypass fix: the request URI is now multi-decoded (up to 3 times) before signature scanning, so double-encoded path-traversal/LFI payloads such as `..%252f` can no longer slip through.
  - The VirusTotal API key is masked in the admin panel.

= 2.3.3 =
* Fixed false positives in the .htaccess integrity check: common shared-hosting PHP handler directives are no longer flagged on their own; .htaccess is marked critical only for genuine danger (inline PHP/obfuscation, auto_prepend/append injection, or enabling PHP execution on a non-PHP extension).

= 2.3.2 =
* Smart notifications for web-shell scan attempts: requests to a known web-shell filename are always blocked (403), but the notification level depends on whether the file actually exists on the server (warning + no email if absent; critical + email + VirusTotal check if present). Real code injection (e.g. eval($_POST...)) is always treated as critical.

= 2.3.1 =
* False-positive reduction tuned from real-world data (uploads index.php guard files, image/binary signature scanning, bad-bot detection), plus smarter file-integrity checks with a self-refreshing baseline.

= 2.3.0 =
* Added VirusTotal integration (API v3 URL/file reputation, on-demand "Scan with VirusTotal" tool, optional auto-verification of suspicious uploads, 1-hour result caching) and a more user-friendly admin panel (status dashboard, grouped settings).

= 2.2.1 =
* Notification grouping by IP block (/24): a single email per "event type + attacker IP block". Default repeat-notification throttle raised from 10 to 60 minutes.

= 2.2.0 =
* Improved email notifications: multiple recipients, a configurable repeat-notification throttle, a "Send Test Email" button, and a richer notification body (site URL, user ID, event-log link).

= 2.1.1 =
* Fixed uploads-scanner false positives (.htaccess no longer treated as executable unless it re-enables PHP execution; empty index.php guards skipped; images scanned only for a real PHP opening tag).

= 2.1.0 =
* Strengthened XML-RPC hardening (removes pingback.ping and system.multicall, removes the X-Pingback header and RSD link, optional full xmlrpc.php 403). Closed username enumeration via ?author=N and the XML sitemap user listing. Added HSTS preload support.

= 2.0.0 =
* Major rebrand and feature consolidation: login brute-force protection (IP rate limiting, lockout, generic login error), hardening module (security headers, version hiding, directory-listing disable, sensitive-file protection), core file integrity via WordPress.org checksums, and bad-bot / empty-user-agent POST blocking in the firewall.

= 1.3.0 =
* "Scan first, then block" approach: root-folder deletion is evidence-based. Added WordPress structure protection and front-end malicious-link cleaning, plus a "Scan Now" button and a malicious-domain blacklist.

= 1.2.0 =
* Added root-folder protection: detects unauthorized physical folders (SEO-spam doorways) WordPress did not create and optionally deletes them, with a panel-managed "allowed root folders" list; deletion happens only in direct subfolders of ABSPATH while protecting core and hidden system folders.

= 1.1.0 =
* Targeted PHP 7.0+. Rewrote the content filter (Unicode word-boundary matching, "keyword + link" blocking) to greatly reduce false positives. The firewall exempts trusted administrators; install/update checks do not block wp-cron and WP-CLI auto-updates; XML-RPC disabling is now optional; added automatic log-table pruning and uninstall.php.

= 1.0.0 =
* Initial release.

== Upgrade Notice ==

= 3.0.0 =
Adds an AI agent firewall, distributed-attack protection, and virtual patches. Agents that use application passwords can no longer change settings, users, plugins, or the theme unless you choose the "monitor" policy.

= 2.6.0 =
Behavioral-only blocking; the GeoIP module has been removed. Legitimate worldwide visitors and search engines are no longer geo-blocked.
