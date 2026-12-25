<div align="center">

# 🛡️ WP Radar

### Open-source WordPress security — AI agent firewall, request firewall, distributed-attack defense, malware & integrity scanning, login hardening.

[![Version](https://img.shields.io/badge/version-3.1.0-2271b1.svg?style=flat-square)](https://github.com/cetinibs/wp-radar/releases)
[![WordPress](https://img.shields.io/badge/WordPress-5.0%2B-21759b.svg?style=flat-square&logo=wordpress&logoColor=white)](https://wordpress.org/)
[![PHP](https://img.shields.io/badge/PHP-7.0%2B-777bb4.svg?style=flat-square&logo=php&logoColor=white)](https://www.php.net/)
[![License](https://img.shields.io/badge/license-GPL--2.0-2ea44f.svg?style=flat-square)](LICENSE)

*Integration-tested on WordPress 7.1.5 and 7.2 · no external service needed for core protection*

</div>

---

WP Radar is a defensive, all-in-one security plugin that hardens WordPress against the attacks sites actually face: automated login brute-forcing, vulnerability probing, malicious uploads, SEO-spam injection, privilege escalation, and over-privileged AI agents. It works as a request firewall inside WordPress, backed by scheduled integrity and malware scans, and tells you the moment something matters — **the site stays open to legitimate visitors worldwide; only attacks and suspicious behaviour are blocked.**

## ✨ Why WP Radar

| | |
|---|---|
| 🤖 **AI agent firewall** | Agents get content access, not the whole admin account: no user, settings, plugin, or theme changes |
| 🐝 **Swarm defense** | Sees attacks spread over many IPs, and asks login browsers for a small calculation while one is running |
| 📈 **Behaviour analysis** | Compares traffic with the site's own normal and proposes temporary rules; nothing is blocked until you approve |
| 🩹 **Virtual patches** | Covers known, exploited vulnerabilities until the site is updated |
| 🔥 **Request firewall** | Signature rules stop injection, traversal, web shells, and bots early in the WordPress request |
| 🧠 **Behaviour-based blocking** | Bad IPs are blocked by what they *do*, not where they're from — no geo-walls, no blocked customers |
| 🔐 **Login hardening** | Two-factor auth (TOTP), CAPTCHA, brute-force lockouts, and IP allow/block lists |
| 🧬 **Malware & integrity** | Web-shell detection, WordPress.org checksum verification, and optional VirusTotal / WPScan lookups |
| 📨 **Smart alerts** | Instant, de-duplicated email on critical events — grouped by attack type and IP, so no inbox floods |
| 🪶 **Self-contained** | Core protection needs no paid feeds or external services |

## 🧩 Modules

<details open>
<summary><b>🤖 AI agent firewall</b></summary>

- Least privilege for every client that signs in with an application password, across REST, batch requests, XML-RPC, the Abilities API, and MCP
- Policies: `izle` (monitor), `korumali` (protected, default), `salt_okunur` (read-only)
- Write and delete brakes per agent, audit trail, and an alert for every new application password
- Outgoing prompts of the WordPress AI client are stopped when they contain secrets (wp-config keys, provider keys, password hashes); prompts triggered by visitors are limited
- Comments that try to give instructions to AI models are held for moderation
- Optional: block AI training bots or list them in `robots.txt`

**Limits:** an agent working inside an administrator's own browser session looks like the administrator. JWT/OAuth clients are recognized only on MCP endpoints or when they identify themselves as an AI client. The firewall reduces what a tricked agent can do; it cannot prevent prompt injection itself.

</details>

<details>
<summary><b>🐝 Distributed-attack (swarm) protection</b></summary>

- Counts attacks per IP, per network block, and for the whole site
- An attacking network block loses the login page, not the site
- Siege mode: the login form requires a proof-of-work answer, calculated by the browser, usable once
- Addresses of proxies and CDNs that are not configured as trusted are not blocked as a whole

</details>

<details>
<summary><b>📈 Behaviour analysis</b></summary>

- Every 10 minutes, compares probing, exploit attempts, failed logins, rejected API requests, and missing pages with the site's own last 7 days. Fixed thresholds apply during the first 3 days
- Links steps from the same source: probing → exploit attempt → password guessing. A successful login from an address that probed or attacked the site within the last hour is a critical alert
- Proposes a rule based on browser identity, path, and method, never on an IP address. The rule is replayed against recorded traffic first; if it touches normal visitors, or there is too little data, no rule is proposed
- **You decide:** a rule works only after you click "Uygula" (Apply) and ends after 24 hours. For login attacks it asks browsers for a small calculation instead of blocking
- Optional comment by the AI provider configured in WordPress (off by default). Only counts are sent; the comment cannot change the rule
- Stores a keyed hash instead of the IP, masks numbers and tokens in paths, and deletes records after 7 days

**Cost:** a page view outside the sample adds no database query. A recorded request adds two writes and two reads.

**Limits:** pages served from a cache never reach the plugin, so they are missing from the comparison. Each site sees only its own traffic. The analysis runs on WP-Cron, so it can be late on a site with few uncached visits.

</details>

<details>
<summary><b>🩹 Virtual patches</b></summary>

- CVE-2026-63030 (REST batch route confusion), CVE-2026-60137 (`author__not_in` SQL injection), CVE-2026-64638 (HTML in login errors): tested against a vulnerable WordPress 7.0.1
- Slider Revolution and Betheme file actions limited to administrators (CVE-2026-6692, CVE-2026-6261, CVE-2026-6262): written from the public advisories, **not tested against the commercial code**
- Daily check against the WordPress.org list of insecure versions

A virtual patch buys time. Update WordPress, plugins, and themes.

</details>

<details open>
<summary><b>🔐 Authentication & login</b></summary>

- Two-factor authentication (TOTP) — works with Google Authenticator, Authy, Microsoft Authenticator; fully local
- Login CAPTCHA (no third-party service)
- Brute-force protection: per-IP rate limiting and temporary lockouts
- Generic login errors that prevent username enumeration
- Blocks unauthorized administrator creation and role escalation via a trusted-admin allowlist
- Manual IP allowlist (bypasses all blocks) and blocklist — CIDR supported

</details>

<details>
<summary><b>🔥 Network & request firewall</b></summary>

- Request-signature firewall: path traversal, LFI/RFI, SQL injection, web shells, XSS — with multi-pass URL decoding to defeat double-encoding
- Bad-bot & scanner blocking (sqlmap, Nikto, WPScan, Nmap, and more)
- **Behavioural auto-block**: an IP that produces many suspicious events in a short window is temporarily blocked outright — geography-independent; admins and the allowlist are exempt
- Per-IP rate limiting with temporary blocks
- IP-spoofing-resistant client IP detection (configurable proxy/CDN trust)

</details>

<details>
<summary><b>🧬 File, malware & integrity</b></summary>

- Detects web shells and executable files in `uploads/` and the web root (tuned, low false positives)
- Core file-integrity verification against official WordPress.org checksums
- Content-aware change analysis for `.htaccess` / `wp-config.php` (ignores legit host PHP-handler directives)
- Evidence-based quarantine of backdoor files and SEO-spam folders; nothing is deleted, and folders are only reported in the first 24 hours
- Disables the dashboard file editor, protects sensitive files, blocks directory listing

</details>

<details>
<summary><b>🛡️ Hardening & reputation</b></summary>

- Security headers (X-Frame-Options, X-Content-Type-Options, Referrer-Policy, Permissions-Policy) and optional HSTS with preload
- XML-RPC hardening: removes pingback / `system.multicall`, strips `X-Pingback`, optional full block
- Username-enumeration protection across `?author=N`, the REST users endpoint, and the users sitemap
- **VirusTotal** URL/file reputation lookups (70+ engines)
- **WPScan** known-vulnerability scanning of installed plugins, themes, and core

</details>

<details>
<summary><b>📨 Content & notifications</b></summary>

- Front-end spam/malicious link cleaning with a configurable domain blacklist
- Instant email alerts on critical events, multiple recipients
- De-duplicated alerts grouped by event type + attacker IP block, with a one-click test email

</details>

## 🚀 Quick start

1. Download the latest **[`wp-radar.zip`](https://github.com/cetinibs/wp-radar/releases)** (or copy the `wp-radar` folder into `wp-content/plugins/`).
2. In WordPress: **Plugins → Add New → Upload Plugin**, then **Activate**.
3. Open the **WP Radar** menu, review the dashboard, and enable the modules you want.

> 💡 **Tip:** add your own IP to the allowlist before enabling rate limiting or auto-block, and keep a backup admin account before turning on 2FA.

> 📧 **Email on shared hosting:** WordPress `wp_mail()` is often unreliable. If the test email doesn't arrive, configure an SMTP plugin (e.g. *WP Mail SMTP*).

## ⚙️ Configuration

Everything is managed from the **WP Radar** admin page — a card-based dashboard showing active modules, recent critical/warning counts, and last scan time. Toggle protection layers, set the brute-force and rate-limit thresholds, manage the trusted-admin and IP lists, and add optional VirusTotal / WPScan keys. Per-user two-factor setup lives under **WP Radar → 2FA**.

## 🧪 Tests

`tests/` holds integration tests that attack a disposable WordPress over HTTP, first without and then with the plugin. See [`tests/README.md`](tests/README.md). They are not included in the plugin package.

## 🔒 Security & responsible use

WP Radar is a **defensive** tool, intended for sites you own or are authorized to manage. Found a vulnerability in the plugin itself? Please report it privately to the maintainer rather than opening a public issue.

## 📄 License

Distributed under the **GPL-2.0-or-later** license. See [`LICENSE`](LICENSE) for details.

<div align="center">
<sub>Built for real-world WordPress security · See <a href="readme.txt">readme.txt</a> for the full changelog.</sub>
</div>
