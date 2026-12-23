=== INI Protector ===
Contributors: milenfrom
Tags: security, hardening, file integrity, two-factor, login
Requires at least: 5.7
Tested up to: 7.2
Requires PHP: 7.4
Stable tag: 1.13.0
License: GPLv2 or later
License URI: https://www.gnu.org/licenses/gpl-2.0.html

Lightweight WordPress hardening — file integrity monitoring, two-factor authentication, login protection, security headers and privacy.

== Description ==

INI Protector is a focused, no-bloat hardening plugin for WordPress. Every feature
is an independent toggle, grouped into three areas:

**Security**

* **File integrity monitoring** — hashes every code file (.php, .php5, .phtml,
  .phar, .js, .htaccess, .user.ini …), keeps a baseline, and re-checks on a
  schedule. Any file that is added, changed, or deleted is emailed to you (and
  optionally POSTed to a webhook) *before* the baseline is updated, so the
  evidence has already left the server even if the site itself is compromised.
  Media is never hashed, but uploads, caches and backup folders are still checked
  for executable files — a .php among your images has no innocent explanation and
  is reported as critical. Runs from WP-Cron or from system cron via
  `wp inipr integrity scan`.
* **Two-factor authentication (TOTP)** — a time-based one-time code from any
  standard authenticator app, required per role. The password is verified first,
  then the code, before any session cookie is issued. Recovery codes are issued
  at setup, and `wp inipr 2fa reset <user>` restores access from the shell.
* Disable XML-RPC, disable the theme/plugin file editor, require login for the
  REST API.
* Limit login attempts (IP lockout), mask the login URL to a secret slug.
* Password-protect the whole front-end.
* Disable comments and pingbacks/trackbacks.
* Prevent user enumeration and information disclosure (directory listing,
  wp-config/.htaccess/backup/log access; Apache .htaccess rules or an Nginx
  snippet).
* Hardening HTTP security headers (X-Frame-Options, X-Content-Type-Options,
  Referrer-Policy, Permissions-Policy).
* ALTCHA proof-of-work login captcha (self-hosted, no third-party calls).
* Traffic monitor — records incoming requests so suspicious activity is visible,
  with a per-IP drill-down. Defaults to 90 days and 250,000 requests; saved limits
  are preserved. Either limit can be disabled. The row cap never deletes the last
  24 hours, so the count can temporarily exceed it.
* IP Block — a dedicated page that suggests addresses with many failed logins,
  missing pages or probes in the last 24 hours. You decide what to block and for
  how long, from 15 minutes to permanently. Nothing is blocked automatically.
* Visitor IP Configuration — shows which address your visit is recorded under and
  helps sites behind a proxy or CDN record the real one.
* Vulnerability scan — a daily check of your installed plugins, themes, and
  WordPress core against the free WPVulnerability database (CC0, no API key).
  Findings appear on a dedicated page and on the dashboard, with an optional
  email alert on new findings. No data about your site is sent — only the
  public slug of each component is looked up.

**Head cleanup**

* Remove the generator/RSD/WLW/shortlink tags, strip or mask asset version
  query strings, drop front-end Dashicons.

**Utilities**

* **Rotate asset cache token** — changes the version token on every CSS and JS
  URL at once, so returning visitors re-fetch them. Use it after a deploy when
  a file has changed but the version it declares has not. Available from
  **INI Protector → Utilities** and from `wp inipr asset-salt rotate`, which is
  where it belongs in a deploy script.
* **Export / import settings** — download which protections are on and how they
  are configured as a JSON file, and import it on another site. Every change is
  shown before it is applied, the previous settings are kept for one-click undo,
  and secrets (site password, webhook secret) are left out unless you opt in.
  Also `wp inipr settings export|import|undo`.

**SEO & privacy**

* Disable feeds, disable author archives, obfuscate author slugs, and protect
  email addresses from harvesting.

**INI WP platform**

* Exposes a read-only, HMAC-signed REST endpoint (`secwp/v1/state`) so the
  INI WP control panel can pull this site's security posture and scan results.
  The endpoint only activates when the INI WP connector is installed and
  configured; auth reuses the connector's signed channel.

== Installation ==

1. If replacing SecurityWP, deactivate it first. Existing settings are retained.
   Upload the INI Protector ZIP through Plugins → Add New → Upload Plugin,
   then activate **INI Protector**. Do not activate both versions together.
2. Open **INI Protector** and enable the hardening you want. Each toggle is
   independent and reversible.
3. For "Mask login URL", set a slug before enabling so you can't lock yourself
   out.

== Notes ==

* Head cleanup lives here, not in SeoWP — SeoWP keeps pure SEO concerns
  (titles, meta, schema, noindex directives).
* Behind a reverse proxy or CDN, open INI Protector → Utilities → Visitor IP
  Configuration. If the address shown there is not yours, visitors share one
  address, and one visitor's failed logins can lock out others. Ask your host to
  restore the visitor's address, or list your proxy on that screen or in
  wp-config.php:

      define( 'INIPR_TRUSTED_PROXIES', '203.0.113.10, 2001:db8::/32' );

  X-Forwarded-For is then read only when the connection actually comes from
  one of those addresses, from the trusted end — so a visitor who reaches your
  server directly cannot claim to be someone else. An empty value switches the
  list off, which is the way back in if a wrong list locks you out.
  Server examples: https://github.com/MilenFrom/ini-protector/blob/main/docs/visitor-ip.md

== External services ==

The optional vulnerability scanner contacts WPVulnerability (https://www.wpvulnerability.com/)
only when you enable Vulnerability Scan. It sends installed plugin/theme slugs
and the WordPress core version to https://www.wpvulnerability.net/ to retrieve
known vulnerabilities. The service also receives the server IP address as part
of the connection. No site URL is included in the plugin's user agent.
Service and privacy information: https://www.wpvulnerability.com/privacy/

File integrity webhooks are optional. When you configure a webhook URL and enable
alerts, reports containing the site URL, changed file paths, hashes and scan
metadata are sent to that URL. Configure only a recipient you trust; its terms
and privacy policy apply. Email alerts use your site's configured mail service.

The optional INI WP connector allows your configured control panel to retrieve
security settings and scan results through an authenticated REST endpoint.
INI Protector does not initiate control-panel requests. Service information:
https://iniwp.com

== Source code ==

The bundled ALTCHA widget is version 2.3.0, licensed under MIT.
Source: https://github.com/altcha-org/altcha/tree/v2.3.0
Build instructions are in that project's README and package.json.
The widget runs locally in the browser; no ALTCHA service account is required.

== Changelog ==

= 1.13.0 =
* Removed: **automatic IP blocking.** Offices, mobile networks and CDNs share addresses, and one wrong block could shut out everybody behind one. If it was on, a notice tells you. Blocks it already made end on their own. Login, two-factor and site-password limits are unchanged, and suspicious addresses are still suggested for you to decide.
* New: **every block asks first.** One screen shows the address, why it was suggested and who else it may affect, and lets you choose 15 minutes, 1 hour, 24 hours (preselected), 7 days or permanent. Before, a block made by hand was always permanent. Existing blocks keep their end date.
* New: **Visitor IP Configuration** under Utilities. It shows the address your visit is recorded under, gives you a message for your host, and lets you list your proxy or CDN without editing wp-config.php, with a preview before saving. Other screens show a warning only when something looks wrong.
* Block suggestions look at the last 24 hours instead of 7 days, and a large number of ordinary requests is no longer a reason to suggest a block or call a visitor suspicious.
* The traffic monitor counts only logins that failed, on any login form. Before, successful logins and passwords for protected posts counted as attacks. Attempts refused by a lockout or a wrong two-factor code are included.
* **Please update wp-config.php** if it contains one of these; the dashboard tells you if it does. `SECWP_TRUST_PROXY` lets visitors choose their own address, so replace it with a proxy list now. `SECWP_TRUST_CF_CONNECTING_IP` is no longer needed. `SECWP_TRUSTED_PROXIES` is now `INIPR_TRUSTED_PROXIES`, and `SECWP_VULN_API_BASE` is now `INIPR_VULN_API_BASE`. All four old settings work until 2.0.
* `wp secwp` commands now print a warning and will be removed in 2.0. Use `wp inipr`. This replaces the note under 1.11.0 that scripts need no change.
* The trusted proxy list is part of exported settings and is highlighted on import, because the right list for one server can be wrong for another. Settings files from older versions still work; their automatic-blocking settings are skipped.

= 1.12.1 =
* Security: **if you use "Mask login URL", please update soon.** Several standard WordPress addresses still sent signed-out visitors on to the secret login page, and the form on password-protected posts contained its address. Both are fixed. Your login address does not change; if you think someone may have found it, choose a new slug after updating.
* Correction: the 1.10.0 notes say `/wp-login.php/x` was closed. On some servers it still led to the secret address. It is closed now.
* Links to the login page that your theme or another plugin publishes, such as "log in to comment" or the Meta widget, still contain the address so that visitors can use them.

= 1.12.0 =
* New: **ALTCHA for WooCommerce.** Five separate switches under ALTCHA → Configure add the challenge to the My Account login, registration and lost-password forms, to account creation during checkout, and to guest orders. All five are off until you turn them on, and existing ALTCHA settings are unchanged.
* Checkout works with both the classic checkout and the Checkout Block. Signed-in customers are never challenged. An order that creates an account follows the account-creation switch; any other guest order follows the guest-orders switch. The challenge is checked before a customer, an order or a payment is created, and a failed order can be retried without re-entering the form.
* Guest-order protection adds a step for every guest buyer, and express payment buttons (Apple Pay, Google Pay and similar) cannot show the challenge, so it is optional and off by default.
* The WooCommerce switches are shown but disabled while WooCommerce is not active, and their saved values are kept.
* Change: the WooCommerce lost-password form now follows its own switch. Before, it was refused whenever ALTCHA was on, because the form had no challenge to solve.
* The changelog for 1.8.2 and earlier moved to `changelog.txt`, which ships with the plugin.

= 1.11.0 =
* New: **export and import settings** from INI Protector → Utilities. The file holds which protections are on and how each is configured — never traffic history, the file-integrity baseline, scan results, IP blocks or anyone's two-factor secrets. The site password and webhook secret are left out unless you tick "Include secrets", and an import never clears a secret.
* Importing shows every change before anything is applied, highlights the ones that affect sign-in or blocking, and shows the login address afterwards if login masking is on. Settings the file does not contain are left as they are. The previous settings are kept, so **Undo last import** puts everything back in one click.
* New WP-CLI commands: `wp inipr settings export`, `wp inipr settings import <file>` (with `--dry-run`) and `wp inipr settings undo`.
* WP-CLI commands are now under **`wp inipr`** (for example `wp inipr integrity scan`, `wp inipr 2fa reset <user>`). The old `wp secwp` name keeps working for every command, so existing scripts and cron lines need no change.

= 1.10.1 =
* After you click Check for updates on the Plugins screen, an available release now appears as WordPress's own yellow update row under INI Protector — "There is a new version… View details or update now" — instead of a banner at the top of the page. The offer stays until you update (or for a week), and steps aside as soon as WordPress's regular update notice lists the same release.
* Deleting the plugin now also removes the stored update offer on single-site installs.
* The translation template now includes every string in the plugin, including several added in 1.10.0.

= 1.10.0 =
* Security: fixed a two-factor bypass over XML-RPC. One multicall request could sign in a low-privilege account with an application password and then an administrator with only a password. The application-password exemption now applies only to the account that presented it.
* Security: a successful login no longer resets the failed-login count for that IP, so an attacker can no longer avoid lockout by signing in to their own account between guesses.
* Security: login, two-factor and site-password attempt limits, and single-use codes (two-factor step, recovery codes, CAPTCHA solutions), are now race-free — parallel requests can no longer exceed a limit or reuse a code.
* Security: **turning on two-factor authentication now revokes the account's existing application passwords**, and an account that must enrol cannot create new ones until it has. **Turning 2FA off or replacing recovery codes from your profile now asks for your current code** (or a recovery code); `wp secwp 2fa reset` still works for administrators.
* Security: closed several ways to reach a hidden login page or wp-admin without the secret address (for example `//wp-login.php` and `/wp-login.php/x`), and `/login` no longer redirects to the secret address.
* Security: client IPs are normalised for IPv6, and private, reserved and proxy addresses are never auto-blocked (manual blocks still work). **CF-Connecting-IP is now read only if you define SECWP_TRUST_CF_CONNECTING_IP** — see Notes. Cloudflare sites remain covered through X-Forwarded-For.
* Security: the integrity webhook also refuses alternative spellings of link-local addresses, and `/wp/v2/users?slug=` no longer confirms usernames to visitors who cannot list users.
* **Deleting the plugin from the Plugins screen now removes all of its data** — settings (including the site password and webhook secret), the traffic and integrity tables, and users' two-factor enrolment. Deactivating does not.
* **With comments disabled, comment feeds now return 404 and the comments REST routes are hidden from non-moderators.**
* Fixed: re-saving settings could merge the auto-block allowlist and integrity exclusions into one line, and the 2FA roles setting could silently drop enforcement for administrators.
* Fixed: auto-block could escalate one burst into a 5-day block, and expired temporary blocks could fill the blocklist until new blocks failed.
* Fixed: vulnerability scans no longer show a false all-clear after a partial scan or an API error; components the database has no data on are listed separately.
* Fixed: file integrity scans handle non-UTF-8 filenames and wp-content outside the WordPress folder, cannot overlap, and no longer duplicate alert history. The CLI now accepts `--[no-]notify` and `--only-changes` (**`--quiet` is replaced by `--only-changes`**).
* Fixed: the security scan no longer fails on WooCommerce's protective .htaccess or crashes on an unreadable uploads folder, and the .htaccess rules no longer risk a server error on hosts without the expected Apache modules.
* Fixed: the CAPTCHA no longer blocks the admin "Send password reset" action or front-end login forms; email protection keeps custom link text, images, attributes and `?subject=`.
* Traffic monitor: now records author enumeration, XML-RPC, hidden-login and flood requests it previously missed. **Times are stored in UTC** (existing rows are converted in the background) so daylight-saving changes no longer skew the auto-block window; the admin screens still show local time.
* Smaller fixes to 2FA in the session-expired popup, the Nginx snippet, .htaccess cleanup, an early translation-loading notice on WordPress 6.7+, and traffic statistics speed.

= 1.9.7 =
* Traffic history now keeps at most 250,000 requests by default (about 90 MB) instead of being unlimited. The 90-day window is unchanged, and whichever limit is reached first applies — on a busy site that is usually the row cap. **If your log is already larger than this, the excess is deleted the first time the log prunes after updating.** Choose "No limit" in Configure → Traffic monitor to keep the old behaviour; a limit you set yourself is never overridden.
* The row cap can no longer starve auto-block. Requests inside the auto-block evaluation window are never deleted by the cap, however low it is set, so the blocker always scores a complete window — previously a busy site with a small cap would have handed it a partial picture, and the busier the site the less it would have seen.
* Integrity webhooks now refuse link-local addresses (169.254.0.0/16, fe80::/10), which are the cloud metadata endpoint on every major host and never a collector. Private and loopback addresses still work, because an internal collector is a real setup — but the File integrity page now says plainly when the webhook points inside your network, so an address nobody meant to set is visible rather than silent.
* Fixed a deprecation notice on PHP 8.4 and later in the auto-block escalation routine, which would have become a fatal error on PHP 9.

= 1.9.6 =
* Security: file integrity monitoring now checks **wp-content/uploads, caches and backup folders for executable files**. Media there is still skipped, so scans stay fast (walking 20,000 uploads costs about a tenth of a second), but a .php dropped among the images — the most common way a break-in persists — is now reported, and flagged as critical. Deliberate exclusions you configured yourself are still skipped entirely.
* Security: one definition of "executable file" now covers every scanner. Previously the integrity monitor watched .php/.phtml, the uploads check matched .php plus digits, and the core-file check matched only .php exactly — so a shell named `evil.php5` was caught by whichever scan you happened to run and missed by the others. All of them now cover .php, .phtml, .phps, .pht, .phar and .php3–.php8.
* Security: `.user.ini` is now watched. It was intended to be, but an extension list can never match it — PHP reports the extension of ".user.ini" as "ini" — so it fell through every check. Like .htaccess, it can switch PHP execution on in a folder, so it is treated as critical wherever it appears.
* Security: the site password form is now rate-limited — 10 wrong guesses per visitor, then a 15-minute pause. A single site-wide password that never rotates was previously guessable as fast as requests could be sent, from any URL.
* Security: a locked-out IP is now refused before WordPress verifies the password, rather than after. The lockout always blocked the login, but the password was still hashed on every attempt, so a locked-out attacker could keep burning server CPU.
* Security: the site password now applies to the REST API by the same rule as the front-end. Previously any logged-in account — a subscriber, for example — could read password-protected posts and pages through /wp-json/ even without the site password. Accounts that can edit posts, and anyone who has entered the site password, are unaffected.
* Security: two-factor sign-in no longer extends its own five-minute window. A wrong code used to mint a fresh token, so a pending "password accepted" state could be held open indefinitely by keeping the login screen busy. Retries now keep the original deadline, a successful sign-in consumes the challenge, and changing or resetting the password — or resetting 2FA — revokes any pending sign-in immediately.
* Security: authenticator secrets are now always encrypted before being stored. If encryption is unavailable the setup screen says so and refuses, instead of quietly saving the secret unprotected; an unprotected secret left by an earlier version is re-encrypted the next time it is read.
* Security: added SECWP_TRUSTED_PROXIES for sites behind a proxy or CDN — see Notes. Forwarded IP headers are accepted only from the addresses you declare, and X-Forwarded-For is read from the trusted end, so a visitor cannot forge an identity to dodge a block or get another IP blocked. Security → Scan now reports how client IPs are being decided.
* Fixed: login rate limiting now uses the same visitor IP as the rest of the plugin. Behind a CDN it previously saw only the CDN's address, so one attacker's failed logins could lock out every visitor at once.
* Fixed: a file-integrity scan that hits the file limit no longer reports every unscanned file as deleted, and no longer drops those files from the baseline — which silently left everything past the limit unmonitored from then on.

= 1.9.5 =
* Fixed PHP warnings and warning text appearing in the username field when login masking is enabled. The masked login loader now shares WordPress login globals with the login header, footer and authentication hooks, including interim-login state.

= 1.9.4 =
* Traffic history now defaults to 90 days. Existing saved retention choices are preserved.
* Unlimited history shows a readable orange warning beside Configure, with a link to Utilities.
* Added Utilities → Clean traffic table contents, with administrator permission checks and a confirmation before permanently deleting history. Existing IP blocks and settings are kept.
* Traffic cleanup now reports database failures instead of displaying a success message.

= 1.9.3 =
* Added a Check for updates text link on the Plugins screen to discover the latest WordPress.org directory release without waiting for the normal update-check cache.
* Added an explicit Update now action using the official WordPress.org ZIP and native WordPress replacement installer, with version, package and compatibility checks.
* Preserved plugin settings and activation during manual updates.

= 1.9.2 =
* Author URLs now use independent random tokens that survive WordPress salt changes. Existing salt-derived author URLs are retired during upgrade; regenerate links and clear page caches.
* Explain recovery-code login when a salt change makes the existing two-factor setup unreadable. After signing in, reset and re-enroll two-factor authentication.


= 1.9.1 =
* Asset cache tokens now use independent randomness; existing stored legacy salts are replaced on upgrade, even if masking is disabled.
* Hardened configuration, HTTP metadata and IP/CIDR validation, and escaped generated email-link labels.
* Added explicit nonce verification to authentication forms and administrative save handlers.
* Enqueued admin, password gate and two-factor styles/scripts through WordPress APIs.
* Limited dismissible scan notices to the dashboard and INI Protector pages.
* The email shortcode is now [inipr_obfuscate]. Replace any existing [obfuscate] shortcodes with [inipr_obfuscate].


= 1.9.0 =
* Renamed the plugin to INI Protector with the ini-protector translation domain.
* Removed the self-hosted updater for WordPress.org distribution.
* Preserved existing settings, cron hooks, database tables and integration identifiers.
* Removed the site URL from vulnerability lookup requests and documented external services.

= Earlier versions =
The changelog for 1.8.2 and earlier is in `changelog.txt`, shipped with the plugin.

== Upgrade Notice ==

= 1.13.0 =
Automatic IP blocking is removed; you now confirm every block and choose how long it lasts. If wp-config.php contains SECWP_TRUST_PROXY, please replace it under Utilities, Visitor IP Configuration.
