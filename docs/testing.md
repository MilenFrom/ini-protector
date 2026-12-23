# Development and testing

Use your own disposable WordPress installation with PHP 7.4 or newer, WP-CLI, and an administrator with user ID 1. Install this checkout as `wp-content/plugins/ini-protector` and activate it. Run WP-CLI commands from the WordPress root, replacing `/path/to/ini-protector` with the absolute checkout path.

The regression scripts change settings and may create users or exercise plugin replacement. Use a disposable database and plugin directory, and reset the installation between suites. Never run them on production or a shared site.

`bin/smoke.php` overwrites the `secwp_features` option, and a full suite run can also empty `secwp_features_config`. If you run these against an installation you care about, that destroys your saved configuration — and on a site with masked login enabled it destroys the login slug, which locks you out, because `/wp-login.php` redirects away and the secret URL is gone. Snapshot both options first and restore them afterwards:

```sh
wp option get secwp_features --format=json        > features.json
wp option get secwp_features_config --format=json > features-config.json
# run the suites
wp option update secwp_features --format=json        < features.json
wp option update secwp_features_config --format=json < features-config.json
```

## Syntax and packaging

From the repository root:

```sh
find . -name '*.php' -not -path './dist/*' -not -path './.git/*' -exec php -l {} \;
bash -n bin/build-zip.sh
bash bin/build-zip.sh
```

Inspect the archive: it must have a single `ini-protector/` root and exclude `.git`, `.github`, `bin`, and development documentation.

## WordPress integration checks

With the plugin active, run the suite relevant to the change, resetting your disposable installation between suites:

```sh
wp eval-file /path/to/ini-protector/bin/smoke.php
wp eval-file /path/to/ini-protector/bin/review-regressions.php
wp eval-file /path/to/ini-protector/bin/salt-regressions.php
wp eval-file /path/to/ini-protector/bin/altcha-woo-regressions.php
wp eval-file /path/to/ini-protector/bin/hide-login-regressions.php
wp eval-file /path/to/ini-protector/bin/settings-transfer-regressions.php
wp eval-file /path/to/ini-protector/bin/visitor-ip-regressions.php
wp eval-file /path/to/ini-protector/bin/ip-block-regressions.php
wp eval-file /path/to/ini-protector/bin/login-log-regressions.php
wp eval-file /path/to/ini-protector/bin/cli-names-regressions.php
```

`visitor-ip-regressions.php` starts itself again for each `wp-config.php` constant it covers, and `cli-names-regressions.php` starts `wp` for each command, so both need WP-CLI to be able to launch processes.

`login-log-regressions.php` also sends real HTTP requests. It needs MySQL or MariaDB: the attempt counters do not work on SQLite. Turn off PHP's OPcache, or wait for it, if you change code between runs.

`hide-login-regressions.php` sends real HTTP requests to the site, so the server must be able to reach its own address. Run it on Apache as well as Nginx when changing login masking: Nginx may answer requests for missing `.php` files before WordPress sees them.

`altcha-woo-regressions.php` covers the WooCommerce ALTCHA switches. Its checkout cases need WooCommerce active and are skipped without it; run it both ways when changing that code.

The update suites load the required plugin code themselves:

```sh
wp --skip-plugins=ini-protector eval-file /path/to/ini-protector/bin/update-check-regressions.php
wp --skip-plugins=ini-protector eval-file /path/to/ini-protector/bin/update-install-regressions.php
```

The installation suite requires PHP's ZipArchive extension and a writable disposable plugin directory. These scripts cover selected regressions, not every supported environment.

For user-facing changes, also exercise the affected admin and public flows. For update changes, verify settings and activation survive a successful update and a rejected package. Include environment versions and results in the pull request. Run the official WordPress Plugin Check tool when changing plugin APIs or packaging.

## Releases

The maintainer publishes approved releases to WordPress.org SVN. A pull request, GitHub merge, or local ZIP build does not publish a WordPress.org release.

See [repository and release workflow](repository-workflow.md) for the development and publication process.
