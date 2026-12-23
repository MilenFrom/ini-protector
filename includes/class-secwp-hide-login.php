<?php
/**
 * Mask the login URL. Moves wp-login.php to a secret slug so brute-force bots hitting the default
 * login URLs find nothing, and redirects those defaults away. Pairs with the login captcha and
 * limit-login tweaks (they hook the login flow, which is slug-agnostic).
 *
 * Safety (this feature is the classic way to lock yourself out, so it's defensive):
 *  - INERT WITHOUT A SLUG: with no configured slug the tweak does nothing — login stays at
 *    wp-login.php — so enabling it can't instantly 404 your own login.
 *  - RESERVED-SLUG GUARD: a slug that collides with wp-admin/wp-content/an existing page is
 *    rejected (is_active() returns false), so the tweak stays inert rather than shadowing a real
 *    URL.
 *  - LOGGED-IN ADMINS ARE NEVER BLOCKED: the redirect only affects logged-OUT visitors, so an
 *    admin can't trap themselves mid-session.
 *  - The INI WP signed channel (REST iniwp/v1), admin-ajax, cron and the REST API are untouched —
 *    only the human wp-login.php / wp-admin entry points move.
 *
 * Config: 'hide_login' → slug, redirect_to. The connector also reports the active login URL in
 * its /status snapshot so the control panel can always show it (no lockout for the operator).
 *
 * @package SecurityWP_Connector
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

class SecurityWP_Hide_Login {

	/** Reserved tokens a login slug may never be (would break the site or shadow core paths). */
	const RESERVED = array( 'wp-admin', 'wp-content', 'wp-includes', 'wp-json', 'admin', 'login', 'wp-login.php', 'index.php' );

	public function register(): void {
		if ( ! self::is_active() ) {
			return;
		}
		// Gate on wp_loaded (NOT plugins_loaded): by then pluggable.php and the current user are
		// set up, so is_user_logged_in()/wp_safe_redirect() exist and are correct — calling them on
		// plugins_loaded would fatal or mis-read every visitor as logged-out (locking admins out).
		add_action( 'wp_loaded', array( $this, 'handle' ), 1 );

		// Rewrite every login URL WordPress generates so links/redirects use the secret slug.
		add_filter( 'site_url', array( $this, 'filter_site_url' ), 10, 2 );
		add_filter( 'network_site_url', array( $this, 'filter_site_url' ), 10, 2 );
		add_filter( 'wp_redirect', array( $this, 'filter_redirect' ), 10, 1 );
		add_filter( 'login_url', array( $this, 'filter_login_url' ), 10, 1 );
		add_filter( 'logout_url', array( $this, 'filter_login_url' ), 10, 1 );
		add_filter( 'lostpassword_url', array( $this, 'filter_login_url' ), 10, 1 );
		add_filter( 'register_url', array( $this, 'filter_login_url' ), 10, 1 );

		// Core redirects a 404 on /login (and /wp-login.php/, /admin, /dashboard) to
		// wp_login_url() / admin_url(); with the filters above that hands any bot that asks
		// for /login a 302 straight to the secret slug.
		remove_action( 'template_redirect', 'wp_redirect_admin_locations', 1000 );
	}

	/** Never touch non-browser entry points — REST (incl. our channel), AJAX, cron, CLI, XML-RPC. */
	private function is_exempt_request(): bool {
		return ( defined( 'REST_REQUEST' ) && REST_REQUEST )
			|| ( defined( 'DOING_AJAX' ) && DOING_AJAX )
			|| ( defined( 'DOING_CRON' ) && DOING_CRON )
			|| ( defined( 'WP_CLI' ) && WP_CLI )
			|| ( defined( 'XMLRPC_REQUEST' ) && XMLRPC_REQUEST );
	}

	/** The configured, sanitized slug (empty string if unset). */
	public static function slug(): string {
		$raw = (string) SecurityWP_Features::get( 'hide_login', 'slug', '' );
		return sanitize_title( $raw );
	}

	/** True only when a valid, non-reserved slug is set — otherwise the tweak stays inert. */
	public static function is_active(): bool {
		$slug = self::slug();
		if ( '' === $slug || in_array( $slug, self::RESERVED, true ) ) {
			return false;
		}
		// Don't let the slug shadow an existing page/post.
		if ( function_exists( 'get_page_by_path' ) && get_page_by_path( $slug ) ) {
			return false;
		}
		return true;
	}

	/** The full secret login URL (for the panel/status). Falls back to wp-login when inactive. */
	public static function login_url(): string {
		if ( ! self::is_active() ) {
			return site_url( 'wp-login.php', 'login' );
		}
		return home_url( '/' . self::slug() . '/', 'login' );
	}

	private function redirect_target(): string {
		$to = trim( (string) SecurityWP_Features::get( 'hide_login', 'redirect_to', '' ) );
		if ( '' === $to ) {
			return home_url( '/' );
		}
		// Allow a path ("/contact") or a full URL.
		if ( preg_match( '#^https?://#i', $to ) ) {
			return esc_url_raw( $to );
		}
		return home_url( '/' . ltrim( $to, '/' ) );
	}

	/** The request path (no query), normalized without leading/trailing slashes. */
	private function request_path(): string {
		$uri  = SecurityWP_Input::request_uri();
		$path = (string) wp_parse_url( $uri, PHP_URL_PATH );
		$home = (string) wp_parse_url( home_url(), PHP_URL_PATH ); // subdirectory installs
		if ( '' !== $home && '/' !== $home && 0 === strpos( $path, $home ) ) {
			$path = substr( $path, strlen( $home ) );
		}
		return trim( $path, '/' );
	}

	/**
	 * The single gate (on wp_loaded): serve the login page when the request comes in on the secret
	 * slug; bounce logged-OUT visitors who hit the default login/admin URLs to the redirect target.
	 *
	 * Whitelisting matters: wp-login.php's logout, password-reset, registration and POST flows all
	 * arrive as ?action=… on the slug (our URL filters rewrite the links), so once we match the
	 * slug we hand the WHOLE request — query string and all — to wp-login.php, which dispatches the
	 * action normally. We never bounce those; we only bounce a BARE hit to the real wp-login.php.
	 */
	public function handle(): void {
		if ( $this->is_exempt_request() ) {
			return;
		}
		$path = $this->request_path();
		$slug = self::slug();

		// 1) Secret slug → serve wp-login.php (handles sign-in, logout, lostpassword, rp, register,
		//    and the login POST — all via the preserved ?action / $_POST).
		if ( $path === $slug ) {
			// Core normally runs in global scope. Share the login state with
			// login_header(), login_footer() and authentication hooks when it is
			// included from this method instead.
			global $pagenow, $user_login, $error, $action, $interim_login, $errors;
			$pagenow = 'wp-login.php'; // phpcs:ignore WordPress.WP.GlobalVariablesOverride.Prohibited
			require_once ABSPATH . 'wp-login.php';
			exit;
		}

		// 2) Logged-IN users are never affected from here on (can reach wp-admin normally).
		if ( is_user_logged_in() ) {
			return;
		}

		// Decide on the script PHP is actually running, never on the URI text: '//wp-login.php'
		// parses with an empty path, '/wp-login.php/x' is PATH_INFO, and
		// '/wp-admin/index.php/admin-ajax.php' contains an exempt name, yet each one runs the
		// real login or admin screen.
		$script = $this->running_script();

		// 3) Logged-out hit to the default login page → bounce to the redirect target. The one
		//    exception is the form on a password-protected post, which core posts here.
		if ( 'wp-login.php' === $script || ( isset( $GLOBALS['pagenow'] ) && 'wp-login.php' === $GLOBALS['pagenow'] ) ) {
			if ( $this->is_post_password_request() ) {
				return;
			}
			$this->bounce();
		}

		// 3b) On a single site core answers these two old addresses with a redirect to the
		//     registration page, which our filters turn into the secret address. On multisite
		//     wp-signup.php is a real page.
		if ( ! is_multisite() && ( 'wp-signup.php' === $script || $this->is_old_registration_path() ) ) {
			$this->bounce();
		}

		// 4) Logged-out hit to wp-admin (but NOT admin-ajax/admin-post, which serve public
		//    requests and are not login screens) → bounce instead of revealing the login.
		if ( is_admin() && ! in_array( $script, array( 'admin-ajax.php', 'admin-post.php' ), true ) ) {
			$this->bounce();
		}
	}

	/**
	 * Does the address name wp-register.php (or wp-signup.php)? wp-register.php no longer exists
	 * as a file, only as a rewrite rule, so running_script() cannot recognise it.
	 *
	 * Not request_path(): '//wp-register.php' parses with an empty path. The query is cut off
	 * before decoding, or an encoded '?' would hide whatever follows it. The name may be followed
	 * by anything: core trims paging, punctuation and encoded spaces before comparing it.
	 */
	private function is_old_registration_path(): bool {
		$path = rawurldecode( explode( '?', SecurityWP_Input::request_uri(), 2 )[0] );
		return 1 === preg_match( '~wp-(signup|register)\.php~i', $path );
	}

	/**
	 * Is this a visitor submitting the password of a protected post?
	 *
	 * wp-login.php picks its action from $_REQUEST, then lets ?key and ?checkemail override it,
	 * so all three are checked: anything else would open the login screen at its default address.
	 */
	private function is_post_password_request(): bool {
		// phpcs:disable WordPress.Security.NonceVerification -- core's form has no nonce; values are only compared.
		return isset( $_POST['post_password'], $_REQUEST['action'] )
			&& is_string( $_POST['post_password'] )
			&& 'postpass' === $_REQUEST['action']
			&& ! isset( $_GET['key'] ) && ! isset( $_GET['checkemail'] );
		// phpcs:enable
	}

	/** Basename of the PHP file serving this request ('' if unknown). */
	private function running_script(): string {
		$file = isset( $_SERVER['SCRIPT_FILENAME'] ) && is_string( $_SERVER['SCRIPT_FILENAME'] ) ? $_SERVER['SCRIPT_FILENAME'] : ''; // phpcs:ignore WordPress.Security.ValidatedSanitizedInput -- compared against fixed names only.
		return strtolower( basename( $file ) );
	}

	/**
	 * Send a logged-out visitor to the configured target. wp_redirect(), not wp_safe_redirect():
	 * the target is set by an administrator and may be an external URL, which wp_safe_redirect()
	 * would replace with admin_url() — itself bounced here, an endless redirect loop.
	 */
	private function bounce(): void {
		wp_redirect( $this->redirect_target() ); // phpcs:ignore WordPress.Security.SafeRedirect.wp_redirect_wp_redirect -- admin-configured target.
		exit;
	}

	// ── URL rewriting ─────────────────────────────────────────────────────────

	private function swap( string $url ): string {
		// Replace the wp-login.php path with our slug, preserving any query string.
		return str_replace( 'wp-login.php', self::slug(), $url );
	}

	public function filter_site_url( $url, $path ) {
		// The password form on a protected post is public, so it must not carry the slug.
		if ( is_string( $path ) && 0 === strpos( ltrim( $path, '/' ), 'wp-login.php?action=postpass' ) ) {
			return $url;
		}
		if ( is_string( $path ) && 0 === strpos( ltrim( $path, '/' ), 'wp-login.php' ) ) {
			return $this->swap( $url );
		}
		return $url;
	}

	/**
	 * Core's login screen redirects to a bare 'wp-login.php?…', which has to become the slug.
	 *
	 * Only do that for someone already on the slug or signed in: core also redirects visitors to
	 * a tidied copy of the address they typed, so '/index.php/wp-login.php' would be answered
	 * with the secret one.
	 *
	 * auth_redirect() in wp-admin arrives here with the slug already in place. handle() bounces
	 * those visitors, but the Customizer asks for a login before it runs, and a plugin can ask on
	 * admin-post.php, which handle() lets through. 'reauth=1' is what tells a demand to log in
	 * from a site deliberately linking to its login page.
	 */
	public function filter_redirect( $location ) {
		if ( ! is_string( $location ) ) {
			return $location;
		}
		if ( self::slug() !== $this->request_path() && ! is_user_logged_in() ) {
			$demands_login = is_admin() && false !== strpos( $location, 'reauth=1' ) && false !== strpos( $location, '/' . self::slug() );
			return $demands_login ? $this->redirect_target() : $location;
		}
		return $this->swap( $location );
	}

	public function filter_login_url( $url ) {
		return is_string( $url ) ? $this->swap( $url ) : $url;
	}
}
