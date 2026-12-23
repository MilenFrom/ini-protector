<?php
/**
 * Who is this visitor? The one place that decides which IP address a request is recorded under.
 * The traffic log, IP blocks, the login limiter and the site-password limiter all ask here, so
 * they cannot disagree.
 *
 * REMOTE_ADDR (the socket peer) is the default, because X-Forwarded-For and CF-Connecting-IP are
 * CLIENT-SUPPLIED: trusting them blindly lets a visitor forge an address, evade a block, or get
 * someone else blocked. A site behind a reverse proxy or CDN lists that proxy's addresses, under
 * Utilities → Visitor IP Configuration or in wp-config.php:
 *
 *     define( 'INIPR_TRUSTED_PROXIES', '173.245.48.0/20, 2400:cb00::/32' );
 *
 * Forwarded headers are then read ONLY when the connection comes from a listed address. A visitor
 * who reaches the origin directly cannot claim to be someone else.
 *
 * In order: INIPR_TRUSTED_PROXIES, its old name SECWP_TRUSTED_PROXIES, the saved list, the old
 * SECWP_TRUST_PROXY switch, then REMOTE_ADDR alone. wp-config.php wins over the screen so that an
 * owner locked out by a wrong list can get back in; an empty INIPR_TRUSTED_PROXIES switches the
 * saved list off.
 *
 * @package INI Protector
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

class SecurityWP_Visitor_IP {

	/**
	 * The saved list lives in the feature config option, which most requests load anyway, so it
	 * costs no extra query. It is not a feature: it has no on/off switch and no catalog entry.
	 */
	const CONFIG_KEY = 'visitor_ip';
	const FIELD      = 'trusted_proxies';

	/** https://www.cloudflare.com/ips/, checked 2026-12-23. Shared by all Cloudflare customers. */
	const CLOUDFLARE = array(
		'173.245.48.0/20',
		'103.21.244.0/22',
		'103.22.200.0/22',
		'103.31.4.0/22',
		'141.101.64.0/18',
		'108.162.192.0/18',
		'190.93.240.0/20',
		'188.114.96.0/20',
		'197.234.240.0/22',
		'198.41.128.0/17',
		'162.158.0.0/15',
		'104.16.0.0/13',
		'104.24.0.0/14',
		'172.64.0.0/13',
		'131.0.72.0/22',
		'2400:cb00::/32',
		'2606:4700::/32',
		'2803:f800::/32',
		'2405:b500::/32',
		'2405:8100::/32',
		'2a06:98c0::/29',
		'2c0f:f248::/32',
	);

	/** Networks that never reach us over the public internet; any size within them may be listed. */
	const INTERNAL = array( '10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16', '127.0.0.0/8', '169.254.0.0/16', '100.64.0.0/10', '::1/128', 'fc00::/7', 'fe80::/10' );

	/** Shortest prefix accepted for a public range. The widest real CDN ranges are longer than this. */
	const MIN_PREFIX_V4 = 10;
	const MIN_PREFIX_V6 = 20;

	/* --------------------------------------------------------------------- */
	/* Addresses and ranges                                                   */
	/* --------------------------------------------------------------------- */

	/** Validate an IP or CIDR range before any integer conversion; an invalid mask must never become /0. */
	public static function valid_range( string $entry ): bool {
		$parts = explode( '/', trim( $entry ) );
		if ( count( $parts ) > 2 || ! filter_var( $parts[0], FILTER_VALIDATE_IP ) ) {
			return false;
		}
		if ( 1 === count( $parts ) ) {
			return true;
		}
		$max = false === strpos( $parts[0], ':' ) ? 32 : 128;
		return 1 === preg_match( '/^(0|[1-9][0-9]{0,2})$/D', $parts[1] ) && (int) $parts[1] <= $max;
	}

	/** Does $ip match a single IP or a CIDR range? IPv4 and IPv6. */
	public static function matches( string $ip, string $entry ): bool {
		$entry = trim( $entry );
		$ip    = SecurityWP_Input::normalize_ip( $ip );
		if ( ! self::valid_range( $entry ) || '' === $ip ) {
			return false;
		}
		if ( false === strpos( $entry, '/' ) ) {
			return $ip === SecurityWP_Input::normalize_ip( $entry );
		}
		list( $subnet, $bits ) = explode( '/', $entry, 2 );
		$bits = (int) $bits;
		$ipb  = inet_pton( $ip );
		$snb  = inet_pton( $subnet );
		if ( false === $ipb || false === $snb || strlen( $ipb ) !== strlen( $snb ) ) {
			return false;
		}
		$bytes = intdiv( $bits, 8 );
		$rem   = $bits % 8;
		if ( $bytes > 0 && 0 !== substr_compare( $ipb, $snb, 0, $bytes ) ) {
			return false;
		}
		if ( $rem > 0 ) {
			$mask = chr( 0xff << ( 8 - $rem ) & 0xff );
			if ( ( $ipb[ $bytes ] & $mask ) !== ( $snb[ $bytes ] & $mask ) ) {
				return false;
			}
		}
		return true;
	}

	/** Is $ip in any of these entries? */
	public static function in_list( string $ip, array $entries ): bool {
		foreach ( $entries as $entry ) {
			if ( self::matches( $ip, (string) $entry ) ) {
				return true;
			}
		}
		return false;
	}

	/**
	 * Would trusting this range trust strangers? Everyone inside a listed range can name any
	 * address as theirs, so a very wide one brings back the forgery the list exists to stop.
	 */
	public static function too_broad( string $entry ): bool {
		if ( ! self::valid_range( $entry ) || false === strpos( $entry, '/' ) ) {
			return false;
		}
		list( $subnet, $bits ) = explode( '/', trim( $entry ), 2 );
		foreach ( self::INTERNAL as $range ) {
			if ( (int) $bits >= (int) substr( strrchr( $range, '/' ), 1 ) && self::matches( $subnet, $range ) ) {
				return false;
			}
		}
		return (int) $bits < ( false === strpos( $subnet, ':' ) ? self::MIN_PREFIX_V4 : self::MIN_PREFIX_V6 );
	}

	/** A private, loopback or reserved address: never a visitor from the public internet. */
	public static function is_internal( string $ip ): bool {
		return ! filter_var( $ip, FILTER_VALIDATE_IP, FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE )
			|| self::in_list( $ip, self::INTERNAL );
	}

	/**
	 * Verified search-engine crawler: reverse-DNS the IP, confirm the hostname ends in a known
	 * crawler domain, then resolve that hostname back to the IP. The forward check defeats
	 * spoofed PTR records. Cached for 12 hours. Does DNS lookups: admin screens only.
	 */
	public static function is_verified_bot( string $ip ): bool {
		$key    = 'secwp_vbot_' . md5( $ip );
		$cached = get_transient( $key );
		if ( false !== $cached ) {
			return '1' === $cached;
		}
		$verified = self::verify_bot_uncached( $ip );
		set_transient( $key, $verified ? '1' : '0', 12 * HOUR_IN_SECONDS );
		return $verified;
	}

	private static function verify_bot_uncached( string $ip ): bool {
		$host = @gethostbyaddr( $ip );
		if ( ! $host || $host === $ip ) {
			return false;
		}
		$host    = strtolower( rtrim( $host, '.' ) );
		$domains = apply_filters(
			'secwp_autoblock_bot_domains', // The name it had when only Auto-Block used it.
			array( '.googlebot.com', '.google.com', '.search.msn.com', '.crawl.yahoo.net', '.applebot.apple.com', '.duckduckgo.com' )
		);
		$match = false;
		foreach ( $domains as $d ) {
			if ( substr( $host, -strlen( $d ) ) === $d ) {
				$match = true;
				break;
			}
		}
		if ( ! $match ) {
			return false;
		}
		$forward = @gethostbynamel( $host );
		if ( is_array( $forward ) && in_array( $ip, $forward, true ) ) {
			return true;
		}
		// gethostbynamel() is IPv4-only.
		$recs = @dns_get_record( $host, DNS_AAAA );
		foreach ( is_array( $recs ) ? $recs : array() as $r ) {
			if ( isset( $r['ipv6'] ) && @inet_pton( $r['ipv6'] ) === @inet_pton( $ip ) ) {
				return true;
			}
		}
		return false;
	}

	/* --------------------------------------------------------------------- */
	/* The trusted proxy list                                                 */
	/* --------------------------------------------------------------------- */

	/** Split a list written with commas, spaces or new lines (or given as an array). */
	public static function split( $raw ): array {
		$raw   = is_array( $raw ) ? implode( ',', array_filter( $raw, 'is_scalar' ) ) : ( is_scalar( $raw ) ? (string) $raw : '' );
		$parts = preg_split( '/[\s,]+/', $raw, -1, PREG_SPLIT_NO_EMPTY );
		return is_array( $parts ) ? array_values( array_unique( $parts ) ) : array();
	}

	/**
	 * Sort a list into entries that may be used and entries that may not, so a refused one can be
	 * shown to the administrator instead of quietly disappearing.
	 *
	 * @return array{ok:string[], invalid:string[], broad:string[]}
	 */
	public static function check( $raw ): array {
		$out = array( 'ok' => array(), 'invalid' => array(), 'broad' => array() );
		foreach ( self::split( $raw ) as $entry ) {
			$out[ ! self::valid_range( $entry ) ? 'invalid' : ( self::too_broad( $entry ) ? 'broad' : 'ok' ) ][] = $entry;
		}
		return $out;
	}

	/** The list saved in the settings screen, whether or not wp-config.php overrides it. */
	public static function saved(): array {
		$config = (array) get_option( SecurityWP_Features::OPT_CONFIG, array() );
		return self::check( ( (array) ( $config[ self::CONFIG_KEY ] ?? array() ) )[ self::FIELD ] ?? '' )['ok'];
	}

	/** Save the list. Entries that check() refuses are not stored. */
	public static function save( array $entries ): void {
		$entries = self::check( $entries )['ok'];
		if ( $entries === self::saved() ) {
			return;
		}
		$config = (array) get_option( SecurityWP_Features::OPT_CONFIG, array() );
		if ( $entries ) {
			$config[ self::CONFIG_KEY ] = array( self::FIELD => implode( "\n", $entries ) );
		} else {
			unset( $config[ self::CONFIG_KEY ] );
		}
		update_option( SecurityWP_Features::OPT_CONFIG, $config, false );
		do_action(
			'secwp_platform_event',
			'trusted_proxies_changed',
			$entries ? sprintf( 'Trusted proxy list changed (%d entries)', count( $entries ) ) : 'Trusted proxy list cleared',
			array( 'user_id' => get_current_user_id(), 'entries' => count( $entries ) )
		);
	}

	/**
	 * What decides the visitor address on this site.
	 *
	 * @return string constant|old_constant|setting|old_setting|server
	 */
	public static function source(): string {
		if ( defined( 'INIPR_TRUSTED_PROXIES' ) ) {
			return 'constant';
		}
		if ( defined( 'SECWP_TRUSTED_PROXIES' ) && self::split( SECWP_TRUSTED_PROXIES ) ) {
			return 'old_constant';
		}
		if ( self::saved() ) {
			return 'setting';
		}
		return defined( 'SECWP_TRUST_PROXY' ) && SECWP_TRUST_PROXY ? 'old_setting' : 'server';
	}

	/** The trusted proxy addresses in force. */
	public static function trusted(): array {
		switch ( self::source() ) {
			case 'constant':
				return self::check( INIPR_TRUSTED_PROXIES )['ok'];
			case 'old_constant':
				// Exactly what it accepted before the rename, wide ranges included. The settings
				// screen points those out; the new name refuses them.
				return self::split( SECWP_TRUSTED_PROXIES );
			case 'setting':
				return self::saved();
		}
		return array();
	}

	/* --------------------------------------------------------------------- */
	/* Resolution                                                             */
	/* --------------------------------------------------------------------- */

	/** The current visitor's address, or '' when the server gave none. */
	public static function client_ip(): string {
		$peer      = SecurityWP_Input::remote_ip();
		$forwarded = 'old_setting' === self::source() ? self::leftmost_forwarded() : self::forwarded_by( $peer, self::trusted() );
		return '' !== $forwarded ? $forwarded : $peer;
	}

	/** The address this same request would be recorded under if this list were saved in the screen. */
	public static function address_with( array $entries ): string {
		$peer      = SecurityWP_Input::remote_ip();
		$old       = ! $entries && defined( 'SECWP_TRUST_PROXY' ) && SECWP_TRUST_PROXY; // An empty list hands back to it.
		$forwarded = $old ? self::leftmost_forwarded() : self::forwarded_by( $peer, $entries );
		return '' !== $forwarded ? $forwarded : $peer;
	}

	/**
	 * The visitor named by a trusted proxy, or '' when nobody may be trusted.
	 *
	 * X-Forwarded-For is walked from the RIGHT, the end nearest us, which our own proxies wrote,
	 * stopping at the first address that is not a known hop. Anything the visitor prepended sits
	 * to the left of that and is never reached.
	 */
	private static function forwarded_by( string $peer, array $trusted ): string {
		if ( '' === $peer || ! self::in_list( $peer, $trusted ) ) {
			return ''; // No list, a direct connection, or an unlisted proxy: headers mean nothing.
		}
		// CF-Connecting-IP is only meaningful when Cloudflare is the proxy that set it. Any other
		// listed proxy usually passes it through untouched. X-Forwarded-For covers Cloudflare
		// anyway, so this opt-in is on its way out.
		if ( defined( 'SECWP_TRUST_CF_CONNECTING_IP' ) && SECWP_TRUST_CF_CONNECTING_IP ) {
			foreach ( self::header_ips( 'HTTP_CF_CONNECTING_IP' ) as $candidate ) {
				$candidate = SecurityWP_Input::normalize_ip( $candidate );
				if ( '' !== $candidate ) {
					return $candidate; // Single-valued and written by the edge.
				}
			}
		}
		foreach ( array_reverse( self::header_ips( 'HTTP_X_FORWARDED_FOR' ) ) as $candidate ) {
			$candidate = SecurityWP_Input::normalize_ip( $candidate );
			if ( '' === $candidate ) {
				return ''; // Garbage in the chain: stop rather than guess past it.
			}
			if ( ! self::in_list( $candidate, $trusted ) ) {
				return $candidate;
			}
		}
		return '';
	}

	/**
	 * The old SECWP_TRUST_PROXY behaviour, unchanged until it is removed: the left-most address,
	 * whoever sent it. We cannot tell who that was, so values a real CDN would never forward (a
	 * private or reserved address) are at least refused.
	 */
	private static function leftmost_forwarded(): string {
		foreach ( array( 'HTTP_CF_CONNECTING_IP', 'HTTP_X_FORWARDED_FOR' ) as $key ) {
			$candidate = self::header_ips( $key )[0] ?? '';
			if ( filter_var( $candidate, FILTER_VALIDATE_IP, FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE ) ) {
				return SecurityWP_Input::normalize_ip( $candidate );
			}
		}
		return '';
	}

	/** Header value as a list of trimmed candidates, left to right. */
	private static function header_ips( string $key ): array {
		if ( empty( $_SERVER[ $key ] ) || ! is_string( $_SERVER[ $key ] ) ) {
			return array();
		}
		$raw = wp_unslash( $_SERVER[ $key ] ); // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- each candidate is validated as an IP by the callers before use.
		$out = array();
		foreach ( explode( ',', $raw ) as $part ) {
			$part = self::strip_port( trim( $part ) );
			if ( '' !== $part ) {
				$out[] = $part;
			}
		}
		return $out;
	}

	/**
	 * Some proxies (Azure Application Gateway, some IIS setups) forward the client with its
	 * port: '203.0.113.7:51234' or '[2001:db8::1]:443'. Unstripped, that fails validation and
	 * the walk gives up, which falls back to the proxy's own address for every visitor.
	 */
	private static function strip_port( string $candidate ): string {
		if ( preg_match( '/^\[([0-9a-fA-F:.]+)\](?::\d{1,5})?$/', $candidate, $m ) ) {
			return $m[1];
		}
		if ( preg_match( '/^(\d{1,3}(?:\.\d{1,3}){3}):\d{1,5}$/', $candidate, $m ) ) {
			return $m[1];
		}
		return $candidate; // Bare IPv4/IPv6, or garbage the caller rejects.
	}

	/* --------------------------------------------------------------------- */
	/* Telling the administrator                                              */
	/* --------------------------------------------------------------------- */

	/** Where the settings are. */
	public static function settings_url(): string {
		return admin_url( 'admin.php?page=ini-protector-utilities#secwp-visitor-ip' );
	}

	/**
	 * A sign that visitors may not be told apart, judged only on the current page view and never
	 * stored. PHP cannot prove that a server is set up correctly, so silence means "no sign", not
	 * "all good".
	 *
	 * @return string '' | old_setting | forwarded | internal
	 */
	public static function concern(): string {
		if ( 'old_setting' === self::source() ) {
			return 'old_setting';
		}
		$ip    = self::client_ip();
		$named = array();
		foreach ( array( 'HTTP_X_FORWARDED_FOR', 'HTTP_CF_CONNECTING_IP', 'HTTP_X_REAL_IP', 'HTTP_TRUE_CLIENT_IP' ) as $key ) {
			foreach ( self::header_ips( $key ) as $candidate ) {
				$candidate = SecurityWP_Input::normalize_ip( $candidate );
				if ( '' !== $candidate && ! self::is_internal( $candidate ) ) {
					$named[] = $candidate;
				}
			}
		}
		if ( $named && ! in_array( $ip, $named, true ) ) {
			return 'forwarded';
		}
		return self::is_internal( $ip ) ? 'internal' : '';
	}

	/** One sentence for a concern() result. */
	public static function concern_text( string $concern ): string {
		switch ( $concern ) {
			case 'old_setting':
				return __( 'This site still uses SECWP_TRUST_PROXY, which lets visitors choose the IP address they are recorded under.', 'ini-protector' );
			case 'forwarded':
				return __( 'Your visit may have come through a proxy or CDN that this site does not know about. If so, many visitors share one address here, and one visitor’s failed attempts can lock out others.', 'ini-protector' );
			case 'internal':
				return __( 'Your address is recorded as a private one. If visitors reach this site through a proxy, they may all share one address here, and one visitor’s failed attempts can lock out others.', 'ini-protector' );
		}
		return '';
	}

	/** Print a short warning with a link to the settings, only when there is something to say. */
	public static function banner(): void {
		$text = self::concern_text( self::concern() );
		if ( '' === $text ) {
			return;
		}
		printf(
			'<div class="notice notice-warning inline secwp-visitor-ip-banner"><p>%s <a href="%s">%s</a></p></div>',
			esc_html( $text ),
			esc_url( self::settings_url() ),
			esc_html__( 'Check your configuration', 'ini-protector' )
		);
	}
}
